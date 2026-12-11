import asyncio
import base64
import gzip
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

import asyncssh

from honeypot.report import format_text, summarize
from honeypot.server import EventLog, Runtime, fake_command, is_canary_password


class ProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.config = {
            "listenAddress": "127.0.0.1",
            "services": {name: {"port": 0} for name in ("ssh", "http", "ftp", "redis")},
            "stateDirectory": str(self.root / "state"),
            "logDirectory": str(self.root / "logs"),
            "maxConnections": 16,
            "sessionTimeout": 5,
            "maxPayloadBytes": 262144,
            "maxFileBytes": 1048576,
            "backups": 2,
        }
        self.runtime = Runtime(self.config)
        await self.runtime.start()
        self.writers = []

    async def asyncTearDown(self):
        for writer in self.writers:
            writer.close()
            await writer.wait_closed()
        await self.runtime.stop()
        self.directory.cleanup()

    def port(self, protocol):
        listener = self.runtime.listeners[protocol]
        if protocol == "ssh":
            return listener.get_port()
        return listener.sockets[0].getsockname()[1]

    async def connect(self, protocol):
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port(protocol))
        self.writers.append(writer)
        return reader, writer

    def records(self):
        return [
            json.loads(line)
            for line in (self.root / "logs/events.jsonl").read_text().splitlines()
        ]

    def payload(self, protocol):
        return b"".join(
            base64.b64decode(record["payload_base64"])
            for record in self.records()
            if record.get("protocol") == protocol and "payload_base64" in record
        )

    async def test_http_preserves_binary_body_and_source(self):
        reader, writer = await self.connect("http")
        body = b"log=root&pwd=secret\x00\xff"
        request = (
            b"POST /wp-login.php HTTP/1.1\r\nHost: example\r\nContent-Length: "
            + str(len(body)).encode()
            + b"\r\n\r\n"
            + body
        )
        writer.write(request)
        await writer.drain()
        response = await reader.read()
        self.assertIn(b"Apache/2.4.49", response)
        self.assertIn(b"WordPress", response)
        self.assertEqual(self.payload("http"), request)
        connection = next(
            record for record in self.records() if record["event"] == "connection"
        )
        self.assertEqual(connection["source_ip"], "127.0.0.1")
        self.assertEqual(
            connection["source_port"], writer.get_extra_info("sockname")[1]
        )
        self.assertIsNotNone(datetime.fromisoformat(connection["timestamp"]).tzinfo)

    async def test_http_chunked_payload(self):
        reader, writer = await self.connect("http")
        request = (
            b"POST /vendor/phpunit/eval-stdin.php HTTP/1.1\r\n"
            b"Transfer-Encoding: chunked\r\n\r\n4\r\n<?php\r\n0\r\n\r\n"
        )
        # Use a valid four-byte chunk; the capture must preserve its framing.
        request = request.replace(b"<?php", b"<?ph")
        writer.write(request)
        await writer.drain()
        self.assertIn(b"uid=33", await reader.read())
        self.assertEqual(self.payload("http"), request)

    async def test_malformed_input_is_captured(self):
        reader, writer = await self.connect("http")
        writer.write(b"invalid\r\n\x00\xff")
        await writer.drain()
        await reader.read()
        self.assertEqual(self.payload("http"), b"invalid\r\n\x00\xff")
        self.assertTrue(
            any(record["event"] == "protocol_error" for record in self.records())
        )

    async def test_ftp_captures_credentials_and_rejects_data_commands(self):
        reader, writer = await self.connect("ftp")
        self.assertIn(b"vsFTPd 2.3.4", await reader.readline())
        for command, code in [
            (b"USER anonymous", b"331"),
            (b"PASS exploit:)", b"230"),
            (b"STOR malware", b"550"),
            (b"QUIT", b"221"),
        ]:
            writer.write(command + b"\r\n")
            await writer.drain()
            self.assertTrue((await reader.readline()).startswith(code))
        self.assertIn(b"PASS exploit:)\r\n", self.payload("ftp"))
        self.assertFalse((self.root / "malware").exists())

    async def test_redis_resp_binary_and_inert_config(self):
        reader, writer = await self.connect("redis")
        request = b"*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$3\r\n\x00\xffx\r\n"
        writer.write(request)
        await writer.drain()
        self.assertEqual(await reader.readline(), b"+OK\r\n")
        writer.write(b"CONFIG SET dir /root\r\nSAVE\r\nGET key\r\n")
        await writer.drain()
        self.assertEqual(await reader.readline(), b"+OK\r\n")
        self.assertEqual(await reader.readline(), b"+OK\r\n")
        self.assertEqual(await reader.readline(), b"$-1\r\n")
        self.assertIn(request, self.payload("redis"))

    async def test_ssh_credentials_exec_and_no_host_execution(self):
        marker = self.root / "attacker-marker"
        async with asyncssh.connect(
            "127.0.0.1",
            self.port("ssh"),
            username="root",
            password="password123",
            known_hosts=None,
        ) as connection:
            result = await connection.run("id", check=True)
            self.assertIn("uid=0(root)", result.stdout)
            await connection.run(f"touch {marker}", check=True)
            # A real host file must never be exposed through the decoy shell.
            result = await connection.run(f"cat {Path(__file__)}", check=True)
            self.assertNotIn("ProtocolTests", result.stdout)
            with self.assertRaises(asyncssh.ChannelOpenError):
                await connection.open_connection("127.0.0.1", self.port("http"))
        self.assertFalse(marker.exists())
        auth = next(
            record for record in self.records() if record["event"] == "ssh.auth"
        )
        self.assertEqual(
            json.loads(base64.b64decode(auth["payload_base64"])),
            {"username": "root", "password": "password123"},
        )
        self.assertTrue(
            any(record.get("command") == f"touch {marker}" for record in self.records())
        )
        self.assertTrue(
            any(record["event"] == "ssh.handshake" for record in self.records())
        )
        forward = next(
            record
            for record in self.records()
            if record["event"] == "ssh.forward_attempt"
        )
        self.assertEqual(forward["dest_host"], "127.0.0.1")
        self.assertEqual(forward["dest_port"], self.port("http"))

    async def test_ssh_pubkey_captured_and_canary_password_rejected(self):
        client_key = asyncssh.generate_private_key("ssh-ed25519")
        with self.assertRaises(asyncssh.PermissionDenied):
            await asyncssh.connect(
                "127.0.0.1",
                self.port("ssh"),
                username="root",
                client_keys=[client_key],
                password="---canary-probe---",
                known_hosts=None,
            )
        recs = self.records()
        pubkey = next(record for record in recs if record["event"] == "ssh.pubkey")
        self.assertEqual(pubkey["algorithm"], "ssh-ed25519")
        self.assertIn("fingerprint", pubkey)
        auth = next(record for record in recs if record["event"] == "ssh.auth")
        self.assertFalse(auth["accepted"])
        self.assertEqual(auth["rejected_reason"], "canary_password")
        self.assertTrue(is_canary_password("------probe------"))
        self.assertFalse(is_canary_password("password123"))

    async def test_ssh_compound_recon_commands_and_inert_cat(self):
        self.assertEqual(fake_command("uname -s -m"), b"Linux x86_64\n")
        recon = (
            "grep -c '^processor' /proc/cpuinfo 2>/dev/null | tr '\\n' ' '; "
            "uname -m | tr '\\n' ' '; "
            "(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '\"' "
            "|| head -1 /etc/issue 2>/dev/null) | tr '\\n' ' '; "
            "(lspci 2>/dev/null | grep -ciE 'VGA compatible controller|3D controller' || :) | tr '\\n' ' '"
        )
        out = fake_command(recon).decode()
        self.assertIn("4 ", out)
        self.assertIn("x86_64 ", out)
        self.assertIn("Ubuntu 14.04.6 LTS ", out)
        self.assertIn("1 ", out)
        cpu = fake_command(
            "cat /proc/cpuinfo|grep name|cut -f2 -d':'|uniq -c ; uname -a"
        ).decode()
        self.assertIn("4  Intel(R) Xeon(R)", cpu)
        self.assertIn("Linux web01", cpu)
        self.assertIn(
            "No such file or directory", fake_command(f"cat {Path(__file__)}").decode()
        )

    async def test_http_routes_metadata_and_404(self):
        reader, writer = await self.connect("http")
        writer.write(
            b"GET /.env HTTP/1.1\r\nHost: decoy.example\r\nUser-Agent: TestScanner/1.0\r\n\r\n"
        )
        await writer.drain()
        response = await reader.read()
        self.assertIn(b"200 OK", response)
        self.assertIn(b"DB_PASSWORD=", response)

        reader2, writer2 = await self.connect("http")
        writer2.write(
            b"GET /definitely-missing-path HTTP/1.1\r\nHost: decoy.example\r\n\r\n"
        )
        await writer2.drain()
        response2 = await reader2.read()
        self.assertIn(b"404 Not Found", response2)

        reader3, writer3 = await self.connect("http")
        writer3.write(
            b"GET /wp-json/wp/v2/users HTTP/1.1\r\nHost: decoy.example\r\n\r\n"
        )
        await writer3.drain()
        response3 = await reader3.read()
        self.assertIn(b'"slug":"admin"', response3)

        req = next(
            record
            for record in self.records()
            if record["event"] == "http.request" and record["target"] == "/.env"
        )
        self.assertEqual(req["host"], "decoy.example")
        self.assertEqual(req["user_agent"], "TestScanner/1.0")
        self.assertEqual(req["body_bytes"], 0)

    async def test_tls_on_plaintext_and_cross_protocol_filtering(self):
        tls_hello = b"\x16\x03\x01\x00\x05hello"
        for proto in ("http", "redis", "ftp"):
            reader, writer = await self.connect(proto)
            if proto == "ftp":
                await reader.readline()
            writer.write(tls_hello)
            await writer.drain()
            await reader.read()
        errors = [
            record["detail"]
            for record in self.records()
            if record["event"] == "protocol_error"
        ]
        self.assertEqual(errors.count("TLS ClientHello on plaintext port"), 3)
        self.assertFalse(
            any(
                record["event"] in ("redis.command", "ftp.command")
                for record in self.records()
            )
        )

    async def test_redis_extended_commands_and_http_rejection(self):
        reader, writer = await self.connect("redis")
        writer.write(
            b"CONFIG GET dbfilename\r\nSLAVEOF 192.0.2.5 6379\r\n"
            b'EVAL "return 1" 0\r\nSCAN 0\r\nDBSIZE\r\nQUIT\r\n'
        )
        await writer.drain()
        response = await reader.read()
        self.assertIn(b"dump.rdb", response)
        self.assertIn(b"+OK\r\n", response)
        self.assertIn(b":0\r\n", response)

        reader2, writer2 = await self.connect("redis")
        writer2.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        await writer2.drain()
        await reader2.read()
        self.assertTrue(
            any(
                record["event"] == "protocol_error"
                and record["detail"] == "HTTP request on Redis port"
                for record in self.records()
            )
        )
        config_cmd = next(
            record
            for record in self.records()
            if record["event"] == "redis.command" and record["command"] == "CONFIG"
        )
        self.assertEqual(config_cmd["args"], ["GET", "dbfilename"])

    async def test_ftp_extended_commands_and_http_rejection(self):
        reader, writer = await self.connect("ftp")
        await reader.readline()
        for cmd, code in [
            (b"AUTH TLS", b"502"),
            (b"OPTS UTF8 ON", b"200"),
            (b"CWD /tmp", b"250"),
            (b"PASV", b"425"),
            (b"QUIT", b"221"),
        ]:
            writer.write(cmd + b"\r\n")
            await writer.drain()
            self.assertTrue((await reader.readline()).startswith(code))

        reader2, writer2 = await self.connect("ftp")
        await reader2.readline()
        writer2.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        await writer2.drain()
        await reader2.read()
        self.assertTrue(
            any(
                record["event"] == "protocol_error"
                and record["detail"] == "HTTP request on FTP port"
                for record in self.records()
            )
        )

    async def test_ssh_interactive_shell(self):
        async with asyncssh.connect(
            "127.0.0.1",
            self.port("ssh"),
            username="admin",
            password="admin",
            known_hosts=None,
        ) as connection:
            async with connection.create_process(term_type="xterm") as process:
                self.assertIn(
                    "Ubuntu", await process.stdout.readuntil("root@web01:~# ")
                )
                process.stdin.write("whoami\n")
                self.assertIn(
                    "root\n", await process.stdout.readuntil("root@web01:~# ")
                )
                process.stdin.write("exit\n")
                await process.wait_closed()
        self.assertIn(b"whoami\n", self.payload("ssh"))

    async def test_payload_limit_records_truncation_and_closes(self):
        self.config["maxPayloadBytes"] = 32
        reader, writer = await self.connect("http")
        writer.write(b"A" * 128)
        await writer.drain()
        self.assertEqual(await reader.read(), b"")
        self.assertEqual(self.payload("http"), b"A" * 32)
        self.assertTrue(
            any(record["event"] == "payload_limit" for record in self.records())
        )

    async def test_connection_limit_applies_across_protocols(self):
        self.config["maxConnections"] = 1
        reader, _ = await self.connect("ftp")
        await reader.readline()
        rejected, _ = await self.connect("redis")
        self.assertEqual(await rejected.read(), b"")
        self.assertTrue(
            any(record["event"] == "connection_rejected" for record in self.records())
        )

    async def test_timeout_closes_idle_connection(self):
        self.config["sessionTimeout"] = 0.05
        reader, _ = await self.connect("ftp")
        await reader.readline()
        self.assertEqual(await asyncio.wait_for(reader.read(), 1), b"")
        self.assertTrue(
            any(record["event"] == "session_timeout" for record in self.records())
        )

    async def test_ssh_key_survives_restart(self):
        key = (self.root / "state/ssh_host_ed25519_key").read_bytes()
        await self.runtime.stop()
        self.runtime = Runtime(self.config)
        await self.runtime.start()
        self.assertEqual((self.root / "state/ssh_host_ed25519_key").read_bytes(), key)


class LogTests(unittest.TestCase):
    def test_rotation_and_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            log = EventLog(directory, 700, 2)
            for _ in range(30):
                log.emit("connection", protocol="http", source_ip="192.0.2.1")
            log.close()
            files = sorted(Path(directory).glob("events.jsonl*"))
            self.assertEqual(len(files), 3)
            report = summarize(files)
            self.assertGreater(report["connection_attempts"], 0)
            self.assertLess(report["connection_attempts"], 30)
            self.assertEqual(report["malformed_records"], 0)

    def test_report_skips_bad_records_and_filters_by_time(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "events.jsonl.gz"
            records = [
                {
                    "timestamp": "2026-01-01T00:00:00+00:00",
                    "event": "connection",
                    "protocol": "ssh",
                },
                {
                    "timestamp": "2026-01-02T00:00:00+00:00",
                    "event": "connection_rejected",
                    "protocol": "ftp",
                },
                {
                    "timestamp": "2026-01-02T00:00:00+00:00",
                    "event": "payload",
                    "payload_bytes": 42,
                },
                {"event": "invalid"},
            ]
            with gzip.open(file_path, "wt") as output:
                output.write(
                    "\n".join(json.dumps(record) for record in records) + "\ninvalid\n"
                )
            report = summarize([file_path], datetime(2026, 1, 2, tzinfo=UTC))
            self.assertEqual(report["connection_attempts"], 1)
            self.assertEqual(report["rejected_connections"], 1)
            self.assertEqual(report["captured_bytes"], 42)
            self.assertEqual(report["malformed_records"], 2)

    def test_report_analytics_and_no_credentials_leaked(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = Path(directory) / "events.jsonl"
            records = [
                {
                    "timestamp": "2026-11-20T01:00:00+00:00",
                    "event": "connection",
                    "session_id": "s1",
                    "protocol": "http",
                    "source_ip": "198.51.100.1",
                },
                {
                    "timestamp": "2026-11-20T01:00:01+00:00",
                    "event": "payload",
                    "session_id": "s1",
                    "protocol": "http",
                    "payload_base64": base64.b64encode(
                        b"GET /.env HTTP/1.1\r\nHost: app.example\r\nUser-Agent: Probe/1\r\n\r\n"
                    ).decode(),
                    "payload_text": "GET /.env HTTP/1.1\r\nHost: app.example\r\nUser-Agent: Probe/1\r\n\r\n",
                    "payload_bytes": 67,
                },
                {
                    "timestamp": "2026-11-20T01:00:01+00:00",
                    "event": "http.request",
                    "session_id": "s1",
                    "protocol": "http",
                    "method": "GET",
                    "target": "/.env",
                    "host": "app.example",
                    "user_agent": "Probe/1",
                },
                {
                    "timestamp": "2026-11-20T01:05:00+00:00",
                    "event": "ssh.auth",
                    "session_id": "s2",
                    "protocol": "ssh",
                    "accepted": True,
                    "payload_text": '{"username": "root", "password": "super-secret-password"}',
                    "payload_bytes": 55,
                },
                {
                    "timestamp": "2026-11-20T01:05:01+00:00",
                    "event": "ssh.command",
                    "session_id": "s2",
                    "protocol": "ssh",
                    "command": "uname -s -m",
                },
            ]
            file_path.write_text("\n".join(json.dumps(r) for r in records) + "\n")
            report = summarize([file_path])
            self.assertEqual(report["unique_sources"], 1)
            self.assertEqual(report["http"]["top_hosts"], {"app.example": 1})
            self.assertEqual(report["http"]["top_user_agents"], {"Probe/1": 1})
            self.assertEqual(report["probe_categories"]["secrets_and_vcs"], 1)
            self.assertEqual(report["ssh"]["top_commands"], {"uname -s -m": 1})
            self.assertEqual(report["ssh"]["accepted_auths"], 1)
            rendered = json.dumps(report) + "\n" + format_text(report)
            self.assertNotIn("super-secret-password", rendered)


if __name__ == "__main__":
    unittest.main()
