import asyncio
import base64
import gzip
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

import asyncssh

from honeypot.report import summarize
from honeypot.server import EventLog, Runtime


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


if __name__ == "__main__":
    unittest.main()
