"""Low-interaction decoys: no subprocesses, host filesystem access or forwarding."""

import argparse
import asyncio
import base64
import ipaddress
import json
import logging
import signal
import uuid
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

import asyncssh


class EventLog:
    def __init__(self, directory, max_bytes, backups):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.handler = RotatingFileHandler(
            directory / "events.jsonl", maxBytes=max_bytes, backupCount=backups
        )
        self.logger = logging.Logger("honeypot", level=logging.INFO)
        self.logger.addHandler(self.handler)

    def emit(self, event, **fields):
        self.logger.info(
            json.dumps(
                {
                    "schema_version": 1,
                    "timestamp": datetime.now(UTC).isoformat(),
                    "event": event,
                    **fields,
                },
                ensure_ascii=True,
            )
        )

    def close(self):
        self.handler.close()


class Session:
    def __init__(self, runtime, protocol, peer, local, close):
        self.runtime = runtime
        self.close = close
        self.bytes_captured = 0
        self.finished = False
        self.fields = {
            "session_id": uuid.uuid4().hex,
            "protocol": protocol,
            "source_ip": peer[0],
            "source_port": peer[1],
            "destination_ip": local[0],
            "destination_port": local[1],
        }
        self.emit("connection")

    def emit(self, event, **fields):
        self.runtime.log.emit(event, **self.fields, **fields)

    def capture(self, data, event="payload", **fields):
        if self.finished:
            return False
        remaining = self.runtime.config["maxPayloadBytes"] - self.bytes_captured
        captured = data[:remaining]
        self.bytes_captured += len(captured)
        self.emit(
            event,
            payload_base64=base64.b64encode(captured).decode("ascii"),
            payload_text=captured.decode("utf-8", errors="replace"),
            payload_bytes=len(captured),
            **fields,
        )
        if len(data) > remaining:
            self.emit("payload_limit", captured_bytes=self.bytes_captured)
            self.close()
            return False
        return True

    def finish(self):
        if not self.finished:
            self.finished = True
            self.emit("disconnect", captured_bytes=self.bytes_captured)
            self.runtime.sessions.discard(self)


class Stream:
    """Capture bytes before parsing, including malformed protocol input."""

    def __init__(self, reader, writer, session):
        self.reader, self.writer, self.session = reader, writer, session
        self.buffer = bytearray()

    async def read(self, size=4096):
        data = await self.reader.read(size)
        if data and not self.session.capture(data):
            raise ValueError("payload limit reached")
        return data

    async def line(self):
        while b"\n" not in self.buffer:
            if len(self.buffer) > 8192:
                raise ValueError("line too long")
            data = await self.read()
            if not data:
                if self.buffer:
                    raise ValueError("incomplete line")
                return b""
            self.buffer.extend(data)
        line, _, rest = self.buffer.partition(b"\n")
        self.buffer = bytearray(rest)
        if len(line) > 8192:
            raise ValueError("line too long")
        return bytes(line) + b"\n"

    async def exact(self, size):
        if size < 0 or size > self.session.runtime.config["maxPayloadBytes"]:
            raise ValueError("invalid payload length")
        while len(self.buffer) < size:
            data = await self.read(min(4096, size - len(self.buffer)))
            if not data:
                raise ValueError("incomplete payload")
            self.buffer.extend(data)
        data = bytes(self.buffer[:size])
        del self.buffer[:size]
        return data

    async def send(self, data):
        self.writer.write(data)
        await self.writer.drain()


async def http(stream):
    request = (await stream.line()).decode("latin-1").strip().split(" ")
    if len(request) != 3:
        raise ValueError("invalid HTTP request line")
    headers = {}
    header_size = 0
    while line := await stream.line():
        header_size += len(line)
        if header_size > 32768:
            raise ValueError("headers too large")
        if line in (b"\r\n", b"\n"):
            break
        name, separator, value = line.partition(b":")
        if not separator:
            raise ValueError("invalid HTTP header")
        headers[name.strip().lower()] = value.strip()
    else:
        raise ValueError("incomplete HTTP headers")
    if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
        while True:
            size = int((await stream.line()).split(b";", 1)[0], 16)
            if size == 0:
                while (trailer := await stream.line()) not in (b"\r\n", b"\n"):
                    if not trailer:
                        raise ValueError("incomplete HTTP trailers")
                break
            await stream.exact(size)
            if await stream.exact(2) != b"\r\n":
                raise ValueError("invalid chunk terminator")
    elif b"content-length" in headers:
        await stream.exact(int(headers[b"content-length"]))
    stream.session.emit("http.request", method=request[0], target=request[1])
    body = (
        b"<!doctype html><title>WordPress &rsaquo; Log In</title>"
        b'<meta name="generator" content="WordPress 4.7.0">'
        b'<form method="post" action="/wp-login.php">'
        b'<input name="log"><input name="pwd" type="password">'
        b"<button>Log In</button></form>"
    )
    if "phpunit" in request[1] or "cgi-bin" in request[1]:
        body = b"uid=33(www-data) gid=33(www-data) groups=33(www-data)\n"
    await stream.send(
        b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.49 (Unix)\r\n"
        b"X-Powered-By: PHP/5.6.40\r\nContent-Type: text/html\r\n"
        b"Connection: close\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + (b"" if request[0] == "HEAD" else body)
    )


async def ftp(stream):
    await stream.send(b"220 (vsFTPd 2.3.4)\r\n")
    while line := await stream.line():
        command, _, argument = line.strip().partition(b" ")
        stream.session.emit("ftp.command", command=command.decode("ascii", "replace"))
        replies = {
            b"USER": b"331 Please specify the password.\r\n",
            b"PASS": b"230 Login successful.\r\n",
            b"SYST": b"215 UNIX Type: L8\r\n",
            b"PWD": b'257 "/"\r\n',
            b"TYPE": b"200 Switching mode.\r\n",
            b"NOOP": b"200 OK\r\n",
            b"QUIT": b"221 Goodbye.\r\n",
            b"FEAT": b"211 End\r\n",
        }
        if command.upper() in (b"USER", b"PASS"):
            stream.session.emit(
                "ftp.credential",
                kind=command.decode().lower(),
                value=argument.decode("utf-8", "replace"),
            )
        await stream.send(replies.get(command.upper(), b"550 Operation failed.\r\n"))
        if command.upper() == b"QUIT":
            break


async def redis(stream):
    while line := await stream.line():
        if line.startswith(b"*"):
            count = int(line[1:])
            if not 1 <= count <= 1024:
                raise ValueError("invalid Redis array size")
            arguments = []
            for _ in range(count):
                length = await stream.line()
                if not length.startswith(b"$"):
                    raise ValueError("expected Redis bulk string")
                arguments.append(await stream.exact(int(length[1:])))
                if await stream.exact(2) != b"\r\n":
                    raise ValueError("invalid Redis bulk terminator")
        else:
            arguments = line.strip().split()
        if not arguments:
            raise ValueError("empty Redis command")
        command = arguments[0].upper()
        stream.session.emit("redis.command", command=command.decode("ascii", "replace"))
        if command == b"INFO":
            body = b"redis_version:2.8.0\r\nos:Linux 3.13.0 x86_64\r\nrole:master\r\n"
            reply = b"$" + str(len(body)).encode() + b"\r\n" + body + b"\r\n"
        elif command == b"PING":
            reply = b"+PONG\r\n"
        elif command == b"GET":
            reply = b"$-1\r\n"
        elif command == b"KEYS" or (
            command == b"CONFIG"
            and len(arguments) > 1
            and arguments[1].upper() == b"GET"
        ):
            reply = b"*0\r\n"
        elif command in (
            b"AUTH",
            b"SET",
            b"CONFIG",
            b"SAVE",
            b"BGSAVE",
            b"FLUSHALL",
            b"QUIT",
        ):
            reply = b"+OK\r\n"
        else:
            reply = b"-ERR unknown command\r\n"
        await stream.send(reply)
        if command == b"QUIT":
            break


def fake_command(command):
    command = command.strip()
    replies = {
        "id": "uid=0(root) gid=0(root) groups=0(root)\n",
        "whoami": "root\n",
        "pwd": "/root\n",
        "uname": "Linux\n",
        "uname -a": "Linux web01 3.13.0-24-generic #46-Ubuntu SMP x86_64 GNU/Linux\n",
        "ls": "backup.tar.gz  passwords.txt\n",
        "ls -la": "drwx------ 2 root root 4096 Nov  1 12:00 .\n-rw------- 1 root root 128 Nov  1 12:00 passwords.txt\n",
        "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n",
    }
    if command in replies:
        return replies[command].encode()
    if not command:
        return b""
    if command.startswith("echo "):
        return (command[5:] + "\n").encode()
    return b"bash: command failed\n"


class SSHChannel(asyncssh.SSHServerSession):
    def __init__(self, session):
        self.session = session
        self.buffer = bytearray()
        self.command = None

    def connection_made(self, channel):
        self.channel = channel

    def pty_requested(self, term_type, term_size, term_modes):
        return True

    def shell_requested(self):
        return True

    def exec_requested(self, command):
        self.command = command
        return self.session.capture(command.encode(), event="ssh.exec")

    def session_started(self):
        if self.command is not None:
            self.execute(self.command)
            self.channel.exit(0)
        else:
            self.channel.write(b"Welcome to Ubuntu 14.04.6 LTS\r\nroot@web01:~# ")

    def execute(self, command):
        self.session.emit("ssh.command", command=command)
        if command.strip() in ("exit", "logout"):
            self.channel.exit(0)
        else:
            self.channel.write(fake_command(command))

    def data_received(self, data, datatype):
        if not self.session.capture(data):
            return
        self.buffer.extend(data.replace(b"\r\n", b"\n").replace(b"\r", b"\n"))
        if len(self.buffer) > 8192:
            self.session.emit("protocol_error", detail="SSH command too long")
            self.channel.close()
            return
        while b"\n" in self.buffer:
            line, _, rest = self.buffer.partition(b"\n")
            self.buffer = bytearray(rest)
            self.execute(line.decode("utf-8", "replace"))
            if line.strip() not in (b"exit", b"logout"):
                self.channel.write(b"root@web01:~# ")


class SSHServer(asyncssh.SSHServer):
    def __init__(self, runtime):
        self.runtime = runtime
        self.session = None
        self.timer = None

    def connection_made(self, connection):
        self.connection = connection
        self.session = self.runtime.connect(
            "ssh",
            connection.get_extra_info("peername"),
            connection.get_extra_info("sockname"),
            connection.abort,
        )
        if self.session:
            self.timer = asyncio.get_running_loop().call_later(
                self.runtime.config["sessionTimeout"], self.timeout
            )

    def timeout(self):
        self.session.emit("session_timeout")
        self.connection.abort()

    def connection_lost(self, exc):
        if self.timer:
            self.timer.cancel()
        if self.session:
            self.session.finish()

    def begin_auth(self, username):
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        return bool(
            self.session
            and self.session.capture(
                json.dumps({"username": username, "password": password}).encode(),
                event="ssh.auth",
            )
        )

    def session_requested(self):
        return SSHChannel(self.session) if self.session else False


class Runtime:
    def __init__(self, config):
        ipaddress.ip_address(config["listenAddress"])
        self.config = config
        self.log = EventLog(
            config["logDirectory"], config["maxFileBytes"], config["backups"]
        )
        self.sessions = set()
        self.listeners = {}
        self.tasks = set()

    def connect(self, protocol, peer, local, close):
        if len(self.sessions) >= self.config["maxConnections"]:
            self.log.emit(
                "connection_rejected",
                protocol=protocol,
                source_ip=peer[0],
                source_port=peer[1],
                destination_ip=local[0],
                destination_port=local[1],
                reason="connection_limit",
            )
            close()
            return None
        session = Session(self, protocol, peer, local, close)
        self.sessions.add(session)
        return session

    async def handle(self, protocol, reader, writer):
        self.tasks.add(asyncio.current_task())
        session = self.connect(
            protocol,
            writer.get_extra_info("peername"),
            writer.get_extra_info("sockname"),
            writer.close,
        )
        try:
            if session:
                async with asyncio.timeout(self.config["sessionTimeout"]):
                    await {"http": http, "ftp": ftp, "redis": redis}[protocol](
                        Stream(reader, writer, session)
                    )
        except TimeoutError:
            session.emit("session_timeout")
        except (ValueError, UnicodeError) as exc:
            session.emit("protocol_error", detail=str(exc)[:256])
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            writer.close()
            if session:
                session.finish()
            self.tasks.discard(asyncio.current_task())

    async def start(self):
        for protocol, settings in self.config["services"].items():
            if protocol == "ssh":
                state = Path(self.config["stateDirectory"])
                state.mkdir(parents=True, exist_ok=True, mode=0o700)
                key_file = state / "ssh_host_ed25519_key"
                if not key_file.exists():
                    key = asyncssh.generate_private_key("ssh-ed25519")
                    with key_file.open("xb") as output:
                        output.write(key.export_private_key())
                    key_file.chmod(0o600)
                listener = await asyncssh.create_server(
                    lambda: SSHServer(self),
                    self.config["listenAddress"],
                    settings["port"],
                    server_host_keys=[str(key_file)],
                    server_version="OpenSSH_7.2p2 Ubuntu-4ubuntu2.8",
                    encoding=None,
                    login_timeout=self.config["sessionTimeout"],
                    line_editor=False,
                    allow_scp=False,
                )
            else:
                listener = await asyncio.start_server(
                    lambda reader, writer, protocol=protocol: self.handle(
                        protocol, reader, writer
                    ),
                    self.config["listenAddress"],
                    settings["port"],
                )
            self.listeners[protocol] = listener
        self.log.emit("started", services=list(self.listeners))

    async def stop(self):
        for listener in self.listeners.values():
            listener.close()
        for listener in self.listeners.values():
            await listener.wait_closed()
        for session in tuple(self.sessions):
            session.close()
            session.finish()
        for task in tuple(self.tasks):
            task.cancel()
        if self.tasks:
            await asyncio.gather(*tuple(self.tasks), return_exceptions=True)
        self.log.close()


async def serve(config):
    runtime = Runtime(config)
    stopped = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stopped.set)
    try:
        await runtime.start()
        await stopped.wait()
    finally:
        await runtime.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, type=Path)
    arguments = parser.parse_args()
    # Also applies to direct CLI use, outside the systemd unit.
    import os

    os.umask(0o077)
    asyncio.run(serve(json.loads(arguments.config.read_text())))


if __name__ == "__main__":
    main()
