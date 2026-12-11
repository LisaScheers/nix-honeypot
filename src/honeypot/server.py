"""Low-interaction decoys: no subprocesses, host filesystem access or forwarding."""

import argparse
import asyncio
import base64
import html
import ipaddress
import json
import logging
import re
import shlex
import signal
import uuid
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

import asyncssh

HTTP_METHODS = frozenset(
    {
        b"GET",
        b"POST",
        b"HEAD",
        b"PUT",
        b"DELETE",
        b"OPTIONS",
        b"PATCH",
        b"CONNECT",
        b"PRI",
    }
)
CANARY_PASSWORD_RE = re.compile(r"^([-_=*#]{3,}).+\1$")
REDIS_INLINE_CMD_RE = re.compile(rb"^[A-Za-z][A-Za-z0-9_-]{0,31}$")

FAKE_CPUINFO = "\n".join(
    f"processor\t: {core}\n"
    "vendor_id\t: GenuineIntel\n"
    "model name\t: Intel(R) Xeon(R) CPU E5-2670 v3 @ 2.30GHz\n"
    "cpu MHz\t\t: 2299.998\n"
    "cache size\t: 30720 KB\n"
    for core in range(4)
)
FAKE_OS_RELEASE = (
    'NAME="Ubuntu"\n'
    'VERSION="14.04.6 LTS, Trusty Tahr"\n'
    "ID=ubuntu\n"
    "ID_LIKE=debian\n"
    'PRETTY_NAME="Ubuntu 14.04.6 LTS"\n'
    'VERSION_ID="14.04"\n'
)
FAKE_LSPCI = (
    "00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n"
    "00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n"
    "00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n"
    "00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n"
)
FAKE_FILES = {
    "/proc/cpuinfo": FAKE_CPUINFO,
    "/etc/os-release": FAKE_OS_RELEASE,
    "/etc/issue": "Ubuntu 14.04.6 LTS \\n \\l\n",
    "/etc/hostname": "web01\n",
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
    ),
    "passwords.txt": "admin:changeme123\nbackup:backup2024\n",
    "/root/passwords.txt": "admin:changeme123\nbackup:backup2024\n",
}
FAKE_BINARIES = frozenset(
    {
        "sh",
        "bash",
        "curl",
        "wget",
        "python",
        "python3",
        "perl",
        "busybox",
        "chmod",
        "nohup",
        "crontab",
        "tar",
        "gzip",
        "uname",
        "lspci",
    }
)
SILENT_NOOP_CMDS = frozenset(
    {
        "cd",
        "mkdir",
        "touch",
        "chmod",
        "chown",
        "rm",
        "mv",
        "cp",
        "export",
        "unset",
        "true",
        ":",
    }
)


def is_tls_client_hello(data):
    return len(data) >= 3 and data[0] == 0x16 and data[1] == 0x03 and data[2] <= 0x04


def is_canary_password(password):
    """Detect sentinel passwords used by scanners to fingerprint accept-all SSH decoys."""
    return len(password) >= 8 and bool(CANARY_PASSWORD_RE.match(password))


def resp_bulk(value):
    raw = value.encode() if isinstance(value, str) else value
    return b"$" + str(len(raw)).encode() + b"\r\n" + raw + b"\r\n"


def resp_array(items):
    return (
        b"*"
        + str(len(items)).encode()
        + b"\r\n"
        + b"".join(resp_bulk(item) for item in items)
    )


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

    async def peek(self):
        if not self.buffer:
            data = await self.read()
            if not data:
                return b""
            self.buffer.extend(data)
        return bytes(self.buffer)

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


def http_response(method, target):
    path, _, query = target.partition("?")
    if "phpunit" in target or "cgi-bin" in target:
        return (
            b"200 OK",
            b"text/plain",
            b"uid=33(www-data) gid=33(www-data) groups=33(www-data)\n",
        )
    if path == "/xmlrpc.php":
        if method == "POST":
            return (
                b"200 OK",
                b"text/xml; charset=UTF-8",
                b'<?xml version="1.0" encoding="UTF-8"?>'
                b"<methodResponse><params><param><value><array><data>"
                b"<value><string>system.listMethods</string></value>"
                b"<value><string>wp.getUsersBlogs</string></value>"
                b"</data></array></value></param></params></methodResponse>\n",
            )
        return (
            b"405 Method Not Allowed",
            b"text/plain",
            b"XML-RPC server accepts POST requests only.\n",
        )
    if path in ("/wp-json", "/wp-json/"):
        return (
            b"200 OK",
            b"application/json",
            b'{"name":"WebApp","description":"Just another WordPress site",'
            b'"namespaces":["oembed/1.0","wp/v2"]}\n',
        )
    if path == "/wp-json/wp/v2/users" or "rest_route=/wp/v2/users" in query:
        return (
            b"200 OK",
            b"application/json",
            b'[{"id":1,"name":"admin","slug":"admin","url":""}]\n',
        )
    if path == "/robots.txt":
        return (
            b"200 OK",
            b"text/plain",
            b"User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n",
        )
    if path == "/.env":
        return (
            b"200 OK",
            b"text/plain",
            b"APP_NAME=WebApp\nAPP_ENV=production\nAPP_DEBUG=false\n"
            b"DB_HOST=127.0.0.1\nDB_DATABASE=webapp\nDB_USERNAME=webapp\n"
            b"DB_PASSWORD=changeme123\n",
        )
    if path == "/.git/config":
        return (
            b"200 OK",
            b"text/plain",
            b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
            b'[remote "origin"]\n\turl = git@192.0.2.10:ops/webapp.git\n',
        )
    if path == "/config.json":
        return (
            b"200 OK",
            b"application/json",
            b'{"service":"webapp","env":"production","debug":false}\n',
        )
    if path in (
        "/",
        "/index.html",
        "/index.php",
        "/wp-login.php",
        "/wp-admin",
        "/wp-admin/",
        "/login",
        "/admin",
    ):
        return (
            b"200 OK",
            b"text/html",
            b"<!doctype html><title>WordPress &rsaquo; Log In</title>"
            b'<meta name="generator" content="WordPress 4.7.0">'
            b'<form method="post" action="/wp-login.php">'
            b'<input name="log"><input name="pwd" type="password">'
            b"<button>Log In</button></form>",
        )
    safe_path = html.escape(path[:128], quote=True).encode("ascii", "replace")
    return (
        b"404 Not Found",
        b"text/html; charset=iso-8859-1",
        b'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n'
        b"<html><head><title>404 Not Found</title></head><body>\n"
        b"<h1>Not Found</h1>\n"
        b"<p>The requested URL " + safe_path + b" was not found on this server.</p>\n"
        b"<hr><address>Apache/2.4.49 (Unix) Server</address>\n</body></html>\n",
    )


async def http(stream):
    first = await stream.peek()
    if not first:
        return
    if is_tls_client_hello(first):
        raise ValueError("TLS ClientHello on plaintext port")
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
    body_bytes = 0
    if headers.get(b"transfer-encoding", b"").lower() == b"chunked":
        while True:
            size = int((await stream.line()).split(b";", 1)[0], 16)
            if size == 0:
                while (trailer := await stream.line()) not in (b"\r\n", b"\n"):
                    if not trailer:
                        raise ValueError("incomplete HTTP trailers")
                break
            await stream.exact(size)
            body_bytes += size
            if await stream.exact(2) != b"\r\n":
                raise ValueError("invalid chunk terminator")
    elif b"content-length" in headers:
        length = int(headers[b"content-length"])
        await stream.exact(length)
        body_bytes = length
    fields = {
        "method": request[0],
        "target": request[1],
        "http_version": request[2],
        "body_bytes": body_bytes,
    }
    if b"host" in headers:
        fields["host"] = headers[b"host"].decode("latin-1", "replace")[:256]
    if b"user-agent" in headers:
        fields["user_agent"] = headers[b"user-agent"].decode("latin-1", "replace")[:512]
    if b"content-type" in headers:
        fields["content_type"] = headers[b"content-type"].decode("latin-1", "replace")[
            :256
        ]
    stream.session.emit("http.request", **fields)
    status, content_type, body = http_response(request[0], request[1])
    await stream.send(
        b"HTTP/1.1 " + status + b"\r\nServer: Apache/2.4.49 (Unix)\r\n"
        b"X-Powered-By: PHP/5.6.40\r\nContent-Type: "
        + content_type
        + b"\r\nConnection: close\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\n\r\n"
        + (b"" if request[0] == "HEAD" else body)
    )


async def ftp(stream):
    await stream.send(b"220 (vsFTPd 2.3.4)\r\n")
    while True:
        first = await stream.peek()
        if not first:
            break
        if is_tls_client_hello(first):
            raise ValueError("TLS ClientHello on plaintext port")
        line = await stream.line()
        if not line:
            break
        command, _, argument = line.strip().partition(b" ")
        verb = command.upper()
        if verb in HTTP_METHODS and b"HTTP/" in argument.upper():
            raise ValueError("HTTP request on FTP port")
        if not (1 <= len(verb) <= 8 and verb.isascii() and verb.isalpha()):
            raise ValueError("invalid FTP command")
        verb_text = verb.decode("ascii")
        cmd_fields = {"command": verb_text}
        if argument and verb != b"PASS":
            cmd_fields["argument"] = argument.decode("utf-8", "replace")[:128]
        stream.session.emit("ftp.command", **cmd_fields)
        replies = {
            b"USER": b"331 Please specify the password.\r\n",
            b"PASS": b"230 Login successful.\r\n",
            b"SYST": b"215 UNIX Type: L8\r\n",
            b"PWD": b'257 "/"\r\n',
            b"CWD": b"250 Directory successfully changed.\r\n",
            b"CDUP": b"250 Directory successfully changed.\r\n",
            b"TYPE": b"200 Switching mode.\r\n",
            b"NOOP": b"200 OK\r\n",
            b"OPTS": b"200 Always in UTF8 mode.\r\n",
            b"HELP": b"214-The following commands are recognized.\r\n214 Help OK.\r\n",
            b"STAT": b"211-FTP server status:\r\n211 End of status\r\n",
            b"QUIT": b"221 Goodbye.\r\n",
            b"FEAT": b"211-Features:\r\n UTF8\r\n211 End\r\n",
            b"AUTH": b"502 Explicit TLS not supported.\r\n",
            b"PASV": b"425 Failed to establish connection.\r\n",
            b"EPSV": b"425 Failed to establish connection.\r\n",
            b"PORT": b"425 Failed to establish connection.\r\n",
        }
        if verb in (b"USER", b"PASS"):
            stream.session.emit(
                "ftp.credential",
                kind=verb_text.lower(),
                value=argument.decode("utf-8", "replace"),
            )
        await stream.send(replies.get(verb, b"550 Operation failed.\r\n"))
        if verb == b"QUIT":
            break


def redis_config_get(pattern):
    values = {
        "dir": "/var/lib/redis",
        "dbfilename": "dump.rdb",
        "requirepass": "",
        "save": "900 1 300 10",
    }
    key = pattern.decode("utf-8", "replace").lower()
    if key == "*":
        flat = []
        for name, val in values.items():
            flat.extend([name, val])
        return resp_array(flat)
    if key in values:
        return resp_array([key, values[key]])
    return b"*0\r\n"


async def redis(stream):
    port = stream.session.fields["destination_port"]
    while True:
        first = await stream.peek()
        if not first:
            break
        if is_tls_client_hello(first):
            raise ValueError("TLS ClientHello on plaintext port")
        line = await stream.line()
        if not line:
            break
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
            if (
                arguments[0].upper() in HTTP_METHODS
                and len(arguments) >= 3
                and arguments[2].upper().startswith(b"HTTP/")
            ):
                raise ValueError("HTTP request on Redis port")
            if not REDIS_INLINE_CMD_RE.match(arguments[0]):
                raise ValueError("invalid Redis command")
        if not arguments:
            raise ValueError("empty Redis command")
        command = arguments[0].upper()
        cmd_fields = {
            "command": command.decode("ascii", "replace"),
            "arg_count": len(arguments) - 1,
        }
        if len(arguments) > 1:
            cmd_fields["args"] = [
                arg.decode("utf-8", "replace")[:128] for arg in arguments[1:8]
            ]
        stream.session.emit("redis.command", **cmd_fields)
        if command == b"INFO":
            body = (
                b"# Server\r\n"
                b"redis_version:2.8.0\r\n"
                b"os:Linux 3.13.0 x86_64\r\n"
                b"arch_bits:64\r\n"
                + f"tcp_port:{port}\r\n".encode()
                + b"# Clients\r\nconnected_clients:1\r\n"
                b"# Replication\r\nrole:master\r\n"
            )
            reply = resp_bulk(body)
        elif command == b"PING":
            reply = resp_bulk(arguments[1]) if len(arguments) > 1 else b"+PONG\r\n"
        elif command in (b"GET", b"EVAL", b"EVALSHA"):
            reply = b"$-1\r\n"
        elif command == b"DBSIZE":
            reply = b":0\r\n"
        elif command == b"SCAN":
            reply = b"*2\r\n$1\r\n0\r\n*0\r\n"
        elif command == b"HELLO":
            reply = resp_array(
                ["server", "redis", "version", "2.8.0", "proto", "2", "role", "master"]
            )
        elif command in (b"KEYS", b"COMMAND"):
            reply = b"*0\r\n"
        elif (
            command == b"CONFIG"
            and len(arguments) > 1
            and arguments[1].upper() == b"GET"
        ):
            reply = redis_config_get(arguments[2]) if len(arguments) > 2 else b"*0\r\n"
        elif (
            command == b"MODULE"
            and len(arguments) > 1
            and arguments[1].upper() == b"LIST"
        ):
            reply = b"*0\r\n"
        elif (
            command == b"CLIENT"
            and len(arguments) > 1
            and arguments[1].upper() == b"LIST"
        ):
            reply = resp_bulk(b"")
        elif command in (
            b"AUTH",
            b"SET",
            b"SELECT",
            b"CLIENT",
            b"CONFIG",
            b"SLAVEOF",
            b"REPLICAOF",
            b"MODULE",
            b"SAVE",
            b"BGSAVE",
            b"FLUSHALL",
            b"FLUSHDB",
            b"QUIT",
        ):
            reply = b"+OK\r\n"
        else:
            reply = b"-ERR unknown command\r\n"
        await stream.send(reply)
        if command == b"QUIT":
            break


def _split_shell(text, separators):
    parts = []
    current = []
    quote = None
    depth = 0
    idx = 0
    while idx < len(text):
        ch = text[idx]
        if quote:
            current.append(ch)
            if ch == quote:
                quote = None
            idx += 1
            continue
        if ch in ("'", '"'):
            quote = ch
            current.append(ch)
            idx += 1
            continue
        if ch == "(":
            depth += 1
            current.append(ch)
            idx += 1
            continue
        if ch == ")" and depth > 0:
            depth -= 1
            current.append(ch)
            idx += 1
            continue
        matched = None
        if depth == 0:
            for sep in separators:
                if text.startswith(sep, idx):
                    matched = sep
                    break
        if matched:
            parts.append("".join(current).strip())
            current = []
            idx += len(matched)
        else:
            current.append(ch)
            idx += 1
    parts.append("".join(current).strip())
    return [part for part in parts if part]


def _strip_redirections(segment):
    return re.sub(r"\s+\d*>>?\s*/dev/null|\s+2>&1", "", segment).strip()


def _unquote(token):
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


def _fake_uname(args):
    flags = set()
    for arg in args:
        if arg.startswith("-"):
            flags.update(arg[1:])
    if not flags:
        return "Linux\n"
    if "a" in flags:
        return "Linux web01 3.13.0-24-generic #46-Ubuntu SMP x86_64 GNU/Linux\n"
    fields = []
    mapping = [
        ("s", "Linux"),
        ("n", "web01"),
        ("r", "3.13.0-24-generic"),
        ("v", "#46-Ubuntu SMP"),
        ("m", "x86_64"),
        ("p", "x86_64"),
        ("o", "GNU/Linux"),
    ]
    for flag, value in mapping:
        if flag in flags:
            fields.append(value)
    return (" ".join(fields) if fields else "Linux") + "\n"


def _tokenize(text):
    try:
        return shlex.split(text)
    except ValueError:
        return [_unquote(tok) for tok in text.split()]


def _apply_pipe_filter(data, stage):
    stage = _strip_redirections(stage)
    tokens = _tokenize(stage)
    if not tokens:
        return data
    cmd = tokens[0]
    args = tokens[1:]
    lines = data.splitlines()
    if cmd == "tr" and len(args) >= 2:
        if args[0] == "-d":
            chars = args[1].replace("\\n", "\n")
            return "".join(ch for ch in data if ch not in chars)
        src = args[0].replace("\\n", "\n")
        dst = args[1].replace("\\n", "\n")
        if len(src) == 1 and len(dst) == 1:
            return data.replace(src, dst)
        return data
    if cmd == "grep":
        flags = set()
        pattern = None
        for arg in args:
            if arg.startswith("-"):
                flags.update(arg[1:])
            elif pattern is None:
                pattern = _unquote(arg)
        if pattern is None:
            return data
        rx_flags = re.IGNORECASE if "i" in flags else 0
        try:
            rx = re.compile(pattern, rx_flags)
            matched = [line for line in lines if rx.search(line)]
        except re.error:
            matched = [line for line in lines if pattern in line]
        if "c" in flags:
            return f"{len(matched)}\n"
        return ("\n".join(matched) + "\n") if matched else ""
    if cmd == "head":
        count = 10
        for arg in args:
            if arg.startswith("-") and arg[1:].isdigit():
                count = int(arg[1:])
        return ("\n".join(lines[:count]) + "\n") if lines[:count] else ""
    if cmd == "wc" and "-l" in args:
        return f"{len(lines)}\n"
    if cmd == "cut":
        delim = "\t"
        field = 1
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg.startswith("-d") and len(arg) > 2:
                delim = _unquote(arg[2:])
            elif arg == "-d" and idx + 1 < len(args):
                delim = _unquote(args[idx + 1])
                idx += 1
            elif arg.startswith("-f") and len(arg) > 2:
                spec = arg[2:].rstrip("-")
                if spec.isdigit():
                    field = int(spec)
            elif arg == "-f" and idx + 1 < len(args):
                spec = args[idx + 1].rstrip("-")
                if spec.isdigit():
                    field = int(spec)
                idx += 1
            idx += 1
        out = []
        for line in lines:
            parts = line.split(delim)
            if len(parts) >= field:
                out.append(
                    delim.join(parts[field - 1 :])
                    if any(a.endswith("-") for a in args)
                    else parts[field - 1]
                )
        return ("\n".join(out) + "\n") if out else ""
    if cmd == "uniq":
        counts = []
        for line in lines:
            if counts and counts[-1][0] == line:
                counts[-1][1] += 1
            else:
                counts.append([line, 1])
        if "-c" in args:
            return "".join(f"{cnt:7d} {line}\n" for line, cnt in counts)
        return "".join(f"{line}\n" for line, _ in counts)
    return data


def _eval_simple(segment):
    segment = _strip_redirections(segment)
    if segment.startswith("(") and segment.endswith(")"):
        return fake_command(segment[1:-1]).decode("utf-8", "replace")
    if not segment:
        return ""
    tokens = _tokenize(segment)
    if not tokens:
        return ""
    cmd = tokens[0]
    args = tokens[1:]
    if cmd == "id":
        return "uid=0(root) gid=0(root) groups=0(root)\n"
    if cmd == "whoami":
        return "root\n"
    if cmd == "pwd":
        return "/root\n"
    if cmd == "hostname":
        return "web01\n"
    if cmd == "nproc":
        return "4\n"
    if cmd == "arch":
        return "x86_64\n"
    if cmd == "uname":
        return _fake_uname(args)
    if cmd == "lspci":
        return FAKE_LSPCI
    if cmd == "uptime":
        return " 12:00:01 up 47 days,  3:14,  1 user,  load average: 0.08, 0.03, 0.01\n"
    if cmd == "free":
        return (
            "             total       used       free     shared    buffers     cached\n"
            "Mem:       8175340    1420188    6755152      12480     184320     762100\n"
            "Swap:      2097148          0    2097148\n"
        )
    if cmd == "df":
        return (
            "Filesystem     1K-blocks    Used Available Use% Mounted on\n"
            "/dev/vda1       41284928 8412016  30775764  22% /\n"
        )
    if cmd == "ps":
        return (
            "  PID TTY          TIME CMD\n"
            "    1 ?        00:00:04 init\n"
            "  412 ?        00:00:01 sshd\n"
            "  819 ?        00:00:09 apache2\n"
            " 1204 pts/0    00:00:00 bash\n"
        )
    if cmd in ("ifconfig", "ip"):
        return (
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 192.0.2.10  netmask 255.255.255.0  broadcast 192.0.2.255\n"
        )
    if cmd == "ls":
        if any(a.startswith("-l") for a in args):
            return (
                "drwx------ 2 root root 4096 Nov  1 12:00 .\n"
                "-rw------- 1 root root  128 Nov  1 12:00 passwords.txt\n"
                "-rw-r--r-- 1 root root 4096 Nov  1 12:00 backup.tar.gz\n"
            )
        if "/" in args:
            return "bin  boot  dev  etc  home  lib  proc  root  sbin  tmp  usr  var\n"
        return "backup.tar.gz  passwords.txt\n"
    if cmd == "cat":
        if not args:
            return ""
        out = []
        for path in args:
            if path in FAKE_FILES:
                out.append(FAKE_FILES[path])
            else:
                out.append(f"cat: {path}: No such file or directory\n")
        return "".join(out)
    if cmd == "grep":
        flags = set()
        positional = []
        for arg in args:
            if arg.startswith("-"):
                flags.update(arg[1:])
            else:
                positional.append(_unquote(arg))
        if len(positional) >= 2 and positional[1] in FAKE_FILES:
            return _apply_pipe_filter(
                FAKE_FILES[positional[1]], shlex.join(["grep", *args[:-1]])
            )
        return ""
    if cmd == "head" and args:
        path = args[-1]
        if path in FAKE_FILES:
            return _apply_pipe_filter(
                FAKE_FILES[path], shlex.join(["head", *args[:-1]])
            )
        return ""
    if cmd == "which" or (cmd == "command" and args and args[0] == "-v"):
        targets = args[1:] if cmd == "command" else args
        return "".join(
            f"/usr/bin/{name}\n" for name in targets if name in FAKE_BINARIES
        )
    if cmd == "echo":
        rest = segment[len("echo") :].strip()
        if rest.startswith("-n "):
            return _unquote(rest[3:].strip())
        if rest.startswith("-e "):
            return _unquote(rest[3:].strip()) + "\n"
        return _unquote(rest) + "\n"
    if cmd in SILENT_NOOP_CMDS:
        return ""
    if cmd in ("wget", "curl", "tftp"):
        return ""
    return f"bash: {cmd}: command not found\n"


def _eval_pipeline(segment):
    stages = _split_shell(segment, ("|",))
    if not stages:
        return ""
    result = _eval_simple(stages[0])
    for stage in stages[1:8]:
        result = _apply_pipe_filter(result, stage)
    return result


def fake_command(command):
    command = command.strip()
    if not command:
        return b""
    segments = _split_shell(command, ("&&", ";"))[:32]
    output = []
    for segment in segments:
        alternatives = _split_shell(segment, ("||",))
        part = ""
        for alt in alternatives:
            part = _eval_pipeline(alt)
            if part:
                break
        output.append(part)
    return "".join(output)[:16384].encode("utf-8", "replace")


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

    def subsystem_requested(self, subsystem):
        self.session.emit("ssh.subsystem", subsystem=str(subsystem)[:128])
        return False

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
        self.client_version_logged = False
        self.password_attempts = 0

    def _record_client_version(self):
        if not self.session or self.client_version_logged:
            return
        version = self.connection.get_extra_info("client_version")
        if version:
            self.client_version_logged = True
            self.session.emit("ssh.handshake", client_version=str(version)[:256])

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
        self._record_client_version()
        if self.timer:
            self.timer.cancel()
        if self.session:
            self.session.finish()

    def begin_auth(self, username):
        self._record_client_version()
        return True

    def public_key_auth_supported(self):
        return True

    def validate_public_key(self, username, key):
        self._record_client_version()
        if self.session:
            payload = {
                "username": username,
                "algorithm": key.get_algorithm(),
                "fingerprint": key.get_fingerprint(),
                "public_key": key.export_public_key()
                .decode("ascii", "replace")
                .strip(),
            }
            self.session.capture(
                json.dumps(payload).encode(),
                event="ssh.pubkey",
                algorithm=payload["algorithm"],
                fingerprint=payload["fingerprint"],
            )
        return False

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        self._record_client_version()
        if not self.session:
            return False
        self.password_attempts += 1
        reject_first = (
            self.runtime.config.get("services", {})
            .get("ssh", {})
            .get("rejectFirstAttempts", 0)
        )
        canary = is_canary_password(password)
        accepted = not canary and self.password_attempts > reject_first
        extra = {"accepted": accepted}
        if canary:
            extra["rejected_reason"] = "canary_password"
        elif not accepted:
            extra["rejected_reason"] = "initial_attempt"
        captured = self.session.capture(
            json.dumps({"username": username, "password": password}).encode(),
            event="ssh.auth",
            **extra,
        )
        return bool(captured and accepted)

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        if self.session:
            self.session.emit(
                "ssh.forward_attempt",
                dest_host=str(dest_host)[:256],
                dest_port=int(dest_port),
                orig_host=str(orig_host)[:256],
                orig_port=int(orig_port),
            )
        return False

    def server_requested(self, listen_host, listen_port):
        if self.session:
            self.session.emit(
                "ssh.reverse_forward_attempt",
                listen_host=str(listen_host)[:256],
                listen_port=int(listen_port),
            )
        return False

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
