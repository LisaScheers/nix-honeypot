"""Summarize JSONL evidence without interpreting or executing captured payloads."""

import argparse
import base64
import gzip
import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

PROBE_PATTERNS = (
    (
        "wordpress_recon",
        re.compile(r"/xmlrpc\.php|/wp-login\.php|/wp-json/|rest_route=/wp/", re.I),
    ),
    ("webshell_hunting", re.compile(r"GET\s+/(?:web)?shell(?:\.php)?(?:\s|\?)", re.I)),
    (
        "apache_cgi_traversal",
        re.compile(r"/cgi-bin/.*(?:\.\.|%2e|%252e|%%32%65)", re.I),
    ),
    (
        "secrets_and_vcs",
        re.compile(
            r"/\.env|/\.git/|/\.svn/|/\.aws/|aws_credentials|secrets\.yml|config\.json",
            re.I,
        ),
    ),
    (
        "open_proxy",
        re.compile(r"^(?:CONNECT\s|(?:GET|POST)\s+https?://)", re.I),
    ),
    (
        "ai_mcp_discovery",
        re.compile(
            r"^(?:GET|POST)\s+/(?:api/)?(?:mcp|sse|v1/models)\b|/console/api/setup",
            re.I,
        ),
    ),
    (
        "vite_dev_server",
        re.compile(r"/@fs/|/@id/__vite-browser-external|/@vite/client", re.I),
    ),
    (
        "react_rsc",
        re.compile(r"Next-Action:|WebKitFormBoundaryx8jO2oVc6SWP3Sad|/_rsc\b", re.I),
    ),
    ("phpunit_rce", re.compile(r"eval-stdin\.php", re.I)),
    ("langflow_rce", re.compile(r"/api/v1/validate/code", re.I)),
    (
        "iot_and_legacy",
        re.compile(
            r"/SDK/webLanguage|/onvif/device_service|RetrieveServiceContent|Mozi\.|queuejumper",
            re.I,
        ),
    ),
    ("redis_lua_probe", re.compile(r"package\.loadlib", re.I)),
)
CLEAN_CMD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,31}$")


def _is_tls_payload(record):
    b64 = record.get("payload_base64")
    if not isinstance(b64, str) or len(b64) < 4:
        return False
    try:
        raw = base64.b64decode(b64[:8], validate=False)
    except ValueError:
        return False
    return len(raw) >= 3 and raw[0] == 0x16 and raw[1] == 0x03 and raw[2] <= 0x04


def _extract_http_headers(payload_text):
    host = user_agent = None
    lines = payload_text.splitlines()
    if not lines or " HTTP/" not in lines[0]:
        return host, user_agent
    for line in lines[1:25]:
        if not line:
            break
        name, sep, value = line.partition(":")
        if not sep:
            continue
        key = name.strip().lower()
        if key == "host" and host is None:
            host = value.strip()[:256]
        elif key == "user-agent" and user_agent is None:
            user_agent = value.strip()[:512]
    return host, user_agent


def summarize(files, since=None):
    protocols, sources, events = Counter(), Counter(), Counter()
    daily = Counter()
    sources_by_protocol = defaultdict(set)
    protocol_errors = Counter()
    probe_categories = Counter()
    http_methods, http_targets, http_hosts, http_uas = (
        Counter(),
        Counter(),
        Counter(),
        Counter(),
    )
    ssh_commands, ssh_clients = Counter(), Counter()
    ssh_auth = ssh_accepted = ssh_rejected = ssh_pubkeys = ssh_forwards = 0
    redis_commands, ftp_commands = Counter(), Counter()
    structured_http_sessions = set()
    fallback_http_headers = {}
    captured_bytes = malformed = records = attempts = rejected = 0
    first = last = None

    for file_path in files:
        opener = gzip.open if str(file_path).endswith(".gz") else open
        with opener(file_path, "rt", encoding="utf-8") as source:
            for line in source:
                try:
                    record = json.loads(line)
                    timestamp = datetime.fromisoformat(record["timestamp"])
                    if timestamp.tzinfo is None:
                        raise ValueError("timestamp needs timezone")
                    event = record["event"]
                    if not isinstance(event, str):
                        raise ValueError("invalid event")
                    size = record.get("payload_bytes", 0)
                    if not isinstance(size, int) or size < 0:
                        raise ValueError("invalid payload size")
                except (ValueError, KeyError, TypeError):
                    malformed += 1
                    continue
                if since and timestamp < since:
                    continue
                records += 1
                events[event] += 1
                captured_bytes += size
                first = min(first, timestamp) if first else timestamp
                last = max(last, timestamp) if last else timestamp

                proto = str(record.get("protocol", "unknown"))
                if event in ("connection", "connection_rejected"):
                    attempts += 1
                    rejected += event == "connection_rejected"
                    protocols[proto] += 1
                    src_ip = str(record.get("source_ip", "unknown"))
                    sources[src_ip] += 1
                    sources_by_protocol[proto].add(src_ip)
                    daily[timestamp.date().isoformat()] += 1
                elif event == "protocol_error":
                    detail = str(record.get("detail", "unknown"))[:128]
                    protocol_errors[detail] += 1
                elif event == "http.request":
                    method = record.get("method")
                    target = record.get("target")
                    if isinstance(method, str):
                        http_methods[method] += 1
                    if isinstance(target, str):
                        http_targets[target[:128]] += 1
                    host = record.get("host")
                    ua = record.get("user_agent")
                    if isinstance(host, str) and host:
                        http_hosts[host] += 1
                        structured_http_sessions.add(record.get("session_id"))
                    if isinstance(ua, str) and ua:
                        http_uas[ua] += 1
                        structured_http_sessions.add(record.get("session_id"))
                elif event == "ssh.auth":
                    ssh_auth += 1
                    accepted = record.get("accepted")
                    if accepted is True:
                        ssh_accepted += 1
                    elif accepted is False:
                        ssh_rejected += 1
                elif event == "ssh.pubkey":
                    ssh_pubkeys += 1
                elif event in ("ssh.forward_attempt", "ssh.reverse_forward_attempt"):
                    ssh_forwards += 1
                elif event == "ssh.handshake":
                    version = record.get("client_version")
                    if isinstance(version, str) and version:
                        ssh_clients[version] += 1
                elif event == "ssh.command":
                    cmd = record.get("command")
                    if isinstance(cmd, str) and cmd.strip():
                        ssh_commands[cmd.strip()[:160]] += 1
                elif event == "redis.command":
                    cmd = record.get("command")
                    if isinstance(cmd, str) and CLEAN_CMD_RE.match(cmd):
                        redis_commands[cmd.upper()] += 1
                elif event == "ftp.command":
                    cmd = record.get("command")
                    if (
                        isinstance(cmd, str)
                        and CLEAN_CMD_RE.match(cmd)
                        and len(cmd) <= 8
                    ):
                        ftp_commands[cmd.upper()] += 1
                elif event == "payload":
                    if _is_tls_payload(record):
                        probe_categories["tls_on_plaintext"] += 1
                        continue
                    text = record.get("payload_text")
                    if isinstance(text, str) and text:
                        for name, pattern in PROBE_PATTERNS:
                            if pattern.search(text):
                                probe_categories[name] += 1
                        if proto == "http":
                            sid = record.get("session_id")
                            if sid and sid not in fallback_http_headers:
                                host, ua = _extract_http_headers(text)
                                if host or ua:
                                    fallback_http_headers[sid] = (host, ua)

    for sid, (host, ua) in fallback_http_headers.items():
        if sid in structured_http_sessions:
            continue
        if host:
            http_hosts[host] += 1
        if ua:
            http_uas[ua] += 1

    return {
        "records": records,
        "connection_attempts": attempts,
        "rejected_connections": rejected,
        "unique_sources": len(sources),
        "unique_sources_by_protocol": {
            proto: len(ips) for proto, ips in sorted(sources_by_protocol.items())
        },
        "captured_bytes": captured_bytes,
        "first_seen": first.isoformat() if first else None,
        "last_seen": last.isoformat() if last else None,
        "connections_by_protocol": dict(protocols.most_common()),
        "daily_connections": dict(sorted(daily.items())),
        "top_sources": dict(sources.most_common(20)),
        "events": dict(events.most_common()),
        "protocol_errors": dict(protocol_errors.most_common(15)),
        "probe_categories": dict(probe_categories.most_common()),
        "http": {
            "methods": dict(http_methods.most_common(15)),
            "top_targets": dict(http_targets.most_common(20)),
            "top_hosts": dict(http_hosts.most_common(20)),
            "top_user_agents": dict(http_uas.most_common(20)),
        },
        "ssh": {
            "auth_attempts": ssh_auth,
            "accepted_auths": ssh_accepted,
            "rejected_auths": ssh_rejected,
            "pubkey_attempts": ssh_pubkeys,
            "forward_attempts": ssh_forwards,
            "top_client_versions": dict(ssh_clients.most_common(20)),
            "top_commands": dict(ssh_commands.most_common(20)),
        },
        "redis": {"top_commands": dict(redis_commands.most_common(20))},
        "ftp": {"top_commands": dict(ftp_commands.most_common(20))},
        "malformed_records": malformed,
    }


def format_text(report):
    lines = [
        f"Window: {report['first_seen']} .. {report['last_seen']}",
        (
            f"Connections: {report['connection_attempts']} "
            f"(unique IPs: {report['unique_sources']}, "
            f"rejected: {report['rejected_connections']}, "
            f"bytes: {report['captured_bytes']:,})"
        ),
        "Protocols: "
        + ", ".join(
            f"{proto}={count}"
            for proto, count in report["connections_by_protocol"].items()
        ),
    ]
    if report["probe_categories"]:
        lines.append("Probe categories:")
        for cat, count in report["probe_categories"].items():
            lines.append(f"  {count:6d}  {cat}")
    if report["top_sources"]:
        lines.append("Top sources:")
        for ip, count in list(report["top_sources"].items())[:10]:
            lines.append(f"  {count:6d}  {ip}")
    if report["ssh"]["top_commands"]:
        lines.append("SSH commands:")
        for cmd, count in list(report["ssh"]["top_commands"].items())[:10]:
            lines.append(f"  {count:6d}  {cmd}")
    if report["protocol_errors"]:
        lines.append("Protocol errors:")
        for err, count in list(report["protocol_errors"].items())[:10]:
            lines.append(f"  {count:6d}  {err}")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--since", help="Inclusive ISO 8601 timestamp with timezone")
    parser.add_argument("--log-directory", type=Path, default=Path("/var/log/honeypot"))
    parser.add_argument("--format", choices=("json", "text"), default="json")
    arguments = parser.parse_args()
    since = None
    if arguments.since:
        try:
            since = datetime.fromisoformat(arguments.since)
            if since.tzinfo is None:
                raise ValueError("include a timezone, for example +00:00")
        except ValueError as exc:
            parser.error(str(exc))
    files = arguments.files or sorted(arguments.log_directory.glob("events.jsonl*"))
    if not files:
        parser.error("no event logs found")
    try:
        report = summarize(files, since)
        if arguments.format == "text":
            print(format_text(report))
        else:
            print(json.dumps(report, indent=2, ensure_ascii=True))
    except OSError as exc:
        print(f"honeypot-report: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
