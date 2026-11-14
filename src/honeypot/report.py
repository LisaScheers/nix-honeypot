"""Summarize JSONL evidence without interpreting or executing captured payloads."""

import argparse
import gzip
import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path


def summarize(files, since=None):
    protocols, sources, events = Counter(), Counter(), Counter()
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
                if event in ("connection", "connection_rejected"):
                    attempts += 1
                    rejected += event == "connection_rejected"
                    protocols[str(record.get("protocol", "unknown"))] += 1
                    sources[str(record.get("source_ip", "unknown"))] += 1
    return {
        "records": records,
        "connection_attempts": attempts,
        "rejected_connections": rejected,
        "captured_bytes": captured_bytes,
        "first_seen": first.isoformat() if first else None,
        "last_seen": last.isoformat() if last else None,
        "connections_by_protocol": dict(protocols.most_common()),
        "top_sources": dict(sources.most_common(20)),
        "events": dict(events.most_common()),
        "malformed_records": malformed,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--since", help="Inclusive ISO 8601 timestamp with timezone")
    parser.add_argument("--log-directory", type=Path, default=Path("/var/log/honeypot"))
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
        print(json.dumps(summarize(files, since), indent=2, ensure_ascii=True))
    except OSError as exc:
        print(f"honeypot-report: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc


if __name__ == "__main__":
    main()
