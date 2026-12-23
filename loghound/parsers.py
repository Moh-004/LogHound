"""Turn raw log lines into normalised :class:`Event` objects.

Two formats are supported out of the box:

- **jsonl** — one JSON object per line (modern structured logs). Any field is
  available to rules; a ``timestamp`` field is parsed if present.
- **auth** — Linux ``/var/log/auth.log`` style syslog lines, from which SSH
  login successes and failures are extracted.

Adding a new source is just another function that yields Events.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from datetime import datetime, timezone

from loghound.model import Event

# "Dec 23 11:05:17 host sshd[1123]: Failed password for invalid user admin from 10.0.0.5 port 1"
_AUTH_RE = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d\d:\d\d:\d\d)\s+\S+\s+"
    r"(?P<proc>\w+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)
_SSH_FAIL_RE = re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
_SSH_OK_RE = re.compile(r"Accepted \S+ for (?P<user>\S+) from (?P<ip>\S+)")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def parse_jsonl(lines: list[str]) -> Iterator[Event]:
    for i, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(obj, dict):
            continue
        ts = _parse_timestamp(obj.get("timestamp") or obj.get("time") or obj.get("ts"), i)
        yield Event(timestamp=ts, source="jsonl", fields=obj, raw=line)


def parse_auth(lines: list[str], year: int = 2026) -> Iterator[Event]:
    for i, line in enumerate(lines):
        line = line.rstrip("\n")
        m = _AUTH_RE.match(line)
        if not m:
            continue
        ts = _syslog_time(m["month"], m["day"], m["time"], year, i)
        fields: dict[str, object] = {"process": m["proc"], "message": m["msg"]}

        fail = _SSH_FAIL_RE.search(m["msg"])
        ok = _SSH_OK_RE.search(m["msg"])
        if fail:
            fields.update(event_type="ssh_failed_login", user=fail["user"], src_ip=fail["ip"])
        elif ok:
            fields.update(event_type="ssh_login", user=ok["user"], src_ip=ok["ip"])

        yield Event(timestamp=ts, source="auth", fields=fields, raw=line)


PARSERS = {"jsonl": parse_jsonl, "auth": parse_auth}


def parse(lines: list[str], fmt: str) -> list[Event]:
    if fmt not in PARSERS:
        raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(PARSERS)}")
    return list(PARSERS[fmt](lines))


def _parse_timestamp(value: object, fallback_index: int) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip().replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(text).timestamp()
        except ValueError:
            pass
    # No usable timestamp: space events one second apart so ordering is stable.
    return float(fallback_index)


def _syslog_time(month: str, day: str, time: str, year: int, fallback_index: int) -> float:
    try:
        dt = datetime.strptime(f"{year} {month} {int(day):02d} {time}", "%Y %b %d %H:%M:%S")
        return dt.replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return float(fallback_index)
