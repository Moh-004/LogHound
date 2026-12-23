"""Format alerts as text or JSON."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from loghound.model import Alert, Severity

_ICON = {
    Severity.CRITICAL: "[CRIT]",
    Severity.HIGH: "[HIGH]",
    Severity.MEDIUM: "[MED ]",
    Severity.LOW: "[LOW ]",
}


def _when(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except (ValueError, OSError, OverflowError):
        return str(ts)


def to_text(alerts: list[Alert], rule_count: int, event_count: int) -> str:
    lines = [
        "=" * 64,
        "  LogHound detection report",
        "=" * 64,
        f"  {len(alerts)} alert(s) from {rule_count} rule(s) over {event_count} event(s)",
        "-" * 64,
    ]
    if not alerts:
        lines.append("  No detections.")
    for a in alerts:
        r = a.rule
        mitre = f"  ATT&CK {r.mitre.technique} {r.mitre.technique_name}".rstrip() if r.mitre.technique else ""
        lines.append(f"  {_ICON[r.severity]} {r.title}  ({r.id})")
        if mitre:
            lines.append(mitre)
        lines.append(f"       {_when(a.timestamp)} · {len(a.events)} event(s)")
        for ev in a.events[:3]:
            lines.append(f"         - {ev.raw or ev.fields}")
        if len(a.events) > 3:
            lines.append(f"         … and {len(a.events) - 3} more")
    lines.append("=" * 64)
    return "\n".join(lines)


def to_json(alerts: list[Alert]) -> str:
    data = [
        {
            "rule_id": a.rule.id,
            "title": a.rule.title,
            "severity": a.rule.severity.label,
            "mitre": {
                "tactic": a.rule.mitre.tactic,
                "technique": a.rule.mitre.technique,
                "technique_name": a.rule.mitre.technique_name,
            },
            "timestamp": a.timestamp,
            "event_count": len(a.events),
            "events": [e.fields for e in a.events],
        }
        for a in alerts
    ]
    return json.dumps(data, indent=2, default=str)
