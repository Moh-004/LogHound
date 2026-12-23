"""Load and validate detection rules from YAML files.

A rule file looks like:

    id: ssh-bruteforce
    title: SSH brute-force attempts
    severity: high
    mitre: {tactic: Credential Access, technique: T1110, technique_name: Brute Force}
    logsource: auth
    detection:
      selection:
        event_type: ssh_failed_login
      threshold:
        group_by: src_ip
        count: 5
        window_seconds: 60
      condition: selection

YAML is loaded with ``safe_load`` so a rule file can't construct arbitrary
Python objects.
"""

from __future__ import annotations

from pathlib import Path

import yaml

from loghound.model import Mitre, Rule, Severity, Threshold


class RuleError(ValueError):
    """Raised when a rule file is malformed."""


def load_rules(path: str) -> list[Rule]:
    """Load every ``.yml``/``.yaml`` file under a directory, or a single file."""
    p = Path(path)
    files = sorted(p.rglob("*.y*ml")) if p.is_dir() else [p]
    rules = []
    for file in files:
        try:
            raw = yaml.safe_load(file.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuleError(f"{file}: invalid YAML: {exc}") from exc
        if raw is None:
            continue
        rules.append(_build_rule(raw, str(file)))
    if not rules:
        raise RuleError(f"no rules found at {path}")
    return rules


def _build_rule(raw: dict, where: str) -> Rule:
    if not isinstance(raw, dict):
        raise RuleError(f"{where}: rule must be a mapping")
    for required in ("id", "title", "severity", "detection"):
        if required not in raw:
            raise RuleError(f"{where}: missing required field {required!r}")

    detection = raw["detection"]
    if not isinstance(detection, dict) or "condition" not in detection:
        raise RuleError(f"{where}: detection must be a mapping with a 'condition'")

    threshold = _build_threshold(detection.get("threshold"), where)
    mitre_raw = raw.get("mitre") or {}

    return Rule(
        id=str(raw["id"]),
        title=str(raw["title"]),
        severity=Severity.parse(str(raw["severity"])),
        detection=detection,
        condition=str(detection["condition"]),
        logsource=str(raw.get("logsource", "")),
        description=str(raw.get("description", "")),
        mitre=Mitre(
            tactic=str(mitre_raw.get("tactic", "")),
            technique=str(mitre_raw.get("technique", "")),
            technique_name=str(mitre_raw.get("technique_name", "")),
        ),
        threshold=threshold,
    )


def _build_threshold(raw: object, where: str) -> Threshold | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise RuleError(f"{where}: threshold must be a mapping")
    for required in ("group_by", "count", "window_seconds"):
        if required not in raw:
            raise RuleError(f"{where}: threshold missing {required!r}")
    try:
        return Threshold(
            group_by=str(raw["group_by"]),
            count=int(raw["count"]),
            window_seconds=float(raw["window_seconds"]),
        )
    except (TypeError, ValueError) as exc:
        raise RuleError(f"{where}: bad threshold value: {exc}") from exc
