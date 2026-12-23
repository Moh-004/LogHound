"""Rule loading plus an end-to-end run against the bundled rules and samples."""

from pathlib import Path

import pytest

from loghound.engine import run
from loghound.parsers import parse
from loghound.rules import RuleError, load_rules

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
SAMPLES = ROOT / "samples"


def test_bundled_rules_load():
    rules = load_rules(str(RULES))
    ids = {r.id for r in rules}
    assert {"ssh-bruteforce", "powershell-encoded", "new-local-admin"} <= ids


def test_missing_required_field(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("id: x\ntitle: y\n")  # no severity/detection
    with pytest.raises(RuleError):
        load_rules(str(bad))


def test_threshold_must_be_complete(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text(
        "id: x\ntitle: y\nseverity: high\ndetection:\n  selection: {a: b}\n"
        "  threshold: {group_by: ip, count: 5}\n  condition: selection\n"
    )
    with pytest.raises(RuleError):
        load_rules(str(bad))


def test_end_to_end_auth_log():
    rules = load_rules(str(RULES))
    events = parse((SAMPLES / "auth.log").read_text().splitlines(), "auth")
    alerts = run(rules, events)
    fired = {a.rule.id for a in alerts}
    assert "ssh-bruteforce" in fired
    assert "ssh-login-root" in fired


def test_end_to_end_process_log():
    rules = load_rules(str(RULES))
    events = parse((SAMPLES / "process.jsonl").read_text().splitlines(), "jsonl")
    fired = {a.rule.id for a in run(rules, events)}
    assert {"powershell-encoded", "new-local-admin", "curl-wget-to-tmp"} <= fired


def test_benign_line_does_not_alert():
    rules = load_rules(str(RULES))
    events = parse(['{"process":"notepad.exe","command_line":"notepad report.txt"}'], "jsonl")
    assert run(rules, events) == []
