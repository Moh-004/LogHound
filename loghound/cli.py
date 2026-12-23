"""Command line: ``loghound run --rules rules/ --logs sample.log --format auth``."""

from __future__ import annotations

import argparse
import sys

from loghound.engine import run
from loghound.parsers import PARSERS, parse
from loghound.report import to_json, to_text
from loghound.rules import RuleError, load_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="loghound", description="Run detection rules over log files.")
    sub = parser.add_subparsers(dest="command", required=True)

    run_cmd = sub.add_parser("run", help="run rules against a log file")
    run_cmd.add_argument("--rules", required=True, help="a rule file or a directory of them")
    run_cmd.add_argument("--logs", required=True, help="the log file to scan")
    run_cmd.add_argument("--format", choices=sorted(PARSERS), default="jsonl", help="log format")
    run_cmd.add_argument("--json", action="store_true", help="output JSON")
    run_cmd.add_argument("--fail-on-alert", action="store_true", help="exit 1 if any alert fires")

    list_cmd = sub.add_parser("list", help="list the loaded rules")
    list_cmd.add_argument("--rules", required=True, help="a rule file or directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    try:
        rules = load_rules(args.rules)
    except (RuleError, OSError) as exc:
        print(f"error loading rules: {exc}", file=sys.stderr)
        return 2

    if args.command == "list":
        for r in sorted(rules, key=lambda r: r.id):
            tech = f" [{r.mitre.technique}]" if r.mitre.technique else ""
            print(f"{r.severity.label:<8} {r.id:<22} {r.title}{tech}")
        return 0

    try:
        with open(args.logs, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError as exc:
        print(f"error reading logs: {exc}", file=sys.stderr)
        return 2

    events = parse(lines, args.format)
    alerts = run(rules, events)
    print(to_json(alerts) if args.json else to_text(alerts, len(rules), len(events)))

    if args.fail_on_alert and alerts:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
