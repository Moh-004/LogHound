"""Run rules over a list of events and produce alerts.

Two kinds of rule:

- **Simple rules** fire one alert per matching event.
- **Threshold rules** fire when the same group (e.g. one source IP) produces
  ``count`` matching events inside a sliding ``window_seconds`` — this is how
  brute-force and other "N times in a row" detections work. Each group fires at
  most once, on the event that first crosses the threshold.
"""

from __future__ import annotations

from collections import defaultdict, deque

from loghound.matcher import event_matches
from loghound.model import Alert, Event, Rule


def run(rules: list[Rule], events: list[Event]) -> list[Alert]:
    ordered = sorted(events, key=lambda e: e.timestamp)
    alerts: list[Alert] = []
    for rule in rules:
        if rule.threshold:
            alerts.extend(_run_threshold(rule, ordered))
        else:
            alerts.extend(_run_simple(rule, ordered))
    alerts.sort(key=lambda a: (a.timestamp, -int(a.rule.severity)))
    return alerts


def _run_simple(rule: Rule, events: list[Event]) -> list[Alert]:
    return [
        Alert(rule=rule, events=[event])
        for event in events
        if event_matches(rule.detection, rule.condition, event)
    ]


def _run_threshold(rule: Rule, events: list[Event]) -> list[Alert]:
    th = rule.threshold
    if th is None:  # only called for threshold rules, but never trust it silently
        return []
    windows: dict[object, deque[Event]] = defaultdict(deque)
    fired: set[object] = set()
    alerts: list[Alert] = []

    for event in events:
        if not event_matches(rule.detection, rule.condition, event):
            continue
        key = event.fields.get(th.group_by)
        if key is None:
            continue

        window = windows[key]
        window.append(event)
        # Drop anything older than the window relative to the newest event.
        while window and event.timestamp - window[0].timestamp > th.window_seconds:
            window.popleft()

        if len(window) >= th.count and key not in fired:
            fired.add(key)
            alerts.append(Alert(rule=rule, events=list(window)))

    return alerts
