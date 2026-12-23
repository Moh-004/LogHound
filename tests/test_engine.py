from loghound.engine import run
from loghound.model import Event, Rule, Severity, Threshold


def ev(ts, **fields):
    return Event(timestamp=ts, source="t", fields=fields)


def simple_rule():
    return Rule(
        id="r1", title="root login", severity=Severity.MEDIUM,
        detection={"selection": {"event_type": "ssh_login", "user": "root"}, "condition": "selection"},
        condition="selection",
    )


def threshold_rule(count=5, window=60):
    return Rule(
        id="bf", title="brute force", severity=Severity.HIGH,
        detection={"selection": {"event_type": "ssh_failed_login"}, "condition": "selection"},
        condition="selection",
        threshold=Threshold(group_by="src_ip", count=count, window_seconds=window),
    )


def test_simple_rule_one_alert_per_match():
    events = [ev(1, event_type="ssh_login", user="root"), ev(2, event_type="ssh_login", user="bob")]
    alerts = run([simple_rule()], events)
    assert len(alerts) == 1
    assert alerts[0].events[0].fields["user"] == "root"


def test_threshold_fires_at_count():
    events = [ev(i, event_type="ssh_failed_login", src_ip="1.2.3.4") for i in range(5)]
    alerts = run([threshold_rule(count=5, window=60)], events)
    assert len(alerts) == 1
    assert len(alerts[0].events) == 5


def test_threshold_not_reached():
    events = [ev(i, event_type="ssh_failed_login", src_ip="1.2.3.4") for i in range(4)]
    assert run([threshold_rule(count=5)], events) == []


def test_threshold_respects_time_window():
    # Five attempts, but spread over 5 minutes — never 5 within 60s.
    events = [ev(i * 90, event_type="ssh_failed_login", src_ip="1.2.3.4") for i in range(5)]
    assert run([threshold_rule(count=5, window=60)], events) == []


def test_threshold_groups_by_ip():
    events = []
    for ip in ("1.1.1.1", "2.2.2.2"):
        events += [ev(i, event_type="ssh_failed_login", src_ip=ip) for i in range(5)]
    alerts = run([threshold_rule(count=5, window=60)], events)
    assert len(alerts) == 2  # one per IP


def test_threshold_fires_once_per_group():
    events = [ev(i, event_type="ssh_failed_login", src_ip="1.2.3.4") for i in range(20)]
    alerts = run([threshold_rule(count=5, window=600)], events)
    assert len(alerts) == 1


def test_alerts_sorted_by_time():
    events = [ev(5, event_type="ssh_login", user="root"), ev(1, event_type="ssh_login", user="root")]
    alerts = run([simple_rule()], events)
    assert alerts[0].timestamp <= alerts[1].timestamp
