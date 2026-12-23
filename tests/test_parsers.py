from loghound.parsers import parse, parse_auth, parse_jsonl


def test_jsonl_parses_fields_and_timestamp():
    lines = ['{"timestamp":"2026-12-23T11:10:00Z","process":"net.exe","command_line":"net user"}']
    events = list(parse_jsonl(lines))
    assert len(events) == 1
    assert events[0].fields["process"] == "net.exe"
    assert events[0].timestamp > 0


def test_jsonl_skips_bad_lines():
    lines = ["not json", "", '{"a":1}', "[1,2,3]"]
    events = list(parse_jsonl(lines))
    assert len(events) == 1  # only the object line


def test_auth_extracts_failed_login():
    line = (
        "Dec 23 11:05:10 web01 sshd[1123]: Failed password for invalid "
        "user admin from 203.0.113.45 port 51000 ssh2"
    )
    e = list(parse_auth([line]))[0]
    assert e.fields["event_type"] == "ssh_failed_login"
    assert e.fields["user"] == "admin"
    assert e.fields["src_ip"] == "203.0.113.45"


def test_auth_extracts_successful_login():
    line = "Dec 23 11:06:30 web01 sshd[1130]: Accepted password for root from 10.0.0.1 port 5 ssh2"
    e = list(parse_auth([line]))[0]
    assert e.fields["event_type"] == "ssh_login"
    assert e.fields["user"] == "root"


def test_parse_dispatch_and_unknown_format():
    assert parse(['{"a":1}'], "jsonl")
    try:
        parse([], "nope")
        raise AssertionError("expected ValueError")
    except ValueError:
        pass
