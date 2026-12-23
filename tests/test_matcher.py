import pytest

from loghound.matcher import block_matches, evaluate_condition, event_matches
from loghound.model import Event


def ev(**fields):
    return Event(timestamp=0.0, source="t", fields=fields)


# ---- field matching ----

def test_equality_and_contains():
    e = ev(process="powershell.exe", command_line="powershell -enc ABC")
    assert block_matches({"process": "powershell.exe"}, e)
    assert block_matches({"command_line|contains": "-enc"}, e)
    assert not block_matches({"command_line|contains": "mimikatz"}, e)


def test_startswith_endswith_regex():
    e = ev(path="/usr/bin/curl")
    assert block_matches({"path|endswith": "curl"}, e)
    assert block_matches({"path|startswith": "/usr"}, e)
    assert block_matches({"path|re": r"/bin/\w+"}, e)


def test_list_value_is_or():
    e = ev(process="wget")
    assert block_matches({"process": ["curl", "wget"]}, e)
    assert not block_matches({"process": ["curl", "nc"]}, e)


def test_missing_field_never_matches():
    assert not block_matches({"nope": "x"}, ev(a="b"))


def test_all_fields_must_match():
    e = ev(a="1", b="2")
    assert block_matches({"a": "1", "b": "2"}, e)
    assert not block_matches({"a": "1", "b": "3"}, e)


def test_unknown_modifier_raises():
    with pytest.raises(ValueError):
        block_matches({"a|wat": "x"}, ev(a="x"))


# ---- condition evaluation ----

@pytest.mark.parametrize(
    "cond,values,expected",
    [
        ("selection", {"selection": True}, True),
        ("selection and filter", {"selection": True, "filter": False}, False),
        ("selection and not filter", {"selection": True, "filter": False}, True),
        ("a or b", {"a": False, "b": True}, True),
        ("(a or b) and c", {"a": True, "b": False, "c": False}, False),
        ("not a", {"a": False}, True),
        ("sel*", {"sel1": False, "sel2": True}, True),
        ("all of them", {"a": True, "b": False}, False),
        ("1 of them", {"a": True, "b": False}, True),
    ],
)
def test_condition_evaluation(cond, values, expected):
    assert evaluate_condition(cond, values) is expected


def test_condition_rejects_injection():
    # A condition string can never execute code: unknown characters are rejected.
    with pytest.raises(ValueError):
        evaluate_condition("__import__('os').system('x')", {})


def test_event_matches_combines_blocks():
    detection = {
        "selection": {"process|endswith": "powershell.exe"},
        "flags": {"command_line|contains": "-enc"},
        "condition": "selection and flags",
    }
    hit = ev(process="x\\powershell.exe", command_line="p -enc AA")
    miss = ev(process="x\\powershell.exe", command_line="p -file a.ps1")
    assert event_matches(detection, "selection and flags", hit)
    assert not event_matches(detection, "selection and flags", miss)
