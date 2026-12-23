"""Matching a single event against a rule's detection blocks.

Two parts:

1. `block_matches` — does one named block (a dict of field conditions) match an
   event? Fields are ANDed together; a list of values for one field is ORed.
   Field modifiers like ``command_line|contains`` pick the comparison.

2. `evaluate_condition` — combine the per-block results using the rule's
   ``condition`` string (e.g. ``selection and not filter``). This is parsed with
   a tiny boolean expression evaluator rather than Python's ``eval``, so a rule
   file can never execute arbitrary code.
"""

from __future__ import annotations

import re

from loghound.model import Event


def block_matches(block: dict, event: Event) -> bool:
    for key, expected in block.items():
        field_name, _, modifier = key.partition("|")
        actual = event.fields.get(field_name)
        if not _field_matches(actual, expected, modifier):
            return False
    return True


def _field_matches(actual: object, expected: object, modifier: str) -> bool:
    # A list of expected values means "match any of these".
    if isinstance(expected, list):
        return any(_field_matches(actual, item, modifier) for item in expected)

    if actual is None:
        return False

    a = str(actual)
    e = str(expected)

    if modifier in ("", "equals"):
        return a == e
    if modifier == "contains":
        return e.lower() in a.lower()
    if modifier == "startswith":
        return a.lower().startswith(e.lower())
    if modifier == "endswith":
        return a.lower().endswith(e.lower())
    if modifier == "re":
        return re.search(e, a) is not None
    raise ValueError(f"unknown field modifier: {modifier!r}")


# ---- boolean condition evaluator -------------------------------------------

_TOKEN_RE = re.compile(r"\s*(\(|\)|\band\b|\bor\b|\bnot\b|[A-Za-z_][A-Za-z0-9_*]*)")


def _tokenize(condition: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    while pos < len(condition):
        m = _TOKEN_RE.match(condition, pos)
        if not m:
            if condition[pos].isspace():
                pos += 1
                continue
            raise ValueError(f"bad character in condition: {condition[pos]!r}")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def evaluate_condition(condition: str, block_results: dict[str, bool]) -> bool:
    """Evaluate e.g. 'selection and not filter' from per-block booleans.

    Supports ``and``, ``or``, ``not``, parentheses, ``1 of them`` / ``all of them``
    and wildcard block names like ``selection*``.
    """
    condition = condition.strip()
    if not condition or condition in ("them", "all of them", "1 of them", "any of them"):
        results = list(block_results.values())
        if condition in ("all of them",):
            return all(results)
        return any(results)  # default / "1 of them" / "any of them"

    tokens = _tokenize(condition)
    parser = _Parser(tokens, block_results)
    value = parser.parse_or()
    parser.expect_end()
    return value


class _Parser:
    def __init__(self, tokens: list[str], values: dict[str, bool]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.values = values

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str:
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def parse_or(self) -> bool:
        value = self.parse_and()
        while self._peek() == "or":
            self._next()
            value = self.parse_and() or value
        return value

    def parse_and(self) -> bool:
        value = self.parse_not()
        while self._peek() == "and":
            self._next()
            value = self.parse_not() and value
        return value

    def parse_not(self) -> bool:
        if self._peek() == "not":
            self._next()
            return not self.parse_not()
        return self.parse_atom()

    def parse_atom(self) -> bool:
        tok = self._peek()
        if tok == "(":
            self._next()
            value = self.parse_or()
            if self._peek() != ")":
                raise ValueError("unbalanced parentheses in condition")
            self._next()
            return value
        if tok is None or tok in ("and", "or", "not", ")"):
            raise ValueError("unexpected token in condition")
        self._next()
        return self._resolve(tok)

    def _resolve(self, name: str) -> bool:
        if name.endswith("*"):
            prefix = name[:-1]
            matches = [v for k, v in self.values.items() if k.startswith(prefix)]
            return any(matches)
        return self.values.get(name, False)

    def expect_end(self) -> None:
        if self.pos != len(self.tokens):
            raise ValueError("trailing tokens in condition")


def all_blocks(detection: dict, event: Event) -> dict[str, bool]:
    """Evaluate every named block (anything except 'condition'/'threshold')."""
    reserved = {"condition", "threshold"}
    return {
        name: block_matches(block, event)
        for name, block in detection.items()
        if name not in reserved and isinstance(block, dict)
    }


def event_matches(detection: dict, condition: str, event: Event) -> bool:
    return evaluate_condition(condition, all_blocks(detection, event))
