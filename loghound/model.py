"""Core data structures for LogHound."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.title()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            raise ValueError(f"unknown severity: {value!r}") from exc


@dataclass(frozen=True)
class Event:
    """One normalised log line.

    `fields` holds the parsed key/values a rule matches against; `timestamp`
    is epoch seconds; `raw` is the original line, kept for the alert output.
    """

    timestamp: float
    source: str
    fields: dict[str, object]
    raw: str = ""


@dataclass(frozen=True)
class Mitre:
    tactic: str = ""
    technique: str = ""
    technique_name: str = ""


@dataclass(frozen=True)
class Threshold:
    group_by: str
    count: int
    window_seconds: float


@dataclass
class Rule:
    id: str
    title: str
    severity: Severity
    detection: dict  # named blocks, e.g. {"selection": {...}, "filter": {...}}
    condition: str
    logsource: str = ""
    description: str = ""
    mitre: Mitre = field(default_factory=Mitre)
    threshold: Threshold | None = None


@dataclass
class Alert:
    rule: Rule
    events: list[Event]  # the event(s) that triggered it

    @property
    def timestamp(self) -> float:
        return self.events[-1].timestamp if self.events else 0.0
