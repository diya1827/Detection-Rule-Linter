from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(Enum):
    """Severity of a lint finding."""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class Category(Enum):
    """Category a lint check belongs to."""

    METADATA = "metadata"
    LOGIC = "logic"
    PERFORMANCE = "performance"
    EVASION = "evasion"


@dataclass
class LogSource:
    """Sigma log source definition."""

    category: str | None = None
    product: str | None = None
    service: str | None = None


@dataclass
class Rule:
    """Normalized representation of a parsed detection rule."""

    # --- metadata ---
    title: str | None = None
    description: str | None = None
    author: str | None = None
    date: str | None = None
    status: str | None = None
    level: str | None = None
    references: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    falsepositives: list[str] = field(default_factory=list)

    # --- detection ---
    logsource: LogSource = field(default_factory=LogSource)
    detection: dict[str, Any] = field(default_factory=dict)

    # --- source info ---
    raw: dict[str, Any] = field(default_factory=dict)
    file_path: str | None = None


@dataclass
class Finding:
    """A single issue found by a lint check."""

    check_id: str  # e.g. "META_001"
    severity: Severity
    category: Category
    message: str
    suggestion: str = ""
    line: int | None = None


@dataclass
class Report:
    """Complete lint report for a single rule."""

    rule: Rule
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
