from __future__ import annotations

from abc import ABC, abstractmethod

from detlint.core.models import Finding, Rule


class BaseCheck(ABC):
    """Interface that every lint check implements."""

    @abstractmethod
    def run(self, rule: Rule) -> list[Finding]:
        """Run this check against a rule and return findings."""
        ...
