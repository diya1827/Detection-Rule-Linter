"""Threat-coverage analysis across a corpus of detection rules.

Where the per-rule checks ask "is this rule well-formed?", this asks a
threat-modeling question about the *whole rule set*: given the threats we care
about (a threat model of ATT&CK techniques), which are actually detected, and
which are blind spots? It also flags rules that map to no threat at all, since a
rule that can't be tied to a modelled behaviour can't be reasoned about.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from detlint.core.models import Rule
from detlint.knowledge.threat_model import (
    DEFAULT_THREAT_MODEL,
    normalize_technique,
    parent_technique,
)
from detlint.knowledge.attack import VALID_TECHNIQUE_PATTERN

import re

_TECHNIQUE_RE = re.compile(VALID_TECHNIQUE_PATTERN)


@dataclass
class TacticCoverage:
    """Coverage for one tactic (kill-chain phase) of the threat model."""

    tactic: str
    covered: list[str] = field(default_factory=list)
    uncovered: list[str] = field(default_factory=list)

    @property
    def total(self) -> int:
        return len(self.covered) + len(self.uncovered)


@dataclass
class CoverageResult:
    """The result of comparing a rule corpus against a threat model."""

    total_techniques: int
    covered_technique_count: int
    rules_scanned: int
    coverage_by_technique: dict[str, list[str]]  # technique -> covering rule names
    uncovered_techniques: list[str]              # modelled threats with 0 rules
    unmapped_rules: list[str]                     # rules with no technique tag
    by_tactic: list[TacticCoverage]

    @property
    def coverage_percentage(self) -> float:
        if self.total_techniques == 0:
            return 0.0
        return round(100 * self.covered_technique_count / self.total_techniques, 1)


def extract_technique_tags(rule: Rule) -> set[str]:
    """Normalised ATT&CK *technique* tags on a rule (tactics excluded)."""
    return {
        normalize_technique(t)
        for t in rule.tags
        if _TECHNIQUE_RE.match(str(t).lower())
    }


def _rule_name(rule: Rule) -> str:
    return rule.title or rule.file_path or "<unnamed rule>"


def analyze_coverage(
    rules: list[Rule],
    threat_model: dict[str, list[str]] | None = None,
) -> CoverageResult:
    """Compute threat coverage for a corpus of rules against a threat model.

    Matching is at parent-technique granularity: a rule tagged with a
    sub-technique (t1059.001) covers its parent (t1059) in the model, and a rule
    tagged with a parent covers modelled sub-techniques of it.
    """
    model = threat_model or DEFAULT_THREAT_MODEL

    # Map each modelled technique's parent -> the rules that cover it.
    parent_to_rules: dict[str, list[str]] = {}
    unmapped: list[str] = []
    for rule in rules:
        techniques = extract_technique_tags(rule)
        if not techniques:
            unmapped.append(_rule_name(rule))
            continue
        name = _rule_name(rule)
        for tech in techniques:
            parent_to_rules.setdefault(parent_technique(tech), []).append(name)

    coverage_by_technique: dict[str, list[str]] = {}
    uncovered: list[str] = []
    by_tactic: list[TacticCoverage] = []
    covered_count = 0
    total = 0

    for tactic, techniques in model.items():
        tc = TacticCoverage(tactic=tactic)
        for raw in techniques:
            tech = normalize_technique(raw)
            total += 1
            covering = sorted(set(parent_to_rules.get(parent_technique(tech), [])))
            coverage_by_technique[tech] = covering
            if covering:
                covered_count += 1
                tc.covered.append(tech)
            else:
                uncovered.append(tech)
                tc.uncovered.append(tech)
        by_tactic.append(tc)

    return CoverageResult(
        total_techniques=total,
        covered_technique_count=covered_count,
        rules_scanned=len(rules),
        coverage_by_technique=coverage_by_technique,
        uncovered_techniques=uncovered,
        unmapped_rules=unmapped,
        by_tactic=by_tactic,
    )
