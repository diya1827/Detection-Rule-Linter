from __future__ import annotations

from detlint.core.models import Finding, Report, Rule, Severity


# Points deducted per finding severity
SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.ERROR: 15,
    Severity.WARNING: 8,
    Severity.INFO: 3,
}


def score_findings(rule: Rule, findings: list[Finding]) -> Report:
    """Score a list of findings and produce a Report."""

    total_deductions = sum(
        SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings
    )

    score = max(0, 100 - total_deductions)

    return Report(
        rule=rule,
        findings=findings,
        score=score,
    )
