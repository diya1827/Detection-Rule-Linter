from __future__ import annotations

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity


class FalsePositiveCheck(BaseCheck):
    """Check that the rule provides false positive guidance."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        if not rule.falsepositives:
            findings.append(
                Finding(
                    check_id="FP_MISSING",
                    severity=Severity.WARNING,
                    category=Category.METADATA,
                    message="No 'falsepositives' field. Analysts won't know what benign activity might trigger this rule.",
                    suggestion="Add a 'falsepositives' section listing known benign triggers (e.g., 'Legitimate admin scripts').",
                )
            )
            return findings

        # Check for low-effort entries
        low_effort = {"unknown", "none", "n/a", "tbd", "todo", "possible"}
        for fp in rule.falsepositives:
            if fp.strip().lower() in low_effort:
                findings.append(
                    Finding(
                        check_id="FP_LOW_EFFORT",
                        severity=Severity.INFO,
                        category=Category.METADATA,
                        message=f"False positive entry '{fp}' is not helpful. It doesn't tell analysts what to look for.",
                        suggestion="Describe specific benign scenarios, e.g., 'IT admin running remote management tools during maintenance windows'.",
                    )
                )

        return findings
