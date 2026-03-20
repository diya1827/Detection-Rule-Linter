from __future__ import annotations

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity


class MetadataCheck(BaseCheck):
    """Check that essential metadata fields are present."""

    REQUIRED_FIELDS = {
        "title": "Rules without a title are impossible to identify in alert queues.",
        "description": "Analysts need a description to understand what the rule detects without reading the logic.",
        "author": "No accountability — nobody knows who to ask about this rule.",
        "date": "No date means you can't tell if this rule is current or outdated.",
    }

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        for field_name, reason in self.REQUIRED_FIELDS.items():
            value = getattr(rule, field_name, None)
            if not value or (isinstance(value, str) and not value.strip()):
                findings.append(
                    Finding(
                        check_id=f"META_{field_name.upper()}",
                        severity=Severity.ERROR if field_name in ("title", "description") else Severity.WARNING,
                        category=Category.METADATA,
                        message=f"Missing '{field_name}' field. {reason}",
                        suggestion=f"Add a '{field_name}' field to the rule.",
                    )
                )

        # Check status field
        valid_statuses = {"experimental", "test", "stable", "deprecated", "unsupported"}
        if not rule.status:
            findings.append(
                Finding(
                    check_id="META_STATUS",
                    severity=Severity.WARNING,
                    category=Category.METADATA,
                    message="Missing 'status' field. Can't tell if this rule is production-ready or experimental.",
                    suggestion=f"Add a 'status' field. Valid values: {', '.join(sorted(valid_statuses))}.",
                )
            )
        elif rule.status not in valid_statuses:
            findings.append(
                Finding(
                    check_id="META_STATUS_INVALID",
                    severity=Severity.WARNING,
                    category=Category.METADATA,
                    message=f"Invalid status '{rule.status}'.",
                    suggestion=f"Use one of: {', '.join(sorted(valid_statuses))}.",
                )
            )

        return findings
