from __future__ import annotations

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity


class WildcardCheck(BaseCheck):
    """Check for overly broad or redundant wildcard patterns."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        detection = rule.detection
        if not detection:
            return findings

        for key, value in detection.items():
            if key == "condition":
                continue
            if not isinstance(value, dict):
                continue

            # Iterate through each field in the selection
            for field_name, patterns in value.items():
                modifier = self._extract_modifier(field_name)
                patterns_list = patterns if isinstance(patterns, list) else [patterns]

                for pattern in patterns_list:
                    if not isinstance(pattern, str):
                        continue
                    findings.extend(
                        self._check_pattern(field_name, modifier, pattern)
                    )

        return findings

    def _extract_modifier(self, field_name: str) -> str | None:
        """Extract the Sigma modifier from a field name like 'CommandLine|contains'."""
        if "|" in field_name:
            return field_name.split("|", 1)[1]
        return None

    def _check_pattern(
        self, field_name: str, modifier: str | None, pattern: str
    ) -> list[Finding]:
        findings: list[Finding] = []
        base_field = field_name.split("|")[0]

        has_leading_wildcard = pattern.startswith("*")
        has_trailing_wildcard = pattern.endswith("*")
        inner_wildcards = pattern.strip("*").count("*")

        # Check: redundant wildcards with |contains modifier
        if modifier and "contains" in modifier:
            if has_leading_wildcard or has_trailing_wildcard:
                findings.append(
                    Finding(
                        check_id="WILD_REDUNDANT",
                        severity=Severity.WARNING,
                        category=Category.PERFORMANCE,
                        message=f"Field '{field_name}': pattern '{pattern}' uses wildcards with |contains modifier. The |contains modifier already does substring matching — the * characters are redundant.",
                        suggestion=f"Remove the * characters: change '{pattern}' to '{pattern.strip('*')}'.",
                    )
                )

        # Check: double wildcard (*value*) without a modifier
        if has_leading_wildcard and has_trailing_wildcard and modifier is None:
            findings.append(
                Finding(
                    check_id="WILD_DOUBLE",
                    severity=Severity.WARNING,
                    category=Category.PERFORMANCE,
                    message=f"Field '{base_field}': pattern '{pattern}' uses leading AND trailing wildcards. This forces a full substring scan on every event and is slow at scale.",
                    suggestion=f"Use the |contains modifier instead: '{base_field}|contains: {pattern.strip('*')}'.",
                )
            )

        # Check: leading wildcard (without trailing) and no modifier
        elif has_leading_wildcard and not has_trailing_wildcard and modifier is None:
            findings.append(
                Finding(
                    check_id="WILD_LEADING",
                    severity=Severity.INFO,
                    category=Category.PERFORMANCE,
                    message=f"Field '{base_field}': pattern '{pattern}' has a leading wildcard. Leading wildcards prevent index usage in most SIEMs.",
                    suggestion=f"Consider using |endswith modifier if matching suffixes.",
                )
            )

        # Check: excessive inner wildcards (e.g., *foo*bar*baz*)
        if inner_wildcards >= 2:
            findings.append(
                Finding(
                    check_id="WILD_EXCESSIVE",
                    severity=Severity.ERROR,
                    category=Category.PERFORMANCE,
                    message=f"Field '{base_field}': pattern '{pattern}' has {inner_wildcards + 1} wildcard segments. This is very expensive to evaluate and often indicates an overly complex pattern.",
                    suggestion="Break this into multiple simpler selections or use a more specific matching approach.",
                )
            )

        return findings
