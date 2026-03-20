from __future__ import annotations

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity

# Fields where values are known to vary in case (primarily Windows)
CASE_VARIABLE_FIELDS = {
    "commandline", "command_line", "cmd",
    "image", "parentimage", "parent_image",
    "targetfilename", "target_filename", "filename",
    "sourceimage", "source_image",
    "destinationhostname", "destination_hostname",
    "user", "username", "user_name",
    "originalfilename", "original_file_name",
    "company", "product", "description",
}


class CaseSensitivityCheck(BaseCheck):
    """Check for case sensitivity issues in string matching."""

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

            for field_name, patterns in value.items():
                base_field = field_name.split("|")[0].lower()

                if base_field not in CASE_VARIABLE_FIELDS:
                    continue

                patterns_list = patterns if isinstance(patterns, list) else [patterns]

                for pattern in patterns_list:
                    if not isinstance(pattern, str):
                        continue
                    findings.extend(self._check_case(field_name, pattern))

        return findings

    def _check_case(self, field_name: str, pattern: str) -> list[Finding]:
        findings: list[Finding] = []

        # Strip wildcards for analysis
        clean = pattern.strip("*").strip("\\")
        if not clean:
            return findings

        # Check if the pattern is all one case (and contains alpha chars)
        alpha_chars = [c for c in clean if c.isalpha()]
        if not alpha_chars:
            return findings

        all_lower = all(c.islower() for c in alpha_chars)
        all_upper = all(c.isupper() for c in alpha_chars)

        if all_lower or all_upper:
            base_field = field_name.split("|")[0]
            case_type = "lowercase" if all_lower else "uppercase"
            findings.append(
                Finding(
                    check_id="CASE_SINGLE",
                    severity=Severity.WARNING,
                    category=Category.EVASION,
                    message=f"Field '{base_field}': pattern '{pattern}' is entirely {case_type}. This field is known to have variable casing. An attacker can bypass by changing case.",
                    suggestion="Ensure your SIEM backend handles case-insensitive matching, or add multiple case variants.",
                )
            )

        return findings
