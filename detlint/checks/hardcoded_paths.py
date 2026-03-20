from __future__ import annotations

import re

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity

# Pattern to detect Windows absolute paths
WINDOWS_ABS_PATH = re.compile(r'^[A-Za-z]:\\', re.IGNORECASE)

# Pattern to detect Unix absolute paths to binaries
UNIX_ABS_PATH = re.compile(r'^/(?:usr/)?(?:local/)?(?:s?bin|opt)/')

# Fields where paths are typically used
PATH_FIELDS = {
    "image", "parentimage", "parent_image",
    "targetfilename", "target_filename",
    "sourceimage", "source_image",
    "currentdirectory", "current_directory",
    "imagepath", "image_path",
}


class HardcodedPathCheck(BaseCheck):
    """Check for hardcoded absolute paths that reduce portability."""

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
                modifier = field_name.split("|")[1] if "|" in field_name else None

                # Only check path-related fields
                if base_field not in PATH_FIELDS:
                    continue

                # If they're already using |endswith or |contains, that's fine
                if modifier in ("endswith", "contains", "startswith", "re"):
                    continue

                patterns_list = patterns if isinstance(patterns, list) else [patterns]

                for pattern in patterns_list:
                    if not isinstance(pattern, str):
                        continue

                    is_windows = bool(WINDOWS_ABS_PATH.match(pattern))
                    is_unix = bool(UNIX_ABS_PATH.match(pattern))

                    if is_windows or is_unix:
                        # Extract just the filename for the suggestion
                        if is_windows:
                            filename = pattern.rsplit("\\", 1)[-1]
                            suggestion = f"Use '|endswith: \\'\\\\{filename}\\'' instead for portability across environments."
                        else:
                            filename = pattern.rsplit("/", 1)[-1]
                            suggestion = f"Use '|endswith: '/{filename}'' instead for portability across environments."

                        findings.append(
                            Finding(
                                check_id="PATH_HARDCODED",
                                severity=Severity.WARNING,
                                category=Category.LOGIC,
                                message=f"Field '{base_field}': hardcoded absolute path '{pattern}'. This breaks if the binary is installed in a different location or drive.",
                                suggestion=suggestion,
                            )
                        )

        return findings
