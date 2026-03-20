from __future__ import annotations

import re

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity
from detlint.knowledge.attack import VALID_TACTICS, VALID_TECHNIQUE_PATTERN


class MitreTagCheck(BaseCheck):
    """Check that MITRE ATT&CK tags are present and valid."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        if not rule.tags:
            findings.append(
                Finding(
                    check_id="MITRE_MISSING",
                    severity=Severity.ERROR,
                    category=Category.METADATA,
                    message="No tags field. This rule cannot be mapped to MITRE ATT&CK techniques.",
                    suggestion="Add a 'tags' field with relevant attack.tXXXX technique IDs.",
                )
            )
            return findings

        attack_tags = [t for t in rule.tags if t.startswith("attack.")]
        if not attack_tags:
            findings.append(
                Finding(
                    check_id="MITRE_NO_ATTACK_TAGS",
                    severity=Severity.ERROR,
                    category=Category.METADATA,
                    message="Tags exist but none are MITRE ATT&CK tags (attack.*).",
                    suggestion="Add tags like 'attack.t1059.001' for the technique this rule detects.",
                )
            )
            return findings

        # Check if there's at least one technique tag (not just tactic)
        technique_tags = [t for t in attack_tags if re.match(VALID_TECHNIQUE_PATTERN, t)]
        tactic_tags = [t for t in attack_tags if t in VALID_TACTICS]

        if not technique_tags:
            findings.append(
                Finding(
                    check_id="MITRE_NO_TECHNIQUE",
                    severity=Severity.WARNING,
                    category=Category.METADATA,
                    message="Tags contain tactic(s) but no specific technique ID.",
                    suggestion="Add specific technique tags like 'attack.t1059.001' alongside tactic tags.",
                )
            )

        # Validate each attack tag
        for tag in attack_tags:
            if tag in VALID_TACTICS:
                continue
            if re.match(VALID_TECHNIQUE_PATTERN, tag):
                continue
            # Not a valid tactic or technique format
            findings.append(
                Finding(
                    check_id="MITRE_INVALID_TAG",
                    severity=Severity.WARNING,
                    category=Category.METADATA,
                    message=f"Tag '{tag}' is not a valid ATT&CK tactic or technique ID.",
                    suggestion="Use format 'attack.tNNNN' or 'attack.tNNNN.NNN'. Check attack.mitre.org for valid IDs.",
                )
            )

        return findings
