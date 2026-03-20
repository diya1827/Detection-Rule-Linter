from __future__ import annotations

import re

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity

# Sigma condition keywords that are NOT selection references
CONDITION_KEYWORDS = {
    "and", "or", "not", "all", "of", "them",
    "1", "2", "3", "4", "5",
    "(", ")", "|", "*",
}


class ConditionLogicCheck(BaseCheck):
    """Check that the condition field references valid selections and is well-formed."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        detection = rule.detection
        if not detection:
            findings.append(
                Finding(
                    check_id="COND_NO_DETECTION",
                    severity=Severity.CRITICAL,
                    category=Category.LOGIC,
                    message="No 'detection' block found. This rule cannot detect anything.",
                    suggestion="Add a 'detection' block with at least one selection and a condition.",
                )
            )
            return findings

        condition = detection.get("condition")
        if not condition:
            findings.append(
                Finding(
                    check_id="COND_MISSING",
                    severity=Severity.CRITICAL,
                    category=Category.LOGIC,
                    message="No 'condition' field in detection block. Sigma requires a condition to combine selections.",
                    suggestion="Add a 'condition' field, e.g., 'condition: selection' or 'condition: selection1 and selection2'.",
                )
            )
            return findings

        if not isinstance(condition, str):
            condition = str(condition)

        # Get all defined selection names (everything in detection except 'condition')
        defined_selections = {
            k for k in detection.keys() if k != "condition"
        }

        # Extract referenced names from the condition
        # Tokenize: split on spaces, parens, pipes, and logical operators
        tokens = re.findall(r'[a-zA-Z_][a-zA-Z0-9_]*', condition)

        referenced_names = set()
        for token in tokens:
            if token.lower() in CONDITION_KEYWORDS:
                continue
            referenced_names.add(token)

        # Handle wildcard references like "selection*" or "1 of selection*"
        wildcard_refs = re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)\*', condition)

        # Check for references to nonexistent selections
        for name in referenced_names:
            # Skip if it matches a wildcard pattern
            if any(name.startswith(prefix) for prefix in wildcard_refs):
                continue
            if name not in defined_selections:
                findings.append(
                    Finding(
                        check_id="COND_UNDEFINED_REF",
                        severity=Severity.CRITICAL,
                        category=Category.LOGIC,
                        message=f"Condition references '{name}' but no selection with that name exists. Defined selections: {', '.join(sorted(defined_selections))}.",
                        suggestion=f"Fix the typo in the condition, or rename the selection to '{name}'.",
                    )
                )

        # Check for wildcard references that match nothing
        for prefix in wildcard_refs:
            matches = [s for s in defined_selections if s.startswith(prefix)]
            if not matches:
                findings.append(
                    Finding(
                        check_id="COND_WILDCARD_NO_MATCH",
                        severity=Severity.ERROR,
                        category=Category.LOGIC,
                        message=f"Condition uses '{prefix}*' but no selections start with '{prefix}'.",
                        suggestion=f"Check the selection names — defined selections are: {', '.join(sorted(defined_selections))}.",
                    )
                )

        # Check for unused selections (defined but never referenced in condition)
        for sel_name in defined_selections:
            directly_referenced = sel_name in referenced_names
            wildcard_matched = any(sel_name.startswith(prefix) for prefix in wildcard_refs)
            them_used = "them" in condition.lower()

            if not directly_referenced and not wildcard_matched and not them_used:
                findings.append(
                    Finding(
                        check_id="COND_UNUSED_SELECTION",
                        severity=Severity.WARNING,
                        category=Category.LOGIC,
                        message=f"Selection '{sel_name}' is defined but never referenced in the condition.",
                        suggestion=f"Either add '{sel_name}' to the condition or remove it from the detection block.",
                    )
                )

        return findings
