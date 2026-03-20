from __future__ import annotations

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity

VALID_LEVELS = {"informational", "low", "medium", "high", "critical"}

# Keywords that suggest the rule detects something serious
HIGH_SEVERITY_KEYWORDS = {
    "mimikatz", "ransomware", "cobalt strike", "cobaltstrike", "metasploit",
    "bloodhound", "credential dump", "credential theft", "privilege escalation",
    "reverse shell", "webshell", "web shell", "backdoor", "rootkit",
    "exfiltration", "c2 beacon", "empire", "brute force",
    "lateral movement", "pass the hash", "pass the ticket",
    "golden ticket", "silver ticket", "dcsync", "dc sync",
    "skeleton key", "kerberoast",
}

# Keywords that suggest benign / informational activity
LOW_SEVERITY_KEYWORDS = {
    "ping", "nslookup", "ipconfig", "whoami", "hostname",
    "systeminfo", "tasklist", "netstat",
}


class SeverityCheck(BaseCheck):
    """Check that severity level is present and appropriate."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        if not rule.level:
            findings.append(
                Finding(
                    check_id="SEV_MISSING",
                    severity=Severity.ERROR,
                    category=Category.METADATA,
                    message="No 'level' field. Alerts from this rule won't be prioritized correctly.",
                    suggestion=f"Add a 'level' field. Valid values: {', '.join(sorted(VALID_LEVELS))}.",
                )
            )
            return findings

        if rule.level not in VALID_LEVELS:
            findings.append(
                Finding(
                    check_id="SEV_INVALID",
                    severity=Severity.ERROR,
                    category=Category.METADATA,
                    message=f"Invalid level '{rule.level}'.",
                    suggestion=f"Use one of: {', '.join(sorted(VALID_LEVELS))}.",
                )
            )
            return findings

        # Heuristic: check for severity mismatches based on keywords in title/description
        text = " ".join(
            s.lower() for s in [rule.title or "", rule.description or ""] if s
        )

        if rule.level in ("informational", "low"):
            for keyword in HIGH_SEVERITY_KEYWORDS:
                if keyword in text:
                    findings.append(
                        Finding(
                            check_id="SEV_TOO_LOW",
                            severity=Severity.WARNING,
                            category=Category.LOGIC,
                            message=f"Rule mentions '{keyword}' but level is '{rule.level}'. This likely warrants a higher severity.",
                            suggestion="Consider setting level to 'high' or 'critical'.",
                        )
                    )
                    break  # One finding is enough

        if rule.level in ("high", "critical"):
            for keyword in LOW_SEVERITY_KEYWORDS:
                if keyword in text:
                    findings.append(
                        Finding(
                            check_id="SEV_TOO_HIGH",
                            severity=Severity.INFO,
                            category=Category.LOGIC,
                            message=f"Rule mentions '{keyword}' but level is '{rule.level}'. This might be too aggressive and cause alert fatigue.",
                            suggestion="Consider whether 'medium' or 'low' is more appropriate.",
                        )
                    )
                    break

        return findings
