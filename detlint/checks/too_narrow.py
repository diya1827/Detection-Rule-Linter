from __future__ import annotations

import re

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity

# Patterns that indicate hardcoded IOCs
MD5_PATTERN = re.compile(r'^[a-fA-F0-9]{32}$')
SHA1_PATTERN = re.compile(r'^[a-fA-F0-9]{40}$')
SHA256_PATTERN = re.compile(r'^[a-fA-F0-9]{64}$')
IPV4_PATTERN = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')

HASH_FIELDS = {"hashes", "md5", "sha256", "sha1", "sha512", "imphash"}
IP_FIELDS = {
    "destinationip", "destination_ip", "dst_ip",
    "sourceip", "source_ip", "src_ip",
    "destinationhostname", "destination_hostname",
}


class TooNarrowCheck(BaseCheck):
    """Check for rules that are too specific and easily evaded."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        detection = rule.detection
        if not detection:
            return findings

        hash_count = 0
        ip_count = 0
        total_ioc_values = 0
        has_behavioral_fields = False

        for key, value in detection.items():
            if key == "condition":
                continue
            if not isinstance(value, dict):
                continue

            for field_name, patterns in value.items():
                base_field = field_name.split("|")[0].lower()
                patterns_list = patterns if isinstance(patterns, list) else [patterns]

                # Check for hash-based detection
                if base_field in HASH_FIELDS:
                    for pattern in patterns_list:
                        if not isinstance(pattern, str):
                            continue
                        clean = pattern.strip("*").strip()
                        if (MD5_PATTERN.match(clean) or
                                SHA1_PATTERN.match(clean) or
                                SHA256_PATTERN.match(clean)):
                            hash_count += 1
                            total_ioc_values += 1

                # Check for IP-based detection
                elif base_field in IP_FIELDS:
                    for pattern in patterns_list:
                        if not isinstance(pattern, str):
                            continue
                        if IPV4_PATTERN.match(pattern.strip()):
                            ip_count += 1
                            total_ioc_values += 1

                # Track if there are also behavioral fields
                elif base_field in ("commandline", "command_line", "parentimage",
                                    "parent_image", "image"):
                    has_behavioral_fields = True

        # Flag hash-only rules
        if hash_count > 0 and not has_behavioral_fields:
            findings.append(
                Finding(
                    check_id="NARROW_HASH_ONLY",
                    severity=Severity.WARNING,
                    category=Category.EVASION,
                    message=f"Rule relies on {hash_count} file hash(es) with no behavioral indicators. Hashes change when an attacker recompiles or modifies a single byte.",
                    suggestion="Combine hash checks with behavioral patterns (command line arguments, parent process, network activity) for more resilient detection.",
                )
            )

        # Flag IP-only rules
        if ip_count > 0 and not has_behavioral_fields:
            findings.append(
                Finding(
                    check_id="NARROW_IP_ONLY",
                    severity=Severity.WARNING,
                    category=Category.EVASION,
                    message=f"Rule relies on {ip_count} hardcoded IP address(es). Attackers rotate infrastructure frequently.",
                    suggestion="Consider adding behavioral indicators alongside IPs, or use this as a short-lived IOC rule with an expiry date.",
                )
            )

        # Flag rules with a large number of hardcoded IOCs (likely a feed dump)
        if total_ioc_values > 10:
            findings.append(
                Finding(
                    check_id="NARROW_IOC_DUMP",
                    severity=Severity.INFO,
                    category=Category.LOGIC,
                    message=f"Rule contains {total_ioc_values} hardcoded IOC values. This looks like a threat intel feed dump rather than a behavioral detection.",
                    suggestion="IOC-based rules have a short shelf life. Consider a threat intel platform for IOC matching instead of Sigma rules.",
                )
            )

        return findings
