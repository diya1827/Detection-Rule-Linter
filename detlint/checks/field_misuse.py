from __future__ import annotations

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity

# Process names that should be matched via Image, not CommandLine
KNOWN_PROCESS_NAMES = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
    "certutil.exe", "bitsadmin.exe", "schtasks.exe", "at.exe",
    "net.exe", "net1.exe", "sc.exe", "wmic.exe", "psexec.exe",
    "whoami.exe", "ipconfig.exe", "nslookup.exe", "ping.exe",
    "systeminfo.exe", "tasklist.exe", "taskkill.exe", "reg.exe",
    "netstat.exe", "arp.exe", "route.exe", "tracert.exe",
    "explorer.exe", "notepad.exe",
    "bash", "sh", "python", "python3", "perl", "ruby", "curl", "wget",
}


class FieldMisuseCheck(BaseCheck):
    """Check for fields being used when a more appropriate field exists."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        detection = rule.detection
        if not detection:
            return findings

        # Track what fields are used across all selections
        uses_image_field = False

        for key, value in detection.items():
            if key == "condition":
                continue
            if not isinstance(value, dict):
                continue
            for field_name in value.keys():
                base_field = field_name.split("|")[0].lower()
                if base_field in ("image", "parentimage", "parent_image"):
                    uses_image_field = True

        # Now check CommandLine for process name patterns
        for key, value in detection.items():
            if key == "condition":
                continue
            if not isinstance(value, dict):
                continue

            for field_name, patterns in value.items():
                base_field = field_name.split("|")[0].lower()

                if base_field not in ("commandline", "command_line", "cmd"):
                    continue

                patterns_list = patterns if isinstance(patterns, list) else [patterns]

                for pattern in patterns_list:
                    if not isinstance(pattern, str):
                        continue

                    clean = pattern.strip("*").strip("\\").lower()

                    # Check if the pattern is just a process name
                    if clean in KNOWN_PROCESS_NAMES and not uses_image_field:
                        findings.append(
                            Finding(
                                check_id="FIELD_PROC_IN_CMDLINE",
                                severity=Severity.WARNING,
                                category=Category.LOGIC,
                                message=f"Searching for '{clean}' in CommandLine instead of using the Image field. CommandLine contains the full command string — matching a process name here will also match it appearing as an argument to a different process.",
                                suggestion=f"Use 'Image|endswith: \\'\\\\{clean}\\'' to match the actual process, and use CommandLine for matching arguments.",
                            )
                        )

        return findings
