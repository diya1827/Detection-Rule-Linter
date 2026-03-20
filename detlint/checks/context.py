from __future__ import annotations

from detlint.checks.base import BaseCheck
from detlint.core.models import Category, Finding, Rule, Severity

# Processes that are so common that detecting them alone is meaningless
COMMON_PROCESSES = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
    "mshta.exe", "rundll32.exe", "regsvr32.exe", "msiexec.exe",
    "schtasks.exe", "at.exe", "net.exe", "net1.exe", "sc.exe",
    "taskkill.exe", "tasklist.exe", "wmic.exe", "certutil.exe",
    "bitsadmin.exe", "explorer.exe", "notepad.exe", "calc.exe",
    "reg.exe", "regedit.exe", "whoami.exe", "ipconfig.exe",
    "ping.exe", "nslookup.exe", "systeminfo.exe", "netstat.exe",
    "bash", "sh", "python", "python3", "perl", "curl", "wget",
}

# Fields that add meaningful context to a process match
CONTEXT_FIELDS = {
    "commandline", "command_line", "cmd",
    "parentimage", "parent_image", "parentcommandline", "parent_command_line",
    "user", "username", "user_name",
    "targetfilename", "target_filename",
    "sourceimage", "source_image",
    "destinationip", "destination_ip", "destinationport", "destination_port",
    "hashes", "md5", "sha256", "sha1", "imphash",
    "originalfilename", "original_file_name",
    "company", "product", "description",
    "currentdirectory", "current_directory",
    "integritylevel", "integrity_level",
    "logonid", "logon_id",
}


class ContextCheck(BaseCheck):
    """Check that rules matching common processes have additional context."""

    def run(self, rule: Rule) -> list[Finding]:
        findings: list[Finding] = []

        detection = rule.detection
        if not detection:
            return findings

        # Collect all selections (everything except 'condition')
        selections = {
            k: v for k, v in detection.items()
            if k != "condition" and isinstance(v, dict)
        }

        if not selections:
            return findings

        # Check if any selection matches a common process by Image field
        matches_common_process = False
        matched_process = None

        for sel_name, sel_fields in selections.items():
            for field_name, values in sel_fields.items():
                base_field = field_name.split("|")[0].lower()
                if base_field not in ("image", "parentimage", "parent_image"):
                    continue

                values_list = values if isinstance(values, list) else [values]
                for val in values_list:
                    if not isinstance(val, str):
                        continue
                    val_clean = val.strip("*").strip("\\").lower()
                    if val_clean in COMMON_PROCESSES:
                        matches_common_process = True
                        matched_process = val_clean
                        break

        if not matches_common_process:
            return findings

        # Now check: does ANY selection add contextual fields?
        has_context = False
        all_fields_used = set()

        for sel_name, sel_fields in selections.items():
            for field_name in sel_fields.keys():
                base_field = field_name.split("|")[0].lower()
                all_fields_used.add(base_field)
                if base_field in CONTEXT_FIELDS:
                    has_context = True

        if not has_context:
            findings.append(
                Finding(
                    check_id="CTX_NO_CONTEXT",
                    severity=Severity.ERROR,
                    category=Category.LOGIC,
                    message=f"Rule matches '{matched_process}' without any contextual conditions. This process runs thousands of times daily on most systems.",
                    suggestion="Add context like CommandLine patterns, ParentImage, User, or other fields to reduce false positives.",
                )
            )

        # Check: only one selection with only one field
        total_fields = sum(len(v) for v in selections.values() if isinstance(v, dict))
        if total_fields == 1 and len(selections) == 1:
            findings.append(
                Finding(
                    check_id="CTX_SINGLE_FIELD",
                    severity=Severity.WARNING,
                    category=Category.LOGIC,
                    message="Detection has only one selection with one field. Single-field detections are almost always too broad for production use.",
                    suggestion="Combine multiple indicators — e.g., process name AND command line arguments AND parent process.",
                )
            )

        return findings
