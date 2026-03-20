from __future__ import annotations

import json

from detlint.core.models import Report


def report_to_dict(report: Report) -> dict:
    """Convert a Report to a JSON-serialisable dict."""

    return {
        "rule": report.rule.title or report.rule.file_path,
        "file": report.rule.file_path,
        "score": report.score,
        "findings": [
            {
                "check_id": f.check_id,
                "severity": f.severity.value,
                "category": f.category.value,
                "message": f.message,
                "suggestion": f.suggestion,
            }
            for f in report.findings
        ],
    }


def print_json_report(report: Report) -> None:
    """Print a single report as JSON."""

    print(json.dumps(report_to_dict(report), indent=2))


def print_json_batch(reports: list[Report]) -> None:
    """Print multiple reports as a JSON array."""

    print(json.dumps([report_to_dict(r) for r in reports], indent=2))
