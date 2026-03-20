from __future__ import annotations

import sys
from pathlib import Path

import click

from detlint.checks import ALL_CHECKS
from detlint.core.models import Report
from detlint.core.scorer import score_findings
from detlint.parsers.sigma import parse_sigma
from detlint.reporters.json_reporter import print_json_batch, print_json_report
from detlint.reporters.terminal import print_batch_summary, print_report


def lint_file(path: Path) -> Report:
    """Parse a Sigma rule and run all checks against it."""

    rule = parse_sigma(path)
    findings = []
    for check in ALL_CHECKS:
        findings.extend(check.run(rule))
    return score_findings(rule, findings)


@click.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--format", "output_format",
    type=click.Choice(["terminal", "json"]),
    default="terminal",
    help="Output format.",
)
@click.option(
    "--min-score",
    type=int,
    default=None,
    help="Exit with code 1 if any rule scores below this threshold. Useful for CI.",
)
def main(path: str, output_format: str, min_score: int | None) -> None:
    """Lint Sigma detection rules for quality, performance, and evasion issues."""

    target = Path(path)

    # Collect all .yml files
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(target.glob("**/*.yml"))
        if not files:
            click.echo("No .yml files found in directory.", err=True)
            sys.exit(1)
    else:
        click.echo(f"Invalid path: {path}", err=True)
        sys.exit(1)

    reports: list[Report] = []
    errors: list[str] = []

    for f in files:
        try:
            reports.append(lint_file(f))
        except Exception as e:
            errors.append(f"{f}: {e}")

    # Output
    if output_format == "json":
        if len(reports) == 1:
            print_json_report(reports[0])
        else:
            print_json_batch(reports)
    else:
        if len(reports) == 1:
            print_report(reports[0])
        else:
            for report in reports:
                print_report(report)
            print_batch_summary(reports)

    # Print parse errors
    for err in errors:
        click.echo(f"[skip] {err}", err=True)

    # CI exit code
    if min_score is not None:
        failing = [r for r in reports if r.score < min_score]
        if failing:
            click.echo(
                f"\n{len(failing)} rule(s) scored below {min_score}.",
                err=True,
            )
            sys.exit(1)
