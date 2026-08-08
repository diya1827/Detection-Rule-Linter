from __future__ import annotations

import sys
from pathlib import Path

import click

from detlint.checks import ALL_CHECKS
from detlint.core.models import Report, Rule
from detlint.core.scorer import score_findings
from detlint.coverage import analyze_coverage
from detlint.knowledge.threat_model import load_threat_model
from detlint.parsers.sigma import parse_sigma
from detlint.reporters.coverage import (
    print_coverage_json,
    print_coverage_terminal,
)
from detlint.reporters.json_reporter import print_json_batch, print_json_report
from detlint.reporters.terminal import print_batch_summary, print_report


def lint_file(path: Path) -> Report:
    """Parse a Sigma rule and run all checks against it."""

    rule = parse_sigma(path)
    findings = []
    for check in ALL_CHECKS:
        findings.extend(check.run(rule))
    return score_findings(rule, findings)


def _collect_rule_files(path: str) -> list[Path]:
    """Resolve a file or directory argument to a sorted list of .yml rules."""
    target = Path(path)
    if target.is_file():
        return [target]
    if target.is_dir():
        files = sorted(target.glob("**/*.yml"))
        if not files:
            click.echo("No .yml files found in directory.", err=True)
            sys.exit(1)
        return files
    click.echo(f"Invalid path: {path}", err=True)
    sys.exit(1)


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


@click.command()
@click.argument("path", type=click.Path(exists=True))
@click.option(
    "--threat-model",
    "threat_model_path",
    type=click.Path(exists=True),
    default=None,
    help="YAML threat model (ATT&CK techniques) to measure coverage against. "
    "Defaults to a built-in baseline spanning the kill chain.",
)
@click.option(
    "--format", "output_format",
    type=click.Choice(["terminal", "json"]),
    default="terminal",
    help="Output format.",
)
@click.option(
    "--min-coverage",
    type=float,
    default=None,
    help="Exit with code 1 if coverage falls below this percentage. For CI.",
)
def coverage(
    path: str,
    threat_model_path: str | None,
    output_format: str,
    min_coverage: float | None,
) -> None:
    """Report threat-model coverage across a set of detection rules.

    Maps each rule to the ATT&CK techniques it detects and reports which
    modelled threats are covered, which are blind spots, and which rules map to
    no threat at all.
    """
    files = _collect_rule_files(path)

    rules: list[Rule] = []
    errors: list[str] = []
    for f in files:
        try:
            rules.append(parse_sigma(f))
        except Exception as e:  # noqa: BLE001 — one bad file shouldn't stop the run
            errors.append(f"{f}: {e}")

    model = load_threat_model(threat_model_path) if threat_model_path else None
    result = analyze_coverage(rules, model)

    if output_format == "json":
        print_coverage_json(result)
    else:
        print_coverage_terminal(result)

    for err in errors:
        click.echo(f"[skip] {err}", err=True)

    if min_coverage is not None and result.coverage_percentage < min_coverage:
        click.echo(
            f"\nCoverage {result.coverage_percentage}% is below the "
            f"{min_coverage}% threshold.",
            err=True,
        )
        sys.exit(1)
