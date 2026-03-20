from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from detlint.core.models import Report, Severity

console = Console()

SEVERITY_STYLES = {
    Severity.CRITICAL: ("CRITICAL", "bold red"),
    Severity.ERROR: ("ERROR", "red"),
    Severity.WARNING: ("WARN", "yellow"),
    Severity.INFO: ("INFO", "dim"),
}


def _score_color(score: int) -> str:
    if score >= 70:
        return "green"
    if score >= 50:
        return "yellow"
    return "red"


def print_report(report: Report) -> None:
    """Print a single rule's lint report to the terminal."""

    rule = report.rule
    title = rule.title or rule.file_path or "Unknown Rule"
    color = _score_color(report.score)

    # Header
    header = Text()
    header.append("Rule: ", style="bold")
    header.append(f"{title}\n")
    if rule.file_path:
        header.append("File: ", style="bold")
        header.append(f"{rule.file_path}\n")
    header.append("Score: ", style="bold")
    header.append(f"{report.score}/100", style=f"bold {color}")

    console.print(Panel(header, expand=True))

    if not report.findings:
        console.print("  [bold green]✓ All checks passed.[/bold green]\n")
        return

    # Findings
    for finding in report.findings:
        label, style = SEVERITY_STYLES.get(
            finding.severity, ("?", "white")
        )

        marker = "✗" if finding.severity in (Severity.CRITICAL, Severity.ERROR) else "!" if finding.severity == Severity.WARNING else "○"

        console.print(f"  [{style}]{marker} {label:8s}[/{style}]  {finding.message}")
        if finding.suggestion:
            console.print(f"             [dim]→ {finding.suggestion}[/dim]")
        console.print()


def print_batch_summary(reports: list[Report]) -> None:
    """Print a summary table for multiple rules."""

    table = Table(title="Batch Lint Summary", expand=True)
    table.add_column("Rule", style="bold", ratio=3)
    table.add_column("Score", justify="center", ratio=1)
    table.add_column("Errors", justify="center", ratio=1)
    table.add_column("Warnings", justify="center", ratio=1)
    table.add_column("Info", justify="center", ratio=1)

    # Sort by score ascending (worst first)
    for report in sorted(reports, key=lambda r: r.score):
        color = _score_color(report.score)
        title = report.rule.title or report.rule.file_path or "?"

        errors = sum(1 for f in report.findings if f.severity in (Severity.CRITICAL, Severity.ERROR))
        warnings = sum(1 for f in report.findings if f.severity == Severity.WARNING)
        infos = sum(1 for f in report.findings if f.severity == Severity.INFO)

        table.add_row(
            title,
            f"[{color}]{report.score}[/{color}]",
            f"[red]{errors}[/red]" if errors else "0",
            f"[yellow]{warnings}[/yellow]" if warnings else "0",
            str(infos),
        )

    console.print(table)
    console.print()

    avg = sum(r.score for r in reports) // len(reports) if reports else 0
    color = _score_color(avg)
    console.print(f"  Rules scanned: [bold]{len(reports)}[/bold]")
    console.print(f"  Average score: [bold {color}]{avg}/100[/bold {color}]")
    console.print()
