from __future__ import annotations

import json

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from detlint.coverage import CoverageResult

console = Console()


def _coverage_color(pct: float) -> str:
    if pct >= 70:
        return "green"
    if pct >= 40:
        return "yellow"
    return "red"


def coverage_to_dict(result: CoverageResult) -> dict:
    """Convert a CoverageResult to a JSON-serialisable dict."""
    return {
        "rules_scanned": result.rules_scanned,
        "total_techniques": result.total_techniques,
        "covered_techniques": result.covered_technique_count,
        "coverage_percentage": result.coverage_percentage,
        "uncovered_techniques": result.uncovered_techniques,
        "unmapped_rules": result.unmapped_rules,
        "by_tactic": [
            {
                "tactic": tc.tactic,
                "total": tc.total,
                "covered": tc.covered,
                "uncovered": tc.uncovered,
            }
            for tc in result.by_tactic
        ],
        "coverage_by_technique": result.coverage_by_technique,
    }


def print_coverage_json(result: CoverageResult) -> None:
    print(json.dumps(coverage_to_dict(result), indent=2))


def print_coverage_terminal(result: CoverageResult) -> None:
    """Render the threat-coverage report to the terminal."""
    pct = result.coverage_percentage
    color = _coverage_color(pct)

    header = Text()
    header.append("Threat Coverage\n", style="bold")
    header.append("Rules scanned: ", style="bold")
    header.append(f"{result.rules_scanned}\n")
    header.append("Techniques modelled: ", style="bold")
    header.append(f"{result.total_techniques}\n")
    header.append("Coverage: ", style="bold")
    header.append(
        f"{result.covered_technique_count}/{result.total_techniques} "
        f"({pct}%)",
        style=f"bold {color}",
    )
    console.print(Panel(header, expand=True))

    # Per-tactic breakdown.
    table = Table(title="Coverage by Tactic", expand=True)
    table.add_column("Tactic", style="bold", ratio=2)
    table.add_column("Covered", justify="center", ratio=1)
    table.add_column("Gaps (uncovered techniques)", ratio=3)

    for tc in result.by_tactic:
        gap_color = "green" if not tc.uncovered else "red"
        gaps = ", ".join(t.replace("attack.", "").upper() for t in tc.uncovered)
        table.add_row(
            tc.tactic,
            f"[{gap_color}]{len(tc.covered)}/{tc.total}[/{gap_color}]",
            gaps or "[green]-- none --[/green]",
        )
    console.print(table)
    console.print()

    # Blind spots and unmapped rules. ASCII markers keep this safe on the
    # Windows legacy console (cp1252), which can't encode ✓/✗.
    if result.uncovered_techniques:
        console.print(
            f"  [red][FAIL] {len(result.uncovered_techniques)} modelled threat(s) "
            f"have no detection rule (blind spots).[/red]"
        )
    else:
        console.print("  [bold green][OK] Every modelled threat is covered.[/bold green]")

    if result.unmapped_rules:
        console.print(
            f"  [yellow][!] {len(result.unmapped_rules)} rule(s) map to no ATT&CK "
            f"technique and can't be tied to a modelled threat.[/yellow]"
        )
        for name in result.unmapped_rules:
            console.print(f"      [dim]- {name}[/dim]")
    console.print()
