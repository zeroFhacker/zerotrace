"""ZeroTrace — CLI"""
from __future__ import annotations
import json
import sys
from pathlib import Path
import click
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from zerotrace.engine import run_audit
from zerotrace.models import PrivacyRisk, TestStatus

console = Console()

BANNER = """[bold cyan]
 ______              _____
|___  /             |_   _|
   / / ___ _ __ ___  | |_ __ __ _  ___ ___
  / / / _ \ '__/ _ \ | | '__/ _` |/ __/ _ \\
 / /_|  __/ | | (_) || | | | (_| | (_|  __/
/_____\___|_|  \___/\___|_|  \__,_|\___\___|
[/bold cyan]
[dim]  Browser Privacy Hardening Toolkit — Know your fingerprint. Reduce it.[/dim]
"""


@click.group()
def cli():
    """ZeroTrace — Browser privacy auditor and hardening toolkit."""
    pass


@cli.command()
@click.option("--profile", "-p", type=click.Path(exists=True), help="JSON file with browser profile data")
@click.option("--output", "-o", default=None, help="Save report to file")
@click.option("--format", "fmt", default="text", type=click.Choice(["text", "json"]))
@click.option("--quiet", is_flag=True)
def audit(profile, output, fmt, quiet):
    """Run a full browser privacy audit."""
    if not quiet:
        console.print(BANNER)

    if profile:
        with open(profile) as f:
            profile_data = json.load(f)
    else:
        # Use a sample profile for demo purposes
        console.print("[yellow]No profile provided — running with sample data for demonstration.[/yellow]")
        console.print("[dim]To audit your real browser, collect profile data using the JavaScript collector.[/dim]\n")
        profile_data = _sample_profile()

    report = run_audit(profile_data)

    if fmt == "json":
        output_text = report.to_json()
        if output:
            Path(output).write_text(output_text)
        else:
            console.print(output_text)
    else:
        if not quiet:
            _print_report(report)
        if output:
            Path(output).write_text(report.to_json())
            console.print(f"\n[green]Report saved to {output}[/green]")


def _print_report(report):
    color = {
        "PRIVATE": "green", "HARDENED": "cyan",
        "MODERATE": "yellow", "VULNERABLE": "red", "EXPOSED": "red bold"
    }.get(report.privacy_label, "white")

    console.print(Panel(
        f"[bold {color}]Privacy Score: {report.privacy_score}/100 — {report.privacy_label}[/bold {color}]\n"
        f"Tests run: {report.total_tests} | Issues found: {report.issues_found}",
        title="[bold]ZeroTrace Privacy Audit Results[/bold]"
    ))

    table = Table(show_header=True, header_style="bold")
    table.add_column("Test")
    table.add_column("Status")
    table.add_column("Risk")
    table.add_column("Score Impact")

    for f in sorted(report.findings, key=lambda x: x.score_impact, reverse=True):
        status_color = {
            "exposed": "red", "vulnerable": "red",
            "partial": "yellow", "protected": "green", "unknown": "dim"
        }.get(f.status.value, "white")
        risk_color = {
            "critical": "red bold", "high": "red",
            "medium": "yellow", "low": "cyan", "safe": "green"
        }.get(f.risk.value, "white")
        table.add_row(
            f.test_name,
            f"[{status_color}]{f.status.value}[/{status_color}]",
            f"[{risk_color}]{f.risk.value}[/{risk_color}]",
            f"-{f.score_impact}" if f.score_impact > 0 else "0",
        )
    console.print(table)

    issues = [f for f in report.findings if f.is_issue]
    if issues:
        console.print("\n[bold red]Issues requiring attention:[/bold red]")
        for f in sorted(issues, key=lambda x: x.score_impact, reverse=True)[:5]:
            console.print(f"\n  [bold]{f.title}[/bold]")
            console.print(f"  {f.description}")
            console.print(f"  [green]Fix (Firefox):[/green] {f.fix_firefox}")
            console.print(f"  [blue]Fix (Chrome):[/blue] {f.fix_chrome}")


def _sample_profile() -> dict:
    """Sample browser profile for demonstration."""
    return {
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
        "platform": "MacIntel",
        "language": "en-US",
        "languages": ["en-US", "en"],
        "screen_width": 2560,
        "screen_height": 1600,
        "color_depth": 30,
        "timezone": "Europe/Amsterdam",
        "timezone_offset": -60,
        "do_not_track": False,
        "cookies_enabled": True,
        "hardware_concurrency": 8,
        "device_memory": 8.0,
        "touch_points": 0,
        "webgl_vendor": "Apple Inc.",
        "webgl_renderer": "Apple M2",
        "canvas_hash": "a1b2c3d4e5f6",
        "audio_hash": "f6e5d4c3b2a1",
        "fonts_detected": ["Arial", "Helvetica", "Times New Roman", "Georgia",
                          "Verdana", "Trebuchet MS", "Impact", "Comic Sans MS",
                          "Courier New", "Palatino", "Garamond", "Bookman",
                          "Avant Garde", "Geneva"] * 5,
        "webrtc_ips": [],
        "battery_api": False,
    }


if __name__ == "__main__":
    cli()
