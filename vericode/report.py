"""Terminal (rich) and JSON reporting."""

from __future__ import annotations

from typing import Any

from rich.console import Console
from rich.table import Table

STATUS_ICON = {
    "pass": "[green]✓[/]",
    "fail": "[red]✗[/]",
    "skip": "[yellow]–[/]",
    "error": "[red]![/]",
}


def render_report(report: dict[str, Any], console: Console | None = None) -> None:
    console = console or Console()

    table = Table(title=f"VeriCode · {report.get('target')}", show_lines=False)
    table.add_column("Check", style="bold")
    table.add_column("Status")
    table.add_column("Detail")
    for check in report.get("checks", []):
        table.add_row(
            check["name"],
            STATUS_ICON.get(check["status"], check["status"]),
            (check.get("detail") or "")[:200],
        )
    if report.get("checks"):
        console.print(table)
    else:
        console.print(f"[bold]VeriCode · {report.get('target')}[/]")

    secrets = report.get("secrets") or []
    if secrets:
        st = Table(title=f"Secrets found: {len(secrets)}")
        st.add_column("Rule")
        st.add_column("File")
        st.add_column("Line")
        st.add_column("Severity")
        for s in secrets[:50]:
            st.add_row(s["rule"], s["file"], str(s["line"]), s["severity"])
        console.print(st)
    else:
        console.print("[green]✓ No hardcoded secrets detected[/]")

    if "cves" in report and not report.get("network_checks", True) and not report.get("checks"):
        pass  # single file or --no-checks with --no-cve: nothing to say about dependencies
    elif "cves" in report and not report.get("network_checks", True):
        console.print("[dim]– Dependency checks skipped (--no-cve)[/]")
    elif "cves" in report:
        cves = report["cves"] or []
        if cves:
            ct = Table(title=f"Dependency vulnerabilities: {len(cves)}")
            ct.add_column("Package")
            ct.add_column("Version")
            ct.add_column("ID")
            ct.add_column("Summary")
            for c in cves[:50]:
                ct.add_row(c["name"], c["version"], c["id"], c["summary"][:80])
            console.print(ct)
        else:
            console.print("[green]✓ No known vulnerabilities in dependencies[/]")

    if "phantoms" in report and report.get("network_checks", True):
        phantoms = report["phantoms"] or []
        if phantoms:
            pt = Table(title=f"Dependencies that may be hallucinated: {len(phantoms)}")
            pt.add_column("Package")
            pt.add_column("Registry")
            pt.add_column("Problem")
            pt.add_column("Severity")
            labels = {
                "missing": "does not exist",
                "new": "brand new",
                "lookalike": "lookalike name",
            }
            for p in phantoms[:50]:
                pt.add_row(
                    p["name"], p["ecosystem"], labels.get(p["problem"], p["problem"]), p["severity"]
                )
            console.print(pt)
            for p in phantoms[:5]:
                console.print(f"  [dim]{p['name']}: {p['detail']}[/]")
        else:
            console.print(
                "[green]✓ Every declared dependency exists and none looks like a squat[/]"
            )

    console.print()
    color = "green" if report.get("ok", True) else "red"
    console.print(f"[bold]Result:[/] [{color}]{report.get('summary')}[/]")
