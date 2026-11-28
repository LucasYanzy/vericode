"""VeriCode command-line entry point."""

from __future__ import annotations

import json as jsonlib
import sys
from pathlib import Path

import click
from rich.console import Console

from . import sarif
from .core import run


@click.command()
@click.argument("target", default=".", type=click.Path(exists=True, path_type=Path))
@click.option("--json", "json_output", is_flag=True, help="Output JSON instead of a pretty report.")
@click.option(
    "--strict",
    is_flag=True,
    help="Exit non-zero if any check fails or a secret, CVE or hallucinated package is found.",
)
@click.option(
    "--no-cve",
    is_flag=True,
    help="Skip network checks: CVE lookup and the hallucinated-dependency check.",
)
@click.option(
    "--no-checks",
    is_flag=True,
    help="Skip type-check and tests; only scan for secrets and check dependencies.",
)
@click.option("--exclude", "exclude", multiple=True, help="Relative path to exclude (repeatable).")
@click.option(
    "--reveal-secrets",
    "reveal_secrets",
    is_flag=True,
    help="Print raw secret values instead of masking them (off by default so output is safe to log).",
)
@click.option(
    "--sarif",
    "sarif_path",
    type=click.Path(dir_okay=False, allow_dash=True),
    help="Also write findings as SARIF 2.1.0 to this file ('-' for stdout), for GitHub code scanning.",
)
def main(
    target: Path,
    json_output: bool,
    strict: bool,
    no_cve: bool,
    no_checks: bool,
    exclude: tuple[str, ...],
    reveal_secrets: bool,
    sarif_path: str | None,
) -> None:
    """VeriCode — verify AI-generated code actually works.

    Runs type-check, tests, secret-scan, a hallucinated-dependency check and
    (optional) CVE lookup on TARGET.
    """
    if json_output and sarif_path == "-":
        raise click.UsageError(
            "--json and --sarif - both write to stdout; give --sarif a file path."
        )
    console = Console()
    try:
        result = run(
            target,
            # SARIF on stdout replaces the pretty report there.
            json_output=json_output or sarif_path == "-",
            no_cve=no_cve,
            no_checks=no_checks,
            exclude=set(exclude),
            console=console,
            reveal_secrets=reveal_secrets,
        )
    except Exception as exc:  # noqa: BLE001 - surface any failure cleanly to the user
        console.print(f"[red]Error:[/] {exc}")
        sys.exit(2)

    if json_output:
        click.echo(jsonlib.dumps(result, indent=2, default=str))

    if sarif_path:
        log = jsonlib.dumps(sarif.build(result), indent=2)
        if sarif_path == "-":
            click.echo(log)
        else:
            Path(sarif_path).write_text(log + "\n", encoding="utf-8")

    if strict:
        bad = (
            any(c["status"] in ("fail", "error") for c in result["checks"])
            or bool(result["secrets"])
            or bool(result["cves"])
            or any(p["severity"] in ("critical", "high") for p in result.get("phantoms", []))
        )
        if bad:
            sys.exit(1)


if __name__ == "__main__":
    main()
