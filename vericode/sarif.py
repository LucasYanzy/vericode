"""SARIF 2.1.0 output, so findings show up in GitHub code scanning.

Only findings with a place in the code go into SARIF: secrets, vulnerable
dependencies and hallucinated dependencies. Type-check and test failures are
reported by the normal output and the exit code. Secret values are never
written to SARIF, even with --reveal-secrets: the file is meant to be uploaded.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import __version__

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/LucasYanzy/vericode"

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
# GitHub sorts and labels security alerts by this number (CVSS-like, 0-10).
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}

MANIFESTS = (
    "requirements*.txt",
    "pyproject.toml",
    "Pipfile.lock",
    "package.json",
    "package-lock.json",
    "go.mod",
    "Cargo.lock",
)

PHANTOM_TEXT = {
    "missing": ("Dependency does not exist", "The package is not on the public registry."),
    "new": ("Dependency is brand new", "The package was first published very recently."),
    "lookalike": (
        "Dependency name mimics a popular package",
        "One letter away from a popular name.",
    ),
}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _manifests(root: Path) -> list[Path]:
    if root.is_file():
        return []
    found: list[Path] = []
    for pattern in MANIFESTS:
        found += sorted(root.glob(pattern))
    return found


def _uri(path: Path, base: Path) -> str:
    """Repository-relative path: relative to the working directory when the file is inside it."""
    path = path.resolve()
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.name


def _locate(name: str, files: list[Path], base: Path) -> tuple[str, int]:
    """Where a package is declared: the first manifest line naming it, else the first manifest."""
    word = re.compile(r"(?<![A-Za-z0-9_.@/-])" + re.escape(name) + r"(?![A-Za-z0-9_-])", re.I)
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for number, line in enumerate(lines, 1):
            if word.search(line):
                return _uri(path, base), number
    if files:
        return _uri(files[0], base), 1
    return ".", 1


def _location(uri: str, line: int) -> dict[str, Any]:
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri},
            "region": {"startLine": max(1, int(line))},
        }
    }


def _rule(rule_id: str, name: str, description: str, severity: str, tags: list[str]) -> dict:
    return {
        "id": rule_id,
        "name": "".join(w.capitalize() for w in _slug(name).split("-")) or rule_id,
        "shortDescription": {"text": name},
        "fullDescription": {"text": description},
        "helpUri": INFO_URI + "#features",
        "defaultConfiguration": {"level": LEVEL.get(severity, "warning")},
        "properties": {
            "tags": ["security", *tags],
            "security-severity": SECURITY_SEVERITY.get(severity, "5.5"),
        },
    }


def build(result: dict[str, Any], base: Path | None = None) -> dict[str, Any]:
    """Turn a vericode result (the --json shape) into a SARIF log.

    Paths are written relative to ``base`` (default: the working directory, which
    is the repository root in CI) so code scanning can link to the right line.
    """
    target = Path(result["target"])
    root = target.parent if target.is_file() else target
    base = (base or Path.cwd()).resolve()
    if not (root.resolve() == base or base in root.resolve().parents):
        base = root.resolve()
    files = _manifests(target)
    rules: dict[str, dict] = {}
    results: list[dict] = []

    def add(rule: dict, message: str, uri: str, line: int, severity: str, fingerprint: str) -> None:
        rules.setdefault(rule["id"], rule)
        results.append(
            {
                "ruleId": rule["id"],
                "level": LEVEL.get(severity, "warning"),
                "message": {"text": message},
                "locations": [_location(uri, line)],
                "partialFingerprints": {"vericode/v1": fingerprint},
            }
        )

    for s in result.get("secrets", []):
        rule_id = "secret/" + _slug(s["rule"])
        uri = _uri(target if target.is_file() else root / s["file"], base)
        rule = _rule(
            rule_id,
            s["rule"],
            "A credential appears to be hardcoded in source. Move it to an environment "
            "variable or secret store and rotate it.",
            s["severity"],
            ["secret"],
        )
        add(
            rule,
            f"{s['rule']} hardcoded here. The value is not included in this report.",
            uri,
            s["line"],
            s["severity"],
            f"{rule_id}:{uri}:{s['line']}",
        )

    for v in result.get("cves", []):
        uri, line = _locate(v["name"], files, base)
        rule = _rule(
            "dependency/known-vulnerability",
            "Dependency with a known vulnerability",
            "A declared dependency version has a published advisory in the OSV database.",
            "high",
            ["dependency", "vulnerability"],
        )
        summary = f": {v['summary']}" if v.get("summary") else ""
        add(
            rule,
            f"{v['name']} {v['version']} is affected by {v['id']}{summary}",
            uri,
            line,
            "high",
            f"cve:{v['name']}:{v['version']}:{v['id']}",
        )

    for p in result.get("phantoms", []):
        uri, line = _locate(p["name"], files, base)
        short, full = PHANTOM_TEXT.get(p["problem"], ("Suspicious dependency", ""))
        rule = _rule(
            "dependency/" + p["problem"],
            short,
            full + " AI assistants often suggest packages that do not exist, and attackers "
            "register those names (slopsquatting).",
            p["severity"],
            ["dependency", "supply-chain"],
        )
        add(
            rule,
            f"{p['name']} ({p['ecosystem']}): {p['detail']}",
            uri,
            line,
            p["severity"],
            f"phantom:{p['ecosystem']}:{p['name']}:{p['problem']}",
        )

    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "VeriCode",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }
