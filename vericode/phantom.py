"""Hallucinated-dependency check ("slopsquatting").

AI assistants regularly name packages that don't exist (5.2% of suggestions from
commercial models, 21.7% from open-source ones in Spracklen et al., USENIX
Security 2025), and attackers
register those names. For each dependency a project declares, this asks the
public registry whether it exists and when it first appeared, and flags names
one edit away from very popular packages. Network failures are skipped, never
reported as findings.
"""

from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional

import requests

NEW_DAYS = 30
MAX_PACKAGES = 120
TIMEOUT = 6
# npm packages above this many weekly downloads are established: skip the age lookup.
ESTABLISHED_WEEKLY_DOWNLOADS = 10_000
NPM_DOWNLOADS = "https://api.npmjs.org/downloads/point/last-week/"

# A short list of very popular names; lookalikes of these are a classic trap.
POPULAR_PYPI = {
    "requests",
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "django",
    "flask",
    "fastapi",
    "pydantic",
    "sqlalchemy",
    "pytest",
    "boto3",
    "botocore",
    "urllib3",
    "setuptools",
    "click",
    "rich",
    "httpx",
    "aiohttp",
    "uvicorn",
    "jinja2",
    "pyyaml",
    "pillow",
    "scikit-learn",
    "tensorflow",
    "torch",
    "transformers",
    "openai",
    "anthropic",
    "langchain",
    "beautifulsoup4",
    "lxml",
    "selenium",
    "psycopg2",
    "pymongo",
    "redis",
    "celery",
    "cryptography",
    "python-dateutil",
    "pytz",
    "tqdm",
    "colorama",
    "certifi",
    "idna",
    "charset-normalizer",
    "six",
    "packaging",
    "attrs",
    "typing-extensions",
    "protobuf",
    "grpcio",
    "jsonschema",
    "markdown",
    "docker",
    "kubernetes",
    "paramiko",
    "black",
    "ruff",
    "mypy",
    "isort",
    "flake8",
    "pylint",
    "tox",
    "poetry",
    "gunicorn",
    "werkzeug",
    "starlette",
}
POPULAR_NPM = {
    "react",
    "react-dom",
    "vue",
    "angular",
    "svelte",
    "next",
    "express",
    "lodash",
    "axios",
    "moment",
    "dayjs",
    "typescript",
    "webpack",
    "vite",
    "rollup",
    "esbuild",
    "babel",
    "eslint",
    "prettier",
    "jest",
    "mocha",
    "chai",
    "vitest",
    "commander",
    "yargs",
    "chalk",
    "debug",
    "dotenv",
    "uuid",
    "zod",
    "yup",
    "joi",
    "mongoose",
    "sequelize",
    "prisma",
    "pg",
    "mysql2",
    "redis",
    "ioredis",
    "socket.io",
    "ws",
    "cors",
    "body-parser",
    "jsonwebtoken",
    "bcrypt",
    "nodemon",
    "concurrently",
    "rimraf",
    "glob",
    "fs-extra",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "sass",
    "styled-components",
    "redux",
    "zustand",
    "rxjs",
    "graphql",
    "apollo-server",
    "openai",
    "langchain",
    "electron",
}


@dataclass
class Phantom:
    ecosystem: str
    name: str
    problem: str  # missing | new | lookalike
    detail: str
    severity: str  # critical | high | medium

    def to_dict(self) -> dict:
        return {
            "ecosystem": self.ecosystem,
            "name": self.name,
            "problem": self.problem,
            "detail": self.detail,
            "severity": self.severity,
        }


# ---- What the project declares -------------------------------------------------

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def _requirement_name(spec: str) -> Optional[str]:
    spec = spec.split(";")[0].split("#")[0].strip()
    if not spec or spec.startswith(("-", "git+", "http:", "https:", "file:", ".")) or "@" in spec:
        return None
    m = _REQ_NAME.match(spec)
    return m.group(1).split("[")[0] if m else None


def _pyproject_requirements(text: str) -> list[str]:
    """[project] dependencies and optional-dependencies, nothing else (not keywords or tool settings)."""
    try:
        try:
            import tomllib  # Python 3.11+
        except ModuleNotFoundError:  # pragma: no cover
            import tomli as tomllib  # type: ignore[no-redef]
        project = tomllib.loads(text).get("project") or {}
        items = list(project.get("dependencies") or [])
        for group in (project.get("optional-dependencies") or {}).values():
            items += list(group or [])
        return [i for i in items if isinstance(i, str)]
    except ModuleNotFoundError:  # pragma: no cover - old Python without tomli
        pass
    except Exception:
        return []
    section = re.search(r"^\[project\]\s*$(.*?)(?=^\[)", text + "\n[", re.M | re.S)
    if not section:
        return []
    deps = re.search(r"^dependencies\s*=\s*\[(.*?)\]", section.group(1), re.M | re.S)
    return re.findall(r"[\"']([^\"']+)[\"']", deps.group(1)) if deps else []


def declared_packages(root: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for req in sorted(root.glob("requirements*.txt")):
        for line in req.read_text(encoding="utf-8", errors="ignore").splitlines():
            name = _requirement_name(line)
            if name:
                out.append(("PyPI", name))
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        for item in _pyproject_requirements(pyproject.read_text(encoding="utf-8", errors="ignore")):
            name = _requirement_name(item)
            if name:
                out.append(("PyPI", name))
    package_json = root / "package.json"
    if package_json.exists():
        try:
            data = json.loads(package_json.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            data = {}
        for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
            for name, version in (data.get(key) or {}).items():
                if isinstance(version, str) and version.startswith(
                    ("file:", "link:", "workspace:", "git", "http")
                ):
                    continue
                out.append(("npm", name))
    seen: set[tuple[str, str]] = set()
    unique = []
    for eco, name in out:
        k = (eco, name.lower().replace("_", "-"))
        if k not in seen:
            seen.add(k)
            unique.append((eco, name))
    return unique[:MAX_PACKAGES]


# ---- Asking the registry --------------------------------------------------------


def _norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def _one_edit_apart(a: str, b: str) -> bool:
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (
            len(diff) == 2 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]
        )
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    return any(long_[:i] + long_[i + 1 :] == short for i in range(len(long_)))


def lookalike(ecosystem: str, name: str) -> Optional[str]:
    popular = POPULAR_PYPI if ecosystem == "PyPI" else POPULAR_NPM
    n = _norm(name)
    if n in {_norm(p) for p in popular}:
        return None
    for p in sorted(popular):
        if len(p) >= 4 and _one_edit_apart(n, _norm(p)):
            return p
    return None


def _first_published(ecosystem: str, payload: dict) -> Optional[datetime]:
    stamps: list[str] = []
    if ecosystem == "PyPI":
        for files in (payload.get("releases") or {}).values():
            stamps += [f.get("upload_time_iso_8601") or f.get("upload_time") for f in files or []]
    else:
        created = (payload.get("time") or {}).get("created")
        if created:
            stamps.append(created)
    parsed = []
    for s in filter(None, stamps):
        try:
            parsed.append(datetime.fromisoformat(s.replace("Z", "+00:00")))
        except ValueError:
            continue
    return min(parsed) if parsed else None


def _url(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return f"https://pypi.org/pypi/{name}/json"
    return "https://registry.npmjs.org/" + name.replace("/", "%2f")


def _npm_weekly_downloads(name: str, get: Callable) -> Optional[int]:
    """Weekly downloads from npm's tiny downloads API, or None when unknown.

    Full npm documents of big packages are huge (typescript is ~16 MB), so a
    package that is clearly established is settled with this ~100-byte call.
    """
    try:
        resp = get(NPM_DOWNLOADS + name, timeout=TIMEOUT, headers={"Accept": "application/json"})
        if resp.status_code != 200:
            return None
        downloads = resp.json().get("downloads")
        return downloads if isinstance(downloads, int) else None
    except (requests.RequestException, ValueError, AttributeError):
        return None


def check_one(
    ecosystem: str, name: str, get: Callable = requests.get, now: Optional[datetime] = None
) -> list[Phantom]:
    now = now or datetime.now(timezone.utc)
    found: list[Phantom] = []
    like = lookalike(ecosystem, name)
    lookalike_finding = (
        [
            Phantom(
                ecosystem,
                name,
                "lookalike",
                f"One letter away from the popular package '{like}'. "
                "Make sure this is the one you meant.",
                "medium",
            )
        ]
        if like
        else []
    )
    if ecosystem == "npm":
        weekly = _npm_weekly_downloads(name, get)
        if weekly is not None and weekly >= ESTABLISHED_WEEKLY_DOWNLOADS:
            return lookalike_finding
    try:
        resp = get(_url(ecosystem, name), timeout=TIMEOUT, headers={"Accept": "application/json"})
    except requests.RequestException:
        return found
    if resp.status_code == 404:
        return [
            Phantom(
                ecosystem,
                name,
                "missing",
                f"No package named '{name}' exists on {ecosystem}. "
                "AI assistants often invent package names; installing it later could pull in a squatter.",
                "critical",
            )
        ]
    if resp.status_code != 200:
        return found
    try:
        payload = resp.json()
    except ValueError:
        return found
    first = _first_published(ecosystem, payload)
    if first is not None:
        if first.tzinfo is None:
            first = first.replace(tzinfo=timezone.utc)
        days = (now - first).days
        if days < NEW_DAYS:
            found.append(
                Phantom(
                    ecosystem,
                    name,
                    "new",
                    f"First published {days} day(s) ago. Brand-new packages "
                    "with names an AI suggested are a common squatting trick; check who publishes it.",
                    "high",
                )
            )
    return found + lookalike_finding


def check(
    packages: list[tuple[str, str]], get: Callable = requests.get, now: Optional[datetime] = None
) -> list[Phantom]:
    if not packages:
        return []
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = pool.map(lambda p: check_one(p[0], p[1], get=get, now=now), packages)
    order = {"critical": 0, "high": 1, "medium": 2}
    flat = [f for r in results for f in r]
    return sorted(flat, key=lambda f: (order.get(f.severity, 3), f.ecosystem, f.name.lower()))
