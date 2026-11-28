"""Hallucinated-dependency check, with the registries mocked."""

import json
from datetime import datetime, timezone

import requests

from vericode import core, phantom

NOW = datetime(2026, 11, 28, tzinfo=timezone.utc)


class Resp:
    def __init__(self, status, payload=None):
        self.status_code = status
        self._payload = payload or {}

    def json(self):
        return self._payload


def pypi(first_upload):
    return Resp(200, {"releases": {"1.0": [{"upload_time_iso_8601": first_upload}]}})


def fake_registry(url, timeout, headers):
    if url.endswith("/fastapi-auth-helperz/json"):
        return Resp(404)
    if url.endswith("/brandnew-ai-utils/json"):
        return pypi("2026-11-25T10:00:00Z")
    if url.endswith("/reqeusts/json"):
        return pypi("2019-01-01T00:00:00Z")
    if url.endswith("/flaky/json"):
        raise requests.ConnectionError("offline")
    if url.endswith("%2fmissing-thing") or url.endswith("/left-padz"):
        return Resp(404)
    if "registry.npmjs.org" in url:
        return Resp(200, {"time": {"created": "2015-03-01T00:00:00Z"}})
    return pypi("2012-05-01T00:00:00Z")


def test_flags_missing_new_and_lookalike_packages():
    found = phantom.check(
        [
            ("PyPI", "requests"),
            ("PyPI", "fastapi-auth-helperz"),
            ("PyPI", "brandnew-ai-utils"),
            ("PyPI", "reqeusts"),
            ("npm", "@acme/missing-thing"),
            ("npm", "react"),
        ],
        get=fake_registry,
        now=NOW,
    )
    by_name = {(f.name, f.problem): f for f in found}
    assert by_name[("fastapi-auth-helperz", "missing")].severity == "critical"
    assert by_name[("@acme/missing-thing", "missing")].severity == "critical"
    assert by_name[("brandnew-ai-utils", "new")].severity == "high"
    assert "2 day" in by_name[("brandnew-ai-utils", "new")].detail
    assert by_name[("reqeusts", "lookalike")].severity == "medium"
    assert "requests" in by_name[("reqeusts", "lookalike")].detail
    # Real, established packages say nothing; the worst problems come first.
    assert not any(f.name in ("requests", "react") for f in found)
    assert found[0].severity == "critical"


def test_network_trouble_is_skipped_not_reported():
    assert phantom.check([("PyPI", "flaky")], get=fake_registry, now=NOW) == []
    assert phantom.check([("PyPI", "x")], get=lambda *a, **k: Resp(503), now=NOW) == []


def test_lookalikes_only_near_popular_names():
    assert phantom.lookalike("PyPI", "reqeusts") == "requests"
    assert phantom.lookalike("PyPI", "requests") is None
    assert phantom.lookalike("npm", "expres") == "express"
    assert phantom.lookalike("npm", "lodahs") == "lodash"
    assert phantom.lookalike("PyPI", "my-internal-tool") is None


def test_declared_packages_reads_requirements_pyproject_and_package_json(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "requests>=2\n# comment\nflask[async]==3.0 ; python_version>'3.8'\n-r other.txt\n"
        "git+https://github.com/x/y.git\npkg @ https://example.com/p.whl\n"
    )
    (tmp_path / "requirements-dev.txt").write_text("pytest\n")
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nkeywords = ["ai", "cli"]\ndependencies = ["httpx>=0.27", "Rich"]\n'
        '[project.optional-dependencies]\ndev = ["ruff"]\n[tool.ruff.lint]\nselect = ["E", "F"]\n'
    )
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "dependencies": {"react": "^19", "local-lib": "file:../lib"},
                "devDependencies": {"vitest": "^2"},
            }
        )
    )
    found = phantom.declared_packages(tmp_path)
    assert (
        ("PyPI", "requests") in found and ("PyPI", "flask") in found and ("PyPI", "pytest") in found
    )
    assert ("PyPI", "httpx") in found and ("PyPI", "Rich") in found and ("PyPI", "ruff") in found
    assert ("npm", "react") in found and ("npm", "vitest") in found
    names = {n for _, n in found}
    # Keywords, tool settings, URLs and local paths are not dependencies.
    assert not names & {"ai", "cli", "E", "F", "local-lib", "pkg", "demo"}


def test_run_fails_on_a_hallucinated_dependency(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("fastapi-auth-helperz\n")
    monkeypatch.setattr(core.deps, "query_osv", lambda d: [])
    monkeypatch.setattr(phantom.requests, "get", fake_registry)
    result = core.run(tmp_path, json_output=True)
    assert result["ok"] is False
    assert result["phantoms"][0]["problem"] == "missing"
    assert "1 suspicious dep(s)" in result["summary"]
    # --no-cve turns every network check off.
    assert core.run(tmp_path, json_output=True, no_cve=True)["phantoms"] == []


def test_strict_exits_nonzero_on_a_hallucinated_dependency(tmp_path, monkeypatch):
    from click.testing import CliRunner

    from vericode.cli import main

    (tmp_path / "requirements.txt").write_text("fastapi-auth-helperz\n")
    monkeypatch.setattr(core.deps, "query_osv", lambda d: [])
    monkeypatch.setattr(phantom.requests, "get", fake_registry)
    assert CliRunner().invoke(main, [str(tmp_path), "--strict", "--json"]).exit_code == 1
    assert (
        CliRunner().invoke(main, [str(tmp_path), "--strict", "--json", "--no-cve"]).exit_code == 0
    )


def test_established_npm_packages_skip_the_full_document():
    calls = []

    def get(url, timeout, headers):
        calls.append(url)
        if "api.npmjs.org/downloads" in url:
            return Resp(200, {"downloads": 50_000_000 if url.endswith("/typescript") else 3})
        if url.endswith("/tiny-new-thing"):
            return Resp(200, {"time": {"created": "2026-11-27T00:00:00Z"}})
        return Resp(404)

    assert phantom.check([("npm", "typescript")], get=get, now=NOW) == []
    assert calls == ["https://api.npmjs.org/downloads/point/last-week/typescript"]

    found = phantom.check([("npm", "tiny-new-thing")], get=get, now=NOW)
    assert [f.problem for f in found] == ["new"]
    # A lookalike is still flagged even when it is popular.
    assert [
        f.problem
        for f in phantom.check(
            [("npm", "expres")], get=lambda *a, **k: Resp(200, {"downloads": 10**6}), now=NOW
        )
    ] == ["lookalike"]
