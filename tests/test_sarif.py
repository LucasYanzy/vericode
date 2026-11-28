"""SARIF output for GitHub code scanning."""

import json

from click.testing import CliRunner
from test_phantom import fake_registry

from vericode import core, phantom, sarif
from vericode.cli import main


def _project(tmp_path):
    (tmp_path / "requirements.txt").write_text("requests==2.0\nfastapi-auth-helperz\n")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "settings.py").write_text(
        'DEBUG = True\nAWS_KEY = "AKIA' + "ABCDEFGHIJKLMNOP" + '"\n'
    )
    return tmp_path


def _result(tmp_path, monkeypatch):
    monkeypatch.setattr(
        core.deps,
        "query_osv",
        lambda d: [core.deps.Vuln("requests", "2.0", "GHSA-xxxx", "Leaks headers")],
    )
    monkeypatch.setattr(phantom.requests, "get", fake_registry)
    return core.run(_project(tmp_path), json_output=True)


def test_sarif_has_one_located_result_per_finding(tmp_path, monkeypatch):
    log = sarif.build(_result(tmp_path, monkeypatch), base=tmp_path)
    assert log["version"] == "2.1.0"
    run = log["runs"][0]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    secret = next(r for r in run["results"] if r["ruleId"].startswith("secret/"))
    loc = secret["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "app/settings.py"
    assert loc["region"]["startLine"] == 2
    # The credential itself never goes into the uploadable file.
    assert "ABCDEFGHIJKLMNOP" not in json.dumps(log)

    cve = by_rule["dependency/known-vulnerability"]
    assert "GHSA-xxxx" in cve["message"]["text"]
    assert cve["locations"][0]["physicalLocation"]["region"]["startLine"] == 1

    missing = by_rule["dependency/missing"]
    assert missing["level"] == "error"
    loc = missing["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "requirements.txt"
    assert loc["region"]["startLine"] == 2

    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert set(rules) == set(by_rule) | {secret["ruleId"]}
    assert rules["dependency/missing"]["properties"]["security-severity"] == "9.5"
    assert all(r["partialFingerprints"]["vericode/v1"] for r in run["results"])


def test_sarif_paths_are_relative_to_the_repo_when_scanning_a_subfolder(tmp_path, monkeypatch):
    sub = tmp_path / "service"
    sub.mkdir()
    result = _result(sub, monkeypatch)
    log = sarif.build(result, base=tmp_path)
    uris = {
        r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in log["runs"][0]["results"]
    }
    assert "service/requirements.txt" in uris and "service/app/settings.py" in uris


def test_cli_writes_sarif_file_and_stdout(tmp_path, monkeypatch):
    _result(tmp_path, monkeypatch)  # installs the fakes
    out = tmp_path / "vericode.sarif"
    res = CliRunner().invoke(main, [str(tmp_path), "--json", "--sarif", str(out)])
    assert res.exit_code == 0, res.output
    assert json.loads(out.read_text())["runs"][0]["results"]

    res = CliRunner().invoke(main, [str(tmp_path), "--sarif", "-"])
    assert res.exit_code == 0, res.output
    assert json.loads(res.output)["version"] == "2.1.0"

    res = CliRunner().invoke(main, [str(tmp_path), "--json", "--sarif", "-"])
    assert res.exit_code == 2


def test_empty_result_is_valid_sarif(tmp_path):
    log = sarif.build(core.run(tmp_path, json_output=True, no_cve=True), base=tmp_path)
    assert log["runs"][0]["results"] == []
    assert log["runs"][0]["tool"]["driver"]["rules"] == []


def test_no_checks_skips_typecheck_and_tests(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n')
    result = core.run(tmp_path, json_output=True, no_cve=True, no_checks=True)
    assert result["checks"] == []
    assert result["network_checks"] is False
    assert result["ok"] is True
