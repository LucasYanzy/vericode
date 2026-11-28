"""Regression tests for --strict exit-code semantics."""

from unittest.mock import patch

from click.testing import CliRunner

from vericode.cli import main


def _result(statuses):
    return {
        "checks": [{"status": s} for s in statuses],
        "secrets": [],
        "cves": [],
    }


def test_strict_fails_when_a_check_errors():
    with patch("vericode.cli.run", return_value=_result(["error"])):
        out = CliRunner().invoke(main, [".", "--strict"])
    assert out.exit_code == 1


def test_strict_still_fails_when_a_check_fails():
    with patch("vericode.cli.run", return_value=_result(["fail"])):
        out = CliRunner().invoke(main, [".", "--strict"])
    assert out.exit_code == 1


def test_strict_passes_when_everything_is_ok():
    with patch("vericode.cli.run", return_value=_result(["pass", "skip"])):
        out = CliRunner().invoke(main, [".", "--strict"])
    assert out.exit_code == 0


# Gaps found by an audit of CLI coverage: these options were only tested below the CLI.
KEY = "sk_live_" + "abcdefghijklmnopqrstuvwxyz012345"


def test_no_checks_flag_skips_typecheck_and_tests(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n')
    with (
        patch("vericode.core.projects.run_tests") as tests,
        patch("vericode.core.projects.run_typecheck") as types,
    ):
        out = CliRunner().invoke(main, [str(tmp_path), "--no-checks", "--no-cve", "--json"])
    assert out.exit_code == 0, out.output
    assert '"checks": []' in out.output
    tests.assert_not_called()
    types.assert_not_called()


def test_exclude_can_be_repeated(tmp_path):
    for folder in ("fixtures", "samples", "app"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "keys.py").write_text(f'KEY = "{KEY}"\n')
    args = [str(tmp_path), "--no-checks", "--no-cve", "--json"]
    one = CliRunner().invoke(main, [*args, "--exclude", "fixtures"])
    both = CliRunner().invoke(main, [*args, "--exclude", "fixtures", "--exclude", "samples"])
    assert "samples/keys.py" in one.output and "fixtures/keys.py" not in one.output
    assert "samples/keys.py" not in both.output and "app/keys.py" in both.output


def test_help_lists_every_option():
    out = CliRunner().invoke(main, ["--help"])
    assert out.exit_code == 0
    for option in (
        "--json",
        "--strict",
        "--no-cve",
        "--no-checks",
        "--exclude",
        "--reveal-secrets",
        "--sarif",
    ):
        assert option in out.output


def test_missing_target_is_a_usage_error(tmp_path):
    out = CliRunner().invoke(main, [str(tmp_path / "nope")])
    assert out.exit_code == 2
