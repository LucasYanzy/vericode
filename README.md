<div align="center">

![VeriCode](assets/logo.svg)

# VeriCode

**Verify AI-generated code actually works — locally, no config.**

Type-check · run tests · scan for hardcoded secrets · catch hallucinated packages · check dependencies for known CVEs.
One command. Zero setup. Your code never leaves your machine (CVE lookup is keyless & anonymous).

**[Website & live package checker](https://lucasyanzy.github.io/vericode/)** · [中文说明](README.zh-CN.md)

[![CI](https://github.com/LucasYanzy/vericode/actions/workflows/ci.yml/badge.svg)](https://github.com/LucasYanzy/vericode/actions)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![Install from source](https://img.shields.io/badge/install-from%20source-9cf)](https://github.com/LucasYanzy/vericode#quick-start)

</div>

---

## Demo

![VeriCode scanning a project](assets/demo.gif)

```bash
$ pip install -e .
$ cd my-ai-project
$ vericode .

  VeriCode · /home/you/my-ai-project
┏━━━━━━━━━━━┳━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check     ┃ Status ┃ Detail                               ┃
┡━━━━━━━━━━━╇━━━━━━┇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ typecheck │ –      │ mypy/pyright not installed          │
│ tests     │ ✓      │ pytest: passed                      │
└───────────┴────────┴────────────────────────────────────┘
✓ No hardcoded secrets detected
✓ No known vulnerabilities in dependencies

Result: All checks passed (1 skipped)
```

> The GIF is rendered from **real `vericode` stdout** (captured with
> `vericode . --no-cve --exclude tests`). This environment has no `vhs` / `asciinema`,
> so these are terminal renderings rather than a screen recording. [`demo.tape`](demo.tape)
> is kept so `vhs demo.tape` can produce a true recording where vhs is available.

| Pretty report | JSON for CI | CLI help |
|---|---|---|
| ![report](assets/feature-report.png) | ![json](assets/feature-json.png) | ![help](assets/feature-help.png) |

> **Known limit:** a failing CVE lookup degrades to an empty result. A green
> "No known vulnerabilities" line means *no findings returned*, not *lookup verified*.
> Use `--no-cve` when offline, and don't treat that line as a security guarantee.

## Why

AI coding agents write code that *looks* right but often isn't. VeriCode is the
"trust but verify" layer you run before you commit, open a PR, or ship.

| | VeriCode | gitleaks | Snyk | Dependabot | `grep` |
|---|---|---|---|---|---|
| Secret scanning | ✅ built-in | ✅ | ✅ | ❌ | ⚠️ |
| Type-check / test run | ✅ | ❌ | ❌ | ❌ | ❌ |
| Dependency CVE (keyless) | ✅ | ❌ | ✅ (account) | ✅ (PR only) | ❌ |
| Hallucinated / squatted packages | ✅ | ❌ | ❌ | ❌ | ❌ |
| Local-first / no account | ✅ | ✅ | ❌ | ❌ | ✅ |
| One command for all of it | ✅ | ❌ | ❌ | ❌ | ❌ |

## Quick Start

```bash
pipx install git+https://github.com/LucasYanzy/vericode    # or: pip install git+https://…
vericode .                          # everything: type-check, tests, secrets, dependencies
vericode . --no-checks              # security only: secrets + dependencies
```

> **Install note:** the PyPI name `vericode` is already taken by an unrelated
> 2025 package (a pylint/flake8 wrapper by a different author). Until this project
> publishes under a distinct name, install from the repository above — `pip install vericode`
> would install the wrong tool. The distribution name in `pyproject.toml` is `vericode-cli`;
> the command is still `vericode`.

## Use it in CI and before every commit

**GitHub Action.** Fails the job on a hardcoded secret, a hallucinated package or a
known CVE, and shows each finding on the exact line in the Security tab:

```yaml
# .github/workflows/vericode.yml
name: VeriCode
on: [push, pull_request]
jobs:
  vericode:
    runs-on: ubuntu-latest
    permissions: { contents: read, security-events: write }
    steps:
      - uses: actions/checkout@v7
      - id: vericode
        uses: LucasYanzy/vericode@v0.3.0
      - if: always()
        uses: github/codeql-action/upload-sarif@v4
        with: { sarif_file: "${{ steps.vericode.outputs.sarif-file }}" }
```

Inputs: `path` (default `.`), `checks` (`true` to also run your type-check and tests),
`strict` (default `true`), `args` (e.g. `--exclude tests`), `sarif-file`.

**pre-commit.** Blocks a commit that adds a secret or a package that doesn't exist:

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/LucasYanzy/vericode
    rev: v0.3.0
    hooks:
      - id: vericode          # secrets + dependency checks (uses the network)
      # - id: vericode-offline  # secrets only, no network
```

**Any other CI.** `vericode . --no-checks --strict --sarif vericode.sarif` exits 1 on a
finding and writes [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
for GitLab, Azure DevOps or any SARIF viewer. Secret values are never written to SARIF.


## Features

- **Project detection** for Python, Node, Go and Rust (extensible).
- **Type-check**: `mypy`/`pyright`, `tsc --noEmit`, `go vet`, `cargo check`
  (honestly skips when the tool isn't installed).
- **Tests**: `pytest`, `npm test`, `go test`, `cargo test`.
- **Secret scanning**: dependency-free regex + Shannon-entropy heuristics for
  AWS / private keys / Slack / Stripe / GitHub / GitLab tokens, JWTs and
  generic `api_key = "..."` assignments.
- **CVE check**: parses `requirements.txt`, `Pipfile.lock`, `package-lock.json`,
  `go.mod`, `Cargo.lock` and queries the free, keyless [OSV API](https://osv.dev).
- **Try it in the browser**: the [website](https://lucasyanzy.github.io/vericode/) asks PyPI or npm
  whether a package name is real, using the same rules.
- **Hallucinated-dependency check** ("slopsquatting"): AI assistants invent
  package names that don't exist (5.2% of suggested packages for commercial models
  and 21.7% for open-source ones in
  [Spracklen et al., USENIX Security 2025](https://arxiv.org/abs/2406.10279)),
  and attackers register those names. For every package declared in
  `requirements*.txt`, `pyproject.toml` and `package.json`, VeriCode asks PyPI
  or npm whether it exists (**critical** if not), whether it first appeared in
  the last 30 days (**high**), and whether it is one letter away from a very
  popular package, such as `numpi` for `numpy` (**medium**). Critical and high fail the run.
- **`--json`** for machine consumption, **`--strict`** for CI, **`--no-cve`**
  to skip the network (CVE and registry lookups), **`--no-checks`** for security checks
  only, **`--sarif FILE`** for code scanning, **`--exclude`** to ignore paths.

> **Secret values are masked by default.** A scanner that prints the credential it
> found becomes a liability the moment its output is pasted into a CI log or a bug
> report, so findings show `api_key = '********'` and keep the file/line for you to
> jump to. Pass `--reveal-secrets` when you deliberately want the raw value (e.g.
> fixing the line locally) — and don't redirect that output into a shared log.

## Architecture

```mermaid
flowchart TD
    CLI[vericode CLI / --json / --strict] --> Core[core.run]
    Core --> Proj[projects: detect + typecheck + test]
    Core --> Scan[scanner: secret scan]
    Core --> Deps[deps: parse lockfiles]
    Deps --> OSV[(OSV API keyless)]
    Core --> Phantom[phantom: does each package exist?]
    Phantom --> Reg[(PyPI / npm registry)]
    Core --> Report[report: rich / JSON]
```

## Roadmap

- [x] SARIF output for GitHub code scanning
- [x] GitHub Action and pre-commit hook
- [ ] HTML report
- [ ] Historical trend comparison
- [ ] Configurable rule allow/deny lists

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Small, atomic PRs welcome.

## License

[MIT](LICENSE) © 2026 LucasYanzy
