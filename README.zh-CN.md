<div align="center">

![VeriCode](assets/logo.svg)

# VeriCode

**验证 AI 生成的代码真的能用 —— 本地运行，零配置。**

类型检查 · 跑测试 · 扫描硬编码密钥 · 揪出 AI 编造的依赖包 · 检查依赖已知漏洞。
一条命令，无需配置，代码不出本机（CVE 查询免密钥、匿名）。

**[官网和在线包检查](https://lucasyanzy.github.io/vericode/)** · [English](README.md)

[![CI](https://github.com/LucasYanzy/vericode/actions/workflows/ci.yml/badge.svg)](https://github.com/LucasYanzy/vericode/actions)
[![MIT License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)](https://www.python.org/)
[![从源码安装](https://img.shields.io/badge/install-from%20source-9cf)](https://github.com/LucasYanzy/vericode#quick-start)

</div>

---

## 演示

![VeriCode 扫描演示](assets/demo.gif)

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

> GIF 由**真实 `vericode` stdout** 渲染而成（采集命令 `vericode . --no-cve --exclude tests`）。
> 本环境没有 `vhs` / `asciinema`，因此是终端帧渲染，不是屏幕录屏。保留 [`demo.tape`](demo.tape)，
> 在装有 vhs 的机器上执行 `vhs demo.tape` 可生成真正的录屏。

| 终端报告 | CI 用 JSON | 命令帮助 |
|---|---|---|
| ![report](assets/feature-report.png) | ![json](assets/feature-json.png) | ![help](assets/feature-help.png) |

> **已知限制**：CVE 查询失败会静默降级为空结果。「未发现已知漏洞」表示*没有返回结论*，
> 不等于*查询已验证*。离线请用 `--no-cve`，且不要把这行当作安全保证。

## 为什么需要它

AI 编码 Agent 写出来的代码「看起来对」但常常不对。VeriCode 是你在提交、开 PR
或上线之前的那道「先验证再信任」关卡。

| | VeriCode | gitleaks | Snyk | Dependabot | `grep` |
|---|---|---|---|---|---|
| 密钥扫描 | ✅ 内置 | ✅ | ✅ | ❌ | ⚠️ |
| 类型检查 / 跑测试 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 依赖 CVE（免密钥） | ✅ | ❌ | ✅（需账号） | ✅（仅 PR） | ❌ |
| AI 编造 / 抢注的包 | ✅ | ❌ | ❌ | ❌ | ❌ |
| 本地优先 / 免账号 | ✅ | ✅ | ❌ | ❌ | ✅ |
| 一条命令全包 | ✅ | ❌ | ❌ | ❌ | ❌ |

## 快速开始

```bash
pipx install git+https://github.com/LucasYanzy/vericode    # 或：pip install git+https://…
vericode .                          # 全部检查：类型检查、测试、密钥、依赖
vericode . --no-checks              # 只做安全检查：密钥 + 依赖
```

> **安装说明**：PyPI 上的 `vericode` 名字已被 2025 年另一个作者发布的同名包
> （pylint/flake8 包装器）占用。本项目改用 `vericode-cli` 作为发行名、命令仍是 `vericode`；
> 在改用独立名字发布前，请从本仓库安装，直接 `pip install vericode` 会装错工具。

## 接入 CI 和每次提交

**GitHub Action**：发现硬编码密钥、AI 编造的包或已知 CVE 时让任务失败，并在 Security
页面把每个问题标到具体那一行：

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

参数：`path`（默认 `.`）、`checks`（设为 `true` 时同时跑类型检查和测试）、`strict`（默认
`true`）、`args`（如 `--exclude tests`）、`sarif-file`。

**pre-commit**：提交里出现密钥或不存在的包时直接拦下：

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/LucasYanzy/vericode
    rev: v0.3.0
    hooks:
      - id: vericode          # 密钥 + 依赖检查（需要联网）
      # - id: vericode-offline  # 只查密钥，不联网
```

**其他 CI**：`vericode . --no-checks --strict --sarif vericode.sarif` 发现问题时退出码为 1，
并输出 [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)，
GitLab、Azure DevOps 或任何 SARIF 查看器都能读。SARIF 里永远不会写入密钥原文。


## 功能

- **项目探测**：自动识别 Python / Node / Go / Rust（可扩展）。
- **类型检查**：`mypy`/`pyright`、`tsc --noEmit`、`go vet`、`cargo check`
  （工具未安装时诚实跳过）。
- **测试**：`pytest`、`npm test`、`go test`、`cargo test`。
- **密钥扫描**：零依赖的正则 + 香农熵启发式，覆盖 AWS / 私钥 / Slack /
  Stripe / GitHub / GitLab Token、JWT 以及通用的 `api_key = "..."` 赋值。
- **CVE 检查**：解析 `requirements.txt`、`Pipfile.lock`、`package-lock.json`、
  `go.mod`、`Cargo.lock`，并查询免费、免密钥的 [OSV API](https://osv.dev)。
- **在浏览器里试**：[官网](https://lucasyanzy.github.io/vericode/)可以直接问 PyPI 或 npm 某个包名是否真实存在，规则和命令行一样。
- **AI 编造依赖检查**（"slopsquatting"）：AI 助手经常写出根本不存在的包名
  （[Spracklen 等，USENIX Security 2025](https://arxiv.org/abs/2406.10279)
  测得商用模型推荐的包有 5.2% 不存在，开源模型高达 21.7%），攻击者会抢注这些名字。VeriCode 会对
  `requirements*.txt`、`pyproject.toml`、`package.json` 里声明的每个包去问
  PyPI 或 npm：包是否存在（不存在为 **critical**）、是否 30 天内才首次发布
  （**high**）、是否和某个热门包只差一个字母，比如把 `numpy` 写成 `numpi`（**medium**）。
  critical 和 high 会让检查失败。
- **`--json`** 供程序消费，**`--strict`** 用于 CI，**`--no-cve`** 跳过联网（CVE 和包注册表查询），**`--no-checks`** 只做安全检查，**`--sarif FILE`** 输出给代码扫描，
  **`--exclude`** 忽略指定路径。

> **密钥值默认打码。** 一个会把发现的凭证原样打印出来的扫描器，一旦输出被贴进
> CI 日志或 issue 就会变成新的风险源。因此结果里只显示 `api_key = '********'`，
> 同时保留文件与行号供你跳转定位。确实需要原文时（例如本地修那一行）加
> `--reveal-secrets`——但别把它的输出重定向到共享日志。

## 架构

```mermaid
flowchart TD
    CLI[vericode CLI / --json / --strict] --> Core[core.run]
    Core --> Proj[projects: 探测 + 类型检查 + 测试]
    Core --> Scan[scanner: 密钥扫描]
    Core --> Deps[deps: 解析 lockfile]
    Deps --> OSV[(OSV API 免密钥)]
    Core --> Phantom[phantom: 每个包是否真实存在]
    Phantom --> Reg[(PyPI / npm 注册表)]
    Core --> Report[report: rich / JSON]
```

## 路线图

- [x] SARIF 输出，接入 GitHub code scanning
- [x] GitHub Action 和 pre-commit 钩子
- [ ] HTML 报告
- [ ] 历史趋势对比
- [ ] 可配置的规则白/黑名单

## 贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。欢迎小而原子的 PR。

## 许可证

[MIT](LICENSE) © 2026 LucasYanzy
