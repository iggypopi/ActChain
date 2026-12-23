# ActChain - GitHub Actions Security Scanner

[![CI](https://github.com/iggypopi/ActChain/actions/workflows/ci.yml/badge.svg)](https://github.com/iggypopi/ActChain/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

ActChain scans a repository's GitHub Actions workflows together with every
action they use, at any depth. It fetches each action at an exact commit,
runs several scanners and its own supply-chain checks over the whole chain,
and can open a pull request that pins your workflows to the commits it
scanned.

## 🔍 What It Checks

| Check | What it looks for | Runs when |
| ----- | ----------------- | --------- |
| **[zizmor](https://github.com/zizmorcore/zizmor)** | Workflow and action misconfiguration: template injection, dangerous triggers, excessive permissions, unpinned references and more | Always (installed with ActChain) |
| **Built-in rule pack** | 15 rules for malicious or dangerous behaviour in workflow and action files: reverse shells, encoded payloads, secret exfiltration, runner memory scraping, remote scripts piped to a shell | Always (no external binary) |
| **OpenGrep / Semgrep** | The same rule pack through the real engine, plus your own rule files (`--opengrep-rules`) | When `semgrep` or `opengrep` is installed |
| **Graph checks** | Known-vulnerable and compromised action versions (GitHub Advisory Database), impostor commits, renamed / archived / disabled action repositories, mutable references inside pinned actions | Always (`--no-graph-checks` to skip) |
| **AI analysis** | Triage of the findings and an audit of action definitions for malicious behaviour | Only with `--ai` |

Every scan ends with a **Coverage** panel that says which scanners and checks
ran and what could not be checked. A scan with gaps is never presented as
clean.

The full rule list, each graph check and the known limitations are in
[Documentation.md](Documentation.md).

To see the checks fire, scan the showcase workflow in the demo repository:
`actchain scan --repo iggypopi/actchain-demo --workflow-path examples/supply-chain-risks.yml`

It reports one malicious finding (`tj-actions/changed-files@v45.0.7`, listed
as compromised by an advisory), a possibly compromised version that could not
be verified (`reviewdog/action-setup@v1`), an impostor commit, a renamed
repository and mutable references inside a pinned action, next to the zizmor
findings, and exits with code 2.

## 📦 Installation

Requires Python 3.10 or higher and a GitHub token.

```bash
pip install git+https://github.com/iggypopi/ActChain.git
```

or from a clone:

```bash
git clone https://github.com/iggypopi/ActChain.git
cd ActChain
pip install .
```

zizmor is installed as a dependency and the built-in rules ship inside the
package. Optional additions:

```bash
pip install "actchain[ai]"    # AI analysis (--ai) via the Anthropic API
pip install "actchain[pdf]"   # PDF reports (--pdf)
pip install "actchain[full]"  # both
pip install semgrep           # OpenGrep/Semgrep scanner (or install OpenGrep)
```

[Graphviz](https://graphviz.org/download/) is needed only for
`--dependency-graph`. `actchain info` shows what is installed.

## 🔧 Quick Start

```bash
export GITHUB_TOKEN="your_github_token_here"

# Scan one workflow (interactive selection)
actchain scan --repo owner/repository

# Scan every workflow in .github/workflows
actchain scan --repo owner/repository --scan-all-workflows

# Preview a pinning pull request: all workflows, PDF report, no writes
actchain scan --repo owner/repository --full --create-pr --dry-run

# Open the pinning pull request
actchain scan --repo owner/repository --full --create-pr
```

Prefer the environment variable over `--token`: command-line arguments end up
in shell history and the process list. When neither is set, ActChain uses the
GitHub CLI token (`gh auth token`) and says so. Inside a clone you can omit
`--repo`; it is inferred from the `origin` remote (github.com only).

## 📋 Usage

The most used `actchain scan` options (`actchain scan --help` and
[Documentation.md](Documentation.md#cli-reference) list all of them):

| Option | Effect |
| ------ | ------ |
| `--repo, -r` | Repository as `owner/repo` |
| `--workflow-path PATH` | Scan one workflow file |
| `--scan-all-workflows` | Scan every workflow without the selection prompt |
| `--scanner [zizmor\|opengrep\|builtin\|all]` | Scanner to run (default `all`: every available one) |
| `--min-severity LEVEL` | Lowest severity to report (default `low`) |
| `--max-depth N` | How deep to follow the action chain (default 5) |
| `--no-graph-checks` | Skip the graph checks |
| `--opengrep-rules PATH` | Extra Semgrep/OpenGrep rule file or directory (repeatable) |
| `--ai` | Opt-in AI analysis |
| `--pdf`, `--dependency-graph` | Extra report outputs |
| `--create-pr`, `--dry-run`, `--yes` | Pinning pull request (see below) |
| `--full` | Shortcut for `--scan-all-workflows --pdf` |
| `--output-dir, -o` | Report directory (default `./actchain_reports`) |

Other commands:

```bash
actchain info                                        # Environment and scanner status
actchain setup [--install-all]                       # Check setup; optionally pip-install zizmor and semgrep
actchain test-scanner [zizmor|opengrep|builtin|all]  # Verify that scanners run (default: all)
actchain list-workflows --repo owner/repo            # List workflows in a repository
```

## 📌 Pinning Pull Requests

`actchain scan --create-pr` rewrites every mutable `uses:` reference in your
workflows (`owner/repo@v4`, branch refs) to the exact commit SHA whose content
this scan fetched and scanned, and opens one pull request with the change.
References are never resolved a second time.

The pull request opens only when the **policy gate** passes. The gate requires
zizmor and every graph check to have run, and it blocks on:

- any finding at or above `--pr-gate-severity` (default `high`), and any
  finding flagged malicious;
- any finding whose severity is missing or not recognised;
- anything that could not be checked: scanner or graph-check errors, a
  workflow that failed to download or parse, an unresolved reference, a
  reference beyond `--max-depth` or the action limit, a reusable workflow
  that was not scanned, a pinned commit or an advisory match that could not
  be verified;
- with `--ai`: an AI audit that failed, skipped or truncated anything. Every
  scanned action must have been audited in full.

An unpinned-reference finding does not block when this pull request rewrites
that reference; the exemption is counted per reference. Lines the planner
does not rewrite (more than one `uses` on a line, an unusual YAML shape, a
file that uses YAML anchors or aliases) are named in the gate verdict with
file, line and reason, and have to be pinned by hand.
Mutable references *inside* third-party actions cannot be fixed by pinning;
they are reported as residual risk and block only with `--strict-transitive`.
AI triage verdicts never unblock the gate.

Safety properties:

- An interactive run shows the pin table and asks before pushing anything
  (`--yes` skips the prompt); `--dry-run` writes nothing to the repository and
  saves `pinning_preview.diff` next to the reports.
- The pull request is one commit on a fresh `actchain/pin-actions-<timestamp>`
  branch, never force-pushed, and creation aborts if a workflow file changed
  since the scan.
- `docker://` images and local `./` actions are never rewritten.
- The token needs `contents:write`, `pull-requests:write` and `workflows:write` (classic token: the `repo` and `workflow` scopes), because the PR changes files under `.github/workflows`.

The exact gate rules are in
[Documentation.md](Documentation.md#pinning-policy-gate).

## 🤖 AI Analysis

`--ai` is opt-in and needs `pip install "actchain[ai]"` and an
`ANTHROPIC_API_KEY` environment variable (never a CLI flag). Without them the
scan stops before it starts, with the reason. Two agents run:

1. **Triage** annotates each tool finding as `confirmed`,
   `likely_false_positive` or `needs_review`. Verdicts are advisory: they
   never remove a finding and never loosen the gate.
2. **Audit** reads up to 30 action definition files (deepest and least-pinned
   first; official `actions/*` and `github/*` actions last) and looks for
   malicious behaviour. It can only add findings, labeled
   `AI Audit (Claude)`.

Usage is capped at 12 API requests per scan. If an AI request fails, the scan
still completes and the terminal and reports give the reason.

## 🔒 Network and Privacy

By default ActChain contacts only the GitHub API, to read the workflows and
actions you scan and the metadata the graph checks need. Scanners run locally
and offline on temporary copies of single files, with credentials removed
from their environment, and comments or configuration in scanned content
cannot switch them off. Two options add a destination, each announced at run
time: `--ai` sends the findings and up to 30 action definition files to the
Anthropic API, and `--opengrep-registry` makes the Semgrep/OpenGrep engine
download the `p/github-actions` ruleset from semgrep.dev (your IP address and
the ruleset name reach it; scanned files do not). There is no telemetry, and
reports are written only to your output directory. Details:
[SECURITY.md](SECURITY.md).

## 🚦 Exit Codes

| Code | Meaning |
| ---- | ------- |
| `0`  | The scan completed and coverage is complete. A pinning pull request blocked by the gate on a fully covered scan is a policy outcome, not an error |
| `1`  | The scan failed or coverage is incomplete for any reason: a scanner or graph check recorded an error; a workflow could not be downloaded or parsed; a reference was not resolved, is beyond `--max-depth` or the action limit, or is a reusable workflow that was not scanned; a graph check did not run (unless `--no-graph-checks`); a pipeline stage failed; the report is missing; or the requested pull request could not be created. Also invalid options |
| `2`  | A finding is flagged malicious (takes precedence over `1`) |

Malicious findings come from three places: an action version that a GitHub
advisory lists as compromised, the built-in rule
`actchain-runner-memory-access`, and the AI audit.

## 📊 Reports

Each scan writes a timestamped directory under the output directory:

- **JSON** (`consolidated_report.json`, schema 1.2): findings, dependencies,
  statistics, a `coverage` object, and the gate verdict and pin plan when
  `--create-pr` ran
- **HTML**: findings grouped by severity, malicious banner, coverage, gate and
  AI sections
- **PDF** (`--pdf`): a short executive summary
- **Dependency trees** (one text file per workflow), an optional Graphviz
  graph, and `pinning_preview.diff` with `--create-pr`

Reports contain repository names, file paths and finding details; avoid
committing them.

## ⚠️ Limits

- **Reusable workflows** (job-level `uses:`) are listed but not scanned. A
  repository that calls another repository's reusable workflow therefore
  exits with code 1 and cannot pass `--create-pr` yet. The same holds when an
  action in the chain uses a local action that it generates at run time
  (`pypa/gh-action-pypi-publish` does): that path cannot be read.
- **Only action definition files are read.** Code an action runs from other
  files (`dist/index.js`, shell scripts) and container images are not
  analysed.
- **The built-in rules match text.** They do not follow variables, aliases or
  scripts fetched in one step and run in another.
- **Advisory matching follows version ranges** and the version tags on the
  scanned commit; the commit itself is not analysed. Advisories identify
  releases by name, so someone who can push tags to an action's repository
  can make an affected commit look unaffected.
- **Pinning is a line-based rewrite.** Files with YAML anchors or aliases
  and unusual `uses` lines are left to be pinned by hand.

See [Documentation.md](Documentation.md#limits-and-known-limitations) for the
full list.

### Windows: scanner "blocked by OS policy"

Scanner binaries (zizmor, Semgrep, OpenGrep) are not Authenticode-signed, so
Smart App Control or an App Control/WDAC policy may refuse to run them.
ActChain reports this as *Blocked by OS policy* in `actchain info`,
`actchain setup` and scan errors. Allow the binary in your policy, turn Smart
App Control off (one-way on Windows 11), or run ActChain inside WSL.

## 🛡️ Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability and how
ActChain handles your token and data. ActChain's own CI pins all GitHub
Actions to commit SHAs — the practice `--create-pr` automates.

## 🤝 Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the
development setup, quality checks and security invariants.

## 📄 License

ActChain is licensed under the MIT License — see [LICENSE](LICENSE).

### Third-Party Dependencies

- **[zizmor](https://github.com/zizmorcore/zizmor)** — MIT License — GitHub Actions security scanner by William Woodruff
- **[OpenGrep](https://github.com/opengrep/opengrep)** — LGPL-2.1 License — static analysis tool (fork of the Semgrep community engine)
- **[PyGithub](https://github.com/PyGithub/PyGithub)** — LGPL-3.0 License — GitHub API library
- **[Rich](https://github.com/Textualize/rich)** — MIT License — terminal formatting library
- **[Click](https://github.com/pallets/click)** — BSD-3-Clause License — command line interface
- **[PyYAML](https://github.com/yaml/pyyaml)** — MIT License — YAML parser
- **[fpdf2](https://github.com/py-pdf/fpdf2)** — LGPL-3.0 License — PDF generation (optional `pdf` extra)
- **[Anthropic SDK](https://github.com/anthropics/anthropic-sdk-python)** — MIT License — Claude API client (optional `ai` extra)

See the [NOTICE](NOTICE) file for complete third-party license information.

### Disclaimer

ActChain is an independent open source project and is not affiliated with or
endorsed by GitHub, Inc., the zizmor project, Semgrep, Inc., Anthropic, PBC,
or any other third-party organizations whose tools or services may be
integrated with or referenced by ActChain. GitHub Actions is a trademark of
GitHub, Inc.

## 🆘 Support

- **Issues**: [GitHub Issues](https://github.com/iggypopi/ActChain/issues)
- **Security**: report privately via [SECURITY.md](SECURITY.md)
- **Documentation**: [Documentation.md](Documentation.md)

## 🚧 Roadmap

- [ ] Scanning reusable workflows
- [ ] Native `gh actions-lock` integration
- [ ] Running ActChain as a GitHub Action

## Author

**[Igor Stepansky](https://github.com/iggypopi)**
