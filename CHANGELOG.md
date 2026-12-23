# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-23

**Upgrade notes.** Four changes can alter the result of an existing command
or CI job:

- A scan whose coverage is incomplete for any reason now exits with code 1
  (it used to exit 0): a scanner or graph-check error, a workflow that could
  not be downloaded or parsed, an unresolved reference, a reference beyond
  `--max-depth` or the action limit, a reusable workflow that was not
  scanned. A repository that calls another repository's reusable workflow
  therefore exits with code 1 and cannot pass `--create-pr` yet.
- `--create-pr` now requires the zizmor scanner and the graph checks, and the
  policy gate blocks in more situations (see Changed).
- The OpenGrep/Semgrep scanner no longer downloads the `p/github-actions`
  registry ruleset unless you pass `--opengrep-registry`.
- The JSON report schema is 1.2. Fields were added; none were removed.

### Added
- **Graph checks**: supply-chain checks over the resolved action chain, at
  any depth, using only the GitHub API. They run on every scan
  (`--no-graph-checks` skips them; `--graph-checks-budget` caps their API
  requests, default 400):
  - known-vulnerable and compromised action versions from the GitHub
    Advisory Database. A version that an advisory lists as compromised is
    critical, raises the malicious alert and exits with code 2. The verdict
    depends on the scanned commit, not on how the reference is written. When
    a floating tag covered by a malware advisory points at the commit and
    the commit also carries a full release tag outside the range, the result
    is `actchain-compromised-action-unverified` (high, not flagged
    malicious, always blocks the pinning gate)
  - impostor commits: a pinned SHA that does not belong to the repository it
    names. "Could not verify" is reported as its own finding
  - renamed, archived and disabled action repositories
  - mutable references inside pinned actions, which pinning does not freeze
- **Built-in rule pack**: 15 rules for malicious or dangerous behaviour in
  workflow and action files (reverse shells, encoded payloads, environment
  exfiltration, runner memory access and others), evaluated in-process on
  every scan with no external binary (`--scanner builtin`). A match of
  `actchain-runner-memory-access` (a read of `/proc/<pid>/mem` or the
  `isSecret` extraction expression) raises the malicious alert; no other
  rule does
- `--opengrep-rules PATH` runs your own Semgrep/OpenGrep rule files through
  the OpenGrep scanner; `--opengrep-registry` opts in to the semgrep.dev
  registry ruleset
- `--honor-ignores` honours inline `# zizmor: ignore[...]` comments in the
  scanned repository's own workflows. Every output states when it was used
- `--strict-transitive` makes mutable references inside third-party actions
  block the pinning pull request
- **Coverage**: every scan ends with a Coverage panel listing the scanners
  and graph checks that ran and everything that could not be checked. The
  JSON report has a `coverage` object, and the HTML and PDF reports a
  coverage section
- Local actions (`uses: ./path`) are fetched from the scanned repository and
  scanned like any other action, including the actions they use
- Reusable workflows called at job level are listed in the dependency tree
  as not scanned
- Report schema 1.2: `coverage`; `confidence` and `also_detected_by` on
  findings; `residual_findings` and `honor_ignores` on the gate; advisory,
  commit and repository details on graph-check findings
- The pinning pull request body states how many findings it fixes and lists
  residual risk

### Changed
- **Exit code 1 for incomplete scans.** Whatever makes coverage incomplete
  now ends the scan with exit code 1 and a "Coverage — INCOMPLETE" panel: a
  scanner, discovery or graph-check error, a workflow that could not be
  downloaded or parsed, an unresolved reference, a reference beyond
  `--max-depth` or the action limit, a reusable workflow that was not
  scanned, or a graph check that did not run (unless `--no-graph-checks`).
  Exit code 2 (malicious) takes precedence. A pull request blocked by the
  gate on a fully covered scan still exits 0
- **Policy gate.** The pinning pull request is now also blocked when:
  - zizmor did not run, or a graph check did not run or complete
    (`--create-pr` is rejected with `--no-graph-checks` or a `--scanner`
    other than `all` or `zizmor`)
  - a pinned commit could not be verified, or an action's version could not
    be checked against published advisories, whatever the severity of that
    finding
  - a workflow calls a reusable workflow, since those are not scanned
  - a finding has a missing or unrecognised severity, or an unpinned
    reference in your own files has no usable line number
  - with `--ai`, the audit skipped an action beyond its cap or could not
    send a large file in full; every scanned action must have the audit
    status `audited`
- "Fixed by this pull request" now applies only to references the pin plan
  really rewrites, counted per reference. An unpinned reference inside a
  third-party action is reported as residual risk (blocking only with
  `--strict-transitive`); one in your own files that the plan leaves alone
  blocks by its severity
- **Pin plan.** Only plain `uses: owner/repo@ref` step lines and simple flow
  mappings that start with `uses` are rewritten. A line with more than one
  `uses`, any other YAML shape, a file with unusual line-break characters
  and a file that defines a YAML anchor or uses an alias are refused; the
  gate names each such reference with file, line and reason
- **Action definitions.** As on the runner, `action.yml` is the definition
  when it exists; `action.yaml` is read only after a clean 404. A definition
  that cannot be used (not UTF-8, a directory, a symlink, another HTTP
  error) leaves the reference unresolved. `runs.using` is read without
  regard to letter case, steps are followed whatever type the action
  declares, and a definition too large or too deeply nested for the
  dependency search is a coverage error
- A scanner handed content that is empty, has no visible character or is not
  valid Unicode text reports an error for that file instead of a clean
  result; all three scanners use the same check
- Gate reasons and coverage entries are single lines; a workflow that was
  not scanned is labelled "(skipped — could not be fetched or parsed)"
- **OpenGrep/Semgrep scanner.** It runs ActChain's bundled rule pack offline
  by default: no registry download, no version check, no metrics. A failed
  or partial engine run is an error for that file, and the earlier fallback
  pattern matching is gone. With `--opengrep-registry`, a registry rule that
  could not be applied to a file is a coverage error for that file; the
  findings that were produced are kept
- **zizmor.** Output is read as JSON. Findings carry zizmor's own severity
  and a `confidence` field, and Informational findings, previously dropped,
  are reported as low
- A severity that ActChain does not recognise (from zizmor or OpenGrep) is
  reported as high instead of medium
- Action references are resolved only through the named repository's own
  tags and branches. Abbreviated SHAs and `refs/pull/*` references are no
  longer resolved: they are shown as not resolved, are not pinned, and block
  `--create-pr`. Remote references with `.` or `..` path segments are
  rejected without a request, and references written with the `$/` prefix
  are reported as not supported and not scanned
- A local path used inside a third-party action that does not exist in the
  scanned repository (an action generated at run time, as in
  `pypa/gh-action-pypi-publish`) is reported as such; it stays unresolved
- When the pull request cannot be created for lack of permission, the
  message names what the token needs: `contents:write`,
  `pull-requests:write` and `workflows:write` (classic token: `repo` and
  `workflow`)
- With `--ai`, official `actions/*` and `github/*` actions are audited last
  instead of never
- A scanner that produces more output than its limit is stopped and the file
  is reported as not analysed
- `actchain test-scanner` and `--scanner` accept `builtin`

### Fixed
- Files that start with a UTF-8 byte-order mark are scanned normally
- A SHA pin written in upper or mixed case is handled like a lower-case one
- Scanners that ran and found nothing are listed in the report with a count
  of zero instead of being left out
- Scanners analyse the exact bytes that were fetched; on Windows the
  temporary copy used to have its line endings converted
- Console output no longer aborts with an encoding error when it is piped or
  redirected on a legacy Windows code page
- `--max-depth` shows its default in `--help`

### Known limitations
- Advisories identify releases by name. A commit whose only version tags are
  outside an advisory's range is reported clean, and a floating tag whose
  releases straddle an ordered range is treated as unaffected when the same
  commit also carries a full release tag outside the range, so someone with
  tag-push rights on an action's repository can hide an affected commit
- An advisory filed under a repository's earlier name is found only when the
  repository-name part is unchanged and the earlier name still redirects
- The pin plan also rewrites a value that is not a step but is written
  exactly like a step line and equals a real step reference (for example a
  `with:` input named `uses`)

### Security
- Scanned content can no longer suppress OpenGrep/Semgrep findings:
  `# nosemgrep` comments are ignored
- GitHub resolved an abbreviated SHA or a `refs/pull/*` reference to a
  commit that exists only in a fork; such references were scanned and could
  be pinned. They are now refused
- The filter that keeps credentials out of scanner subprocesses recognises
  more variable names (`*_KEY`, `*_PASS`, `*_PWD`, `DATABASE_URL`, `*_DSN`,
  `KUBECONFIG`, `VAULT_*`, `TWINE_*` and others), and the OpenGrep/Semgrep
  engine no longer sees ambient `SEMGREP_*` / `OPENGREP_*` settings
- Rules from user files or the registry cannot raise the malicious alert,
  and their findings do not quote text from the scanned file

## [0.2.2] - 2026-11-29

### Security
- **Scanned content could suppress its own zizmor findings.** Inline
  `# zizmor: ignore[...]` comments (and a `zizmor.yml` found near the scanned
  file) were honoured, so the author of a workflow or of any third-party
  action in the chain could blank ActChain's results for that file and pass
  the pinning policy gate. zizmor now always runs with `--no-ignores` and
  `--no-config` (requires zizmor >= 1.25.0; the dependency floor is raised)
- Scanner subprocesses no longer inherit credentials: GitHub and Anthropic
  tokens are removed from their environment. zizmor used to switch to online
  audits whenever a GitHub token was present in the environment, so results
  depended on how the token was supplied and the token was sent along with
  attacker-chosen repository names; it now always runs with `--offline`
- **zizmor findings were silently lost inside CI.** zizmor forces coloured
  output when the `CI` environment variable is set; the colour codes made
  every finding unparseable, and the run was accepted with zero findings.
  Anyone running ActChain in GitHub Actions or another CI system got a clean
  zizmor result and a passing policy gate regardless of the content. zizmor
  now runs with `--color=never`/`NO_COLOR`, and a "findings exist" exit code
  with nothing parseable is an error instead of a clean scan
- zizmor exit codes are checked strictly: only 0 and 10-14 are accepted, so a
  failed run can no longer be read as a clean scan because it printed output
- Semgrep usage metrics are disabled for the OpenGrep/Semgrep scanner, and
  the documentation now states that this scanner downloads its ruleset from
  `semgrep.dev` (previously the docs said ActChain contacts only GitHub)

### Fixed
- AI analysis failures are now explained. A failed triage or audit request
  used to appear only as zero counts and "1 batch(es) failed"; the terminal,
  the reports and the policy-gate verdict now give the reason (authentication,
  insufficient credit, unknown model, HTTP status and error type), state how
  many requests were never sent, and say when a step did not run at all
- `--ai` fails fast, before scanning, when the `ai` extra is missing or no
  Anthropic credential can be found, with the exact command to set the key
- Log output no longer corrupts the live progress display (duplicated
  progress rows, erased warnings): logging is routed through the display, and
  the default console level is WARNING (`--verbose`/`--debug` or
  `ACTCHAIN_LOG_LEVEL=INFO` restore the detail)
- Scanners installed in the running Python environment are found even when
  its scripts directory is not on `PATH` (a virtualenv used without
  activation)
- `actchain setup --install-all` installs semgrep on Windows again: the 0.2.1
  note that semgrep has no Windows wheels was wrong (they exist since
  semgrep 1.112)
- A missing optional scanner is reported in one line instead of four

## [0.2.1] - 2026-11-29

### Fixed
- Scanners installed in a virtualenv that lives inside the directory
  ActChain is run from (the standard `project/.venv` layout) were
  rejected by the CWD binary-planting defense and reported as not
  installed. The directory of the running interpreter is now trusted —
  anyone able to plant a binary there already controls the interpreter —
  while every other PATH entry beneath the CWD stays excluded

### Added
- Scanner availability probing now distinguishes "not installed" from
  "installed but blocked by an OS application-control policy" (Windows
  Smart App Control / WDAC, error codes 1260 and 4551). `actchain info`,
  `actchain setup` and scanner startup errors report the blocked state
  with remediation options instead of a misleading "not found"
- `actchain info` now also reports OpenGrep/Semgrep availability
- README troubleshooting section for policy-blocked scanner binaries
- Plain scans (without `--create-pr`) that find unpinned action references
  now end with a "Pinning available" panel pointing at
  `--create-pr --dry-run` / `--create-pr` (and `--ai`), so the pinning
  feature is discoverable from the default workflow

### Changed
- `actchain setup --install-all` no longer attempts `pip install semgrep`
  on Windows; it points at the OpenGrep release binaries and WSL instead
  (reverted in 0.2.2 — the premise that semgrep has no Windows wheels was
  wrong)

## [0.2.0] - 2026-11-04

### Added
- Staged scan pipeline (`actchain.pipeline`): discovery → one stage per
  scanner → optional AI triage/audit → policy gate → reports → pinning PR;
  console-free, with typed progress events rendered by the CLI
- Opt-in AI analysis (`--ai`, `--ai-model`; `ai` extra, `ANTHROPIC_API_KEY`):
  advisory triage of tool findings plus a malicious-behavior audit of action
  definitions that can add findings
- Malicious-finding classification with a red terminal alert, report banners
  and exit code 2
- Pinning pull requests (`--create-pr`, `--pr-gate-severity`, `--dry-run`,
  `--yes`) behind a monotonic, fail-closed policy gate; pins use the commit
  SHAs recorded at scan time, and changed files are re-verified before commit
- PDF report (`--pdf`; `pdf` extra) with an executive summary layout
- `--full` shortcut (`--scan-all-workflows --pdf`), `--repo` inference from
  the `origin` remote, and `gh auth token` fallback for the GitHub token
- Consolidated report v1.1: `finding_id`, `ai_triage`, `malicious`, `gate`
  (with pin plan), `ai` and `pr_url` fields
- `pinning_preview.diff` written alongside the reports whenever `--create-pr`
  ran
- Centralized action-ref grammar (`actchain.core.refs`); resolved action data
  records the commit SHA the scanned content was fetched at

### Changed
- Scan orchestration moved from the CLI display layer into the pipeline; the
  CLI now renders typed pipeline events
- Exit codes are a documented contract: 0 success (including a gate-blocked
  PR), 1 operational error, 2 malicious findings
- HTML and terminal output gained malicious-behavior, policy-gate and AI
  sections
- Packaging moved from `setup.py` to `pyproject.toml`, with `ai`/`pdf`/`full`
  extras and a `py.typed` marker

## [0.1.0] - 2026-11-04

Initial version (published together with 0.2.0 in the first public release).

### Added
- Recursive GitHub Actions workflow and action dependency scanning
- Zizmor and OpenGrep scanner integrations
- JSON and HTML reports, dependency trees and optional Graphviz graphs
- `scan`, `info`, `setup`, `test-scanner` and `list-workflows` CLI commands
- Security hardening for untrusted repository content: bounded YAML
  traversal, capped dependency resolution, Rich markup/control-character
  escaping, DOT escaping, central log redaction of token-shaped strings
- Test suite, CI (lint, tests, dependency audit, build), CodeQL and
  Dependabot configuration
