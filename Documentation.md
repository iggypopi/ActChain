# ActChain Reference

*Applies to ActChain 0.3.0.*

The [README](README.md) covers installation and everyday use. This document
is the reference: every option, every check and rule, the policy gate, the
report format and the known limits.

## Contents

1. [How a scan works](#how-a-scan-works)
2. [CLI reference](#cli-reference)
3. [Scanners](#scanners)
4. [Built-in rule pack](#built-in-rule-pack)
5. [Graph checks](#graph-checks)
6. [Coverage and exit codes](#coverage-and-exit-codes)
7. [Pinning policy gate](#pinning-policy-gate)
8. [AI analysis](#ai-analysis)
9. [Reports](#reports)
10. [Limits and known limitations](#limits-and-known-limitations)
11. [Troubleshooting](#troubleshooting)
12. [Development](#development)

## How a scan works

A scan is a pipeline of stages (`actchain/pipeline/stages.py`). The CLI
fetches the selected workflows, builds the stage list and renders progress;
the stages themselves never print.

| # | Stage | What it does |
| - | ----- | ------------ |
| 1 | `discovery` | Parses the workflows and resolves the action chain |
| 2 | `scan:<scanner>` | One stage per scanner, over every workflow and every resolved action |
| 3 | `scan:graph-checks` | ActChain's own checks over the resolved action graph |
| 4 | `ai-triage`, `ai-audit` | Only with `--ai` |
| 5 | `policy-gate` | Only with `--create-pr`: gate verdict and pin plan |
| 6 | `report` | JSON, HTML, optional PDF, dependency trees, optional graph, pin preview |
| 7 | `pinning-pr` | Only with `--create-pr` and without `--dry-run`: opens the pull request |

A failure of one item (one file, one action, one check) is recorded and the
scan continues; only a failed discovery stops the scan. Recorded failures are
shown in the Coverage panel and decide the exit code and the gate verdict.

### Discovery

- **Workflows** are read from the repository's default branch.
  `--scan-all-workflows` takes every `.yml`/`.yaml` file in
  `.github/workflows`; `--workflow-path` takes one file anywhere in the
  repository.
- **Remote actions** (`owner/repo[/path]@ref`): the reference is resolved to
  a commit through the named repository's own tags and branches (a bare name
  is tried as a tag, then as a branch), and the action definition is read at
  that commit. The commit SHA is recorded; reports and the pin plan use it.
  A full 40-character SHA is used as written.
- **Definition file:** as on the runner, `action.yml` is the definition when
  it exists. `action.yaml` is read only when GitHub answers a clean 404 for
  `action.yml`. An `action.yml` that cannot be used (not UTF-8 text, a
  directory, a symlink or submodule, any other HTTP error) leaves the
  reference unresolved; the other file is never read in its place.
- **Not resolved:** abbreviated SHAs, `refs/pull/*` and every other `refs/*`
  form except `refs/tags/` and `refs/heads/`. GitHub can resolve those to
  commits that exist only in a fork, so such a reference is not fetched, not
  scanned and never pinned. A remote reference with a `.` or `..` path
  segment is rejected without a request. A reference written with the `$/`
  prefix is shown as "repository-relative '$/' reference; not supported, not
  scanned". Every unresolved reference makes coverage incomplete and blocks
  the gate; the dependency tree shows the reason.
- **Local actions** (`uses: ./path`) are read from the scanned repository and
  scanned like any other action. Their findings appear under the path
  `action_./path`. The graph checks skip them (they have no repository of
  their own) and the pin plan never rewrites them. A local path used inside
  a third-party action that does not exist in the scanned repository stays
  unresolved, with a note that it may be created at run time
  (`pypa/gh-action-pypi-publish` generates such an action).
- **Nested actions:** the `uses:` references in an action's `runs.steps` are
  followed whatever type the action declares (`runs.using` is read without
  regard to letter case), up to `--max-depth` (default 5), and at most 250
  distinct actions are resolved per scan. An action definition too large or
  too deeply nested for the dependency search is a coverage error.
- **Reusable workflows** (job-level `uses:`) are listed in the dependency
  tree but not fetched or scanned. A local one that is itself among the
  scanned workflows is covered by that scan.
- **`docker://` step references** are listed; image content is never
  analysed.
- `--deep-scan` additionally follows guesses: actions commonly used together
  with a known action and references found in action READMEs (at most 10 per
  action). These are not declared dependencies.

## CLI reference

### `actchain scan`

**Target and output**

| Option | Default | Description |
| ------ | ------- | ----------- |
| `--repo, -r TEXT` | from `origin` | Repository as `owner/repo`. When omitted, inferred from the current directory's `origin` remote (github.com only) |
| `--token, -t TEXT` | `GITHUB_TOKEN` | GitHub token. Prefer the environment variable; when neither is set, `gh auth token` is used if available |
| `--workflow-path TEXT` | | Scan one workflow file |
| `--scan-all-workflows` | off | Scan all workflows without the selection prompt |
| `--output-dir, -o TEXT` | `./actchain_reports` | Report directory (env: `ACTCHAIN_OUTPUT_DIR`) |
| `--verbose, -v` | off | Verbose output |
| `--debug, -d` | off | Debug output, logged to `<output-dir>/actchain_debug.log` |

Without `--workflow-path` or `--scan-all-workflows` you are asked to pick a
workflow. The two options cannot be combined.

**What runs**

| Option | Default | Description |
| ------ | ------- | ----------- |
| `--scanner [zizmor\|opengrep\|builtin\|all]` | `all` | `all` runs every available scanner; a missing optional scanner is reported in one line |
| `--min-severity [critical\|high\|medium\|low]` | `low` | Lowest severity the scanners report |
| `--max-depth INTEGER` | `5` | Depth to which nested actions are followed |
| `--deep-scan` | off | Also follow heuristic dependencies (see Discovery) |
| `--no-graph-checks` | off | Skip the graph checks. Not allowed with `--create-pr` |
| `--graph-checks-budget INTEGER` | `400` | Most GitHub API requests the graph checks may make in one scan (50 to 5000). What is left unchecked when it runs out is reported as incomplete coverage |
| `--honor-ignores` | off | Honour inline `# zizmor: ignore[...]` comments in the scanned repository's own workflow files. Never applies to actions, local or third-party. Every output states that it was used |
| `--opengrep-rules PATH` | | Additional Semgrep/OpenGrep rule file or directory for the OpenGrep scanner. Repeatable (at most 50 paths) |
| `--opengrep-registry` | off | Also run the Semgrep registry ruleset `p/github-actions`. The engine downloads it from semgrep.dev at scan time |
| `--ai` | off | AI analysis. Sends findings and action definitions to the Anthropic API |
| `--ai-model TEXT` | `claude-opus-5-5` | Model used with `--ai` |

**Reports**

| Option | Description |
| ------ | ----------- |
| `--pdf` | Also write a PDF report (needs the `pdf` extra) |
| `--dependency-graph` | Also write a Graphviz dependency graph (needs Graphviz) |
| `--full` | Shortcut for `--scan-all-workflows --pdf` |

**Pinning pull request**

| Option | Default | Description |
| ------ | ------- | ----------- |
| `--create-pr` | off | Open a pull request that pins the scanned actions, if the policy gate passes |
| `--pr-gate-severity [critical\|high\|medium\|low]` | `high` | Findings at or above this severity block the pull request |
| `--strict-transitive` | off | Also block on mutable references inside third-party actions |
| `--dry-run` | off | Compute the pin plan and gate verdict, write nothing to the repository |
| `--yes` | off | Skip the confirmation prompt |

`--create-pr` implies `--scan-all-workflows` and is rejected together with
`--workflow-path`, `--no-graph-checks`, a `--min-severity` other than `low`,
or a `--scanner` other than `all` or `zizmor`. `--dry-run` and `--yes` are
rejected without `--create-pr`.

### Other commands

| Command | Description |
| ------- | ----------- |
| `actchain info` | Environment, scanner and dependency status |
| `actchain setup [--install-all]` | Check the environment. `--install-all` runs `pip install` for `zizmor` and `semgrep` |
| `actchain test-scanner [zizmor\|opengrep\|builtin\|all]` | Run each scanner on a small test workflow (default `all`) |
| `actchain list-workflows --repo owner/repo` | List the workflows in `.github/workflows` |
| `actchain --version` | Print the version |

### Environment variables

| Variable | Use |
| -------- | --- |
| `GITHUB_TOKEN` | GitHub token (preferred over `--token`) |
| `ANTHROPIC_API_KEY` | Required for `--ai`. Read by the Anthropic SDK from the environment only |
| `ACTCHAIN_OUTPUT_DIR` | Default report directory |
| `ACTCHAIN_LOG_LEVEL` | `DEBUG`, `INFO`, `WARNING` (default) or `ERROR`; `--verbose` and `--debug` take precedence |

The token needs read access to the scanned repository. `--create-pr` also
needs `contents:write`, `pull-requests:write` and `workflows:write` (classic token: the `repo` and
`workflow` scopes).

## Scanners

Every scanner reads the original text of each workflow and each resolved
action definition. A file a scanner could not analyse (a crash, a timeout,
output over the limit, a file over the size limit, a missing action
definition) is an error for that file, never a clean result. All three
scanners refuse, with the same error, content that is empty, has no visible
character, or is not valid Unicode text. External scanners get 300 seconds
per file.

When the built-in engine and OpenGrep report the same ActChain rule at the
same line, the report has one finding with `also_detected_by` naming the
second engine.

### zizmor

- Requires zizmor 1.25.0 or newer; installed as a dependency of ActChain.
- Always runs offline, with configuration discovery disabled, and its output
  is read as JSON (`json-v1`).
- Findings carry zizmor's own severity and confidence. zizmor's `High`,
  `Medium` and `Low` map to the same ActChain levels and `Informational`
  maps to `low`; zizmor has no `critical`. A severity ActChain does not
  recognise is reported as `high`.
- Inline `# zizmor: ignore[...]` comments are ignored. `--honor-ignores`
  honours them in the scanned repository's own workflow files only.
- Limits per file: 64 MiB of output and 5000 findings.

### Built-in rules (`--scanner builtin`)

ActChain's bundled rule pack, evaluated in-process. It needs no external
binary, so it runs on every scan. See
[Built-in rule pack](#built-in-rule-pack).

### OpenGrep / Semgrep

Runs when a `semgrep` or `opengrep` binary is installed. One engine run per
file, with these rule sources:

| Source | When | Network |
| ------ | ---- | ------- |
| The bundled rule pack | Always | None |
| Your rule files | `--opengrep-rules PATH` | None |
| Registry ruleset `p/github-actions` | `--opengrep-registry` | The engine downloads it from semgrep.dev |

- Without `--opengrep-registry` the engine makes no network request: usage
  metrics and the version check are switched off.
- `# nosemgrep` comments in scanned files are ignored.
- Severity: a rule's `actchain-severity` metadata if present, otherwise
  `ERROR` → `high`, `WARNING` → `medium`, `INFO` → `low`. An unknown severity
  is reported as `high`.
- A rule outside the bundled pack cannot raise the malicious alert. If its id
  starts with `actchain-` it is reported as `x-actchain-...`, and two such
  rules with the same id are reported under qualified names.
- Finding text: bundled rules show their message. A user rule shows the
  message as written in the rule file, without matched text filled in. A
  registry rule shows only its name and a link.
- With `--opengrep-registry`, a registry rule that could not be applied to
  a file (commonly because of a `run:` script containing `${{ ... }}`) is a
  coverage error for that file. The findings that were produced are kept.
- Limits per file: 1,000,000 bytes of input, 1000 results, 16 MiB of output.

## Built-in rule pack

15 rules in `actchain/rules/github-actions/`, one file per rule, written in
Semgrep/OpenGrep rule syntax. High and critical rules block the pinning gate
at its default threshold; medium rules describe things that legitimate
workflows also do.

| Rule id | Severity | Detects |
| ------- | -------- | ------- |
| `actchain-runner-memory-access` | critical, **malicious** | Reading another process's memory: a command or an open/read call that takes `/proc/<pid>/mem` as input, or the expression that extracts the runner's `"isSecret":true` records. The only rule that raises the malicious alert |
| `actchain-reverse-shell` | critical | Reverse-shell idioms: `bash -i` over `/dev/tcp`, `nc -e`, a named pipe through netcat, `socat exec`, and Python, Perl, Ruby, PHP and PowerShell equivalents |
| `actchain-encoded-payload-execution` | high | Text decoded (base64, hex, compression) and then executed: piped to an interpreter, evaluated, written to a file that is then run, or passed to PowerShell as an encoded command |
| `actchain-environment-exfiltration` | high | The whole environment sent to a network tool, output base64-encoded twice, or the environment encoded before printing |
| `actchain-obfuscated-evaluation` | high | Code assembled from an obfuscated form and executed: reversed or translated text piped to a shell, long escape runs in an executed string, commands built from character codes or glued with `IFS` or brace expansion, JavaScript obfuscator output |
| `actchain-oob-interaction-endpoint` | high | Out-of-band interaction and request-capture services: interactsh, Burp Collaborator, dnslog, webhook.site, RequestBin, canarytokens and similar |
| `actchain-runner-memory-reference` | high | A reference to process memory that is not a visible read: `/proc/<pid>/mem` named outside a comment line, `process_vm_readv`, or `gcore` next to a lookup of the runner process. Not flagged malicious: sandbox tests and security profiles also name the path |
| `actchain-checkout-token-readback` | medium | Reading the credential `actions/checkout` stores in git configuration (`extraheader`), `.git/config`, or git's credential helper |
| `actchain-cloud-metadata-access` | medium | Cloud instance metadata services (169.254.169.254, `metadata.google.internal`, the ECS task endpoint) |
| `actchain-credential-file-access` | medium | Reading credential files: SSH private keys, `~/.aws/credentials`, `.git-credentials`, Docker config, `.netrc`, cloud CLI token caches, `/etc/shadow` |
| `actchain-decoded-file-sourced` | medium | Base64 text decoded into a file that is then loaded into the shell with `source` or `.` (often an environment file kept in a secret) |
| `actchain-file-drop-or-tunnel-endpoint` | medium | Anonymous upload and paste services (transfer.sh, file.io, pastebin) and tunnelling services or clients (ngrok, trycloudflare, serveo) |
| `actchain-remote-script-execution` | medium | A downloaded script handed straight to an interpreter: `curl ... \| bash`, process substitution, PowerShell `Invoke-Expression` on a download |
| `actchain-runner-process-inspection` | medium | Naming the runner process (`Runner.Worker`, `Runner.Listener`), using a process-memory tool (`gcore`, `gdb -p`, `procdump`), naming `/proc/<pid>/maps`, mentioning `/proc/<pid>/mem` on a comment line, or searching for the runner's `isSecret` records |
| `actchain-upload-to-ip-address` | medium | `curl` or `wget` sending data to a URL whose host is a literal public IP address |

How the engine works (`actchain/scanners/builtin.py` has the full
specification):

- Rules are regular expressions over the **raw text** of the file, not over
  parsed YAML. A match anywhere counts, including in YAML comments, shell
  comments and prose. The runner-memory rules are the exception: a mention
  of `/proc/<pid>/mem` on a comment line is reported by the medium rule only.
- Suppression comments are not honoured.
- A finding is reported at the line where the match starts and never quotes
  the matched text.
- At most 25 findings per rule per file are listed; the last one states how
  many further lines matched.
- A file over 512 KiB, a file with no visible character, text that is not
  valid Unicode, or a scan over 30 seconds is an error for that file.
- The rules recognise how a technique is written, not what the code does. A
  clean result means "none of the known spellings", not "safe".

## Graph checks

Four checks run over the resolved action graph, at any depth, using only the
GitHub API. They share a request budget (`--graph-checks-budget`, default
400). Anything a check cannot determine is recorded as a coverage error, not
as the absence of a finding.

| Rule id | Severity | Meaning |
| ------- | -------- | ------- |
| `actchain-compromised-action` | critical, **malicious** | The version in use is inside the range of an advisory that reports embedded malicious code (CWE-506) |
| `actchain-compromised-action-unverified` | high, always blocks the gate | A floating tag covered by a malware advisory (CWE-506) points at the commit in use, and the commit also carries a full release tag outside the range. ActChain cannot tell whether this is the compromised commit. Not flagged malicious |
| `actchain-known-vulnerable-action` | the advisory's severity | The version in use is inside the range of a published advisory |
| `actchain-advisory-version-unknown` | medium, always blocks the gate | The repository has advisories, but the version in use could not be determined |
| `actchain-advisory-floating-tag` | medium | The same situation for an advisory that does not report malicious code: a floating tag the advisory covers points at the commit in use, which also carries a full release tag outside the range. Informational |
| `actchain-impostor-commit` | critical | The pinned SHA is not reachable from any branch or tag of the repository it names |
| `actchain-commit-unverified` | medium, always blocks the gate | The search for the pinned SHA stopped before it could be placed or ruled out |
| `actchain-repo-renamed` | medium; high when the former owner account no longer exists | GitHub redirects the repository name to a new one, so the old name can be reused by someone else |
| `actchain-repo-archived` | medium | The repository is archived and will not receive fixes |
| `actchain-repo-disabled` | high | GitHub has disabled the repository |
| `actchain-transitive-mutable-ref` | medium, residual risk | The action's own steps (or its container image) use references that are not pinned |

### Advisories (`advisories`)

The reviewed advisories of the `actions` ecosystem in the GitHub Advisory
Database are fetched once per scan and matched locally. Advisories describe
affected releases as version ranges, while workflows use tags, branches and
commits, so the version in use is derived from the version tags that point
at the scanned commit, together with the reference as written. The verdict
belongs to the commit: `@v1`, `@v1.5.0` and the SHA both tags point at get
the same result.

- Matching follows the advisory's version range. The commit itself is not
  analysed for the vulnerability or the malicious code.
- A full release tag on the commit that is inside the range settles it. A
  commit known only by partial versions (`v45`) is reported when every
  release under that name is inside the range.
- A range of the form `= 1` names the floating tag `v1`, not the release
  `v1.0.0`. It is read as the release only when the repository has no `v1`
  tag.
- When a malware advisory covers a floating tag on the commit and the commit
  also carries a full release tag outside the range, the result is
  `actchain-compromised-action-unverified`. Example:
  `reviewdog/action-setup@v1`, where `v1` and `v1.5.0` point at the same
  commit; the reference `@v1.5.0` and that commit's SHA get the same
  finding. For other advisories the result is the informational
  `actchain-advisory-floating-tag`.
- Advisories filed under a repository's earlier name are applied to its
  current name when the repository-name part is unchanged and the earlier
  name still redirects (at most 30 such lookups per scan).
- Up to 300 tags per repository are listed, and up to 1000 for a repository
  that has advisories. When that is not enough to settle the version, the
  result is `actchain-advisory-version-unknown`.
- An advisory entry that cannot be interpreted (an affected package or a
  version range) is a coverage error.
- Lists are read page by page following the `Link` response header. A full
  page that arrives without that header costs one confirming request; a
  list that cannot be shown to be complete is treated as incomplete.

### Impostor commits (`impostor-commit`)

GitHub serves a commit that exists only in a fork under the parent
repository's name, so `uses: trusted/action@<sha>` can run code that was
never published in `trusted/action`. For every SHA-pinned action the check
looks for a branch or tag of the named repository that contains the commit.
There are three outcomes:

| Outcome | Result |
| ------- | ------ |
| A branch or tag contains the commit | No finding |
| Every branch and tag was listed and none contains it | `actchain-impostor-commit` |
| The search stopped first | `actchain-commit-unverified` |

The search is bounded: at most 30 API requests per pinned commit, 1000 tags
and 500 branches. `actchain-commit-unverified` means "not established", not
"probably fine"; the finding says how to confirm it by hand. An impostor
finding can also be a deliberate pin to an unmerged change in a fork or to a
commit whose branch was deleted.

### Repository state (`repo-health`)

Uses the repository facts recorded during discovery. The only extra request
is a check of whether the former owner account of a renamed repository still
exists.

### Mutable references inside actions (`transitive-refs`)

Pinning `uses: some/action@<sha>` freezes that action's `action.yml`, but the
references inside it are resolved again on every run. The check reports
every action whose steps use a reference that is not a full commit SHA or an
image digest, and every Docker action whose `runs.image` is a registry tag
without a digest. Makes no API requests.

## Coverage and exit codes

Every scan ends with a **Coverage** panel, and the same information is in the
JSON report (`coverage`), the HTML report and the PDF. It lists the scanners
that ran, the graph checks that completed and their API request count,
whether `--honor-ignores` was used, and everything that was not checked. The
panel is titled `Coverage — INCOMPLETE` when anything is missing.

| Exit code | When |
| --------- | ---- |
| `2` | At least one finding is flagged malicious. Takes precedence |
| `1` | Coverage is incomplete for any reason (below), a pipeline stage failed, the consolidated report was not written, or the requested pull request could not be created. Invalid options also exit `1` |
| `0` | Otherwise, including when the gate blocked the pull request on a fully covered scan |

Coverage is incomplete, and the exit code is `1`, when any of these is true:

- a scanner, discovery or a graph check recorded an error;
- a workflow could not be downloaded or parsed;
- an action reference was not resolved or failed during resolution;
- a reference is beyond `--max-depth` or beyond the action limit;
- a workflow calls a reusable workflow that was not scanned;
- one of the four graph checks did not run or did not complete (not counted
  with `--no-graph-checks`, which the panel states instead).

Two common cases follow from this: a repository that calls another
repository's reusable workflow, and a chain containing an action that uses a
local action it generates at run time (`pypa/gh-action-pypi-publish`), exit
with code `1` and cannot pass `--create-pr` yet.

Gate reasons and coverage entries are single lines, whatever the scanned
content or an error message contains. AI request failures do not change the
exit code; with `--create-pr` they block the gate.

## Pinning policy gate

With `--create-pr`, the pull request opens only when the gate passes. The
gate can only be made stricter: AI triage verdicts are ignored, and the AI
audit can only add findings.

### 1. Coverage

The gate blocks when any of these is true:

- discovery, a scanner or the graph checks recorded an error;
- a workflow could not be downloaded or parsed;
- the action limit (250) was reached;
- an action reference could not be resolved, or has a status this version
  does not recognise;
- an action reference is beyond `--max-depth`;
- a workflow calls a reusable workflow that was not scanned;
- zizmor did not run;
- the graph checks did not run, or any of the four default checks is not
  among the completed ones;
- with `--ai`: AI analysis was unavailable, the audit did not run, a request
  failed, an action was beyond the audit cap, or an action definition was
  too large to be sent in full. Every scanned action needs the audit status
  `audited`; a missing or unknown status blocks.

### 2. Findings

Each finding is classified in this order:

| Finding | Effect |
| ------- | ------ |
| Unpinned-reference finding (`unpinned-uses`) for a reference the pin plan rewrites | Excluded: this pull request fixes it. One plan entry exempts one reference |
| The same finding inside a third-party action, and `actchain-transitive-mutable-ref` | Residual risk: reported and counted, blocks only with `--strict-transitive` |
| `actchain-commit-unverified`, `actchain-advisory-version-unknown`, `actchain-compromised-action-unverified` | Blocks, whatever its severity |
| Flagged malicious | Blocks |
| Severity missing or not recognised | Blocks |
| Severity at or above `--pr-gate-severity` | Blocks |

An unpinned-reference finding in one of the repository's own files that the
plan does not rewrite (inside a local action, a second reference on a
rewritten line, a line the planner refused) is an ordinary finding and
blocks by its severity; without a usable line number it always blocks. The
gate reason names each such place as `file:line` with the planner's reason.

### 3. The pin plan

- Only step-level `uses:` lines in the scanned workflows are rewritten, and
  only to the commit SHA recorded when the content was scanned.
- The rewrite is line-based. Two forms are rewritten: a plain block line
  (`- uses: x@ref` or `uses: x@ref`) and a simple flow mapping that starts
  with `uses` (`- { uses: x@ref, ... }`).
- Formatting and comments are preserved. On a block line the previous
  reference is kept as a trailing comment unless the line already has one.
- Not rewritten: references already pinned to a full SHA, `docker://` images,
  local `./` actions, and references with no recorded commit.
- Refused and listed as skipped, with the reason: a line with more than one
  `uses`, any other YAML shape ("unsupported YAML shape (pin manually)"), a
  file containing unusual line-break characters, and any file that defines a
  YAML anchor or uses an alias ("file uses YAML anchors or aliases (pin
  manually)"). The findings about those references keep blocking the gate.
- Before the commit is created, every changed file is compared byte for byte
  with its scan-time content; a difference aborts the pull request.
- The plan and `pinning_preview.diff` are produced whether or not the gate
  passes.

With `--honor-ignores` the verdict is reached with some findings suppressed
by the repository itself. The terminal, every report and the pull request
body say so.

## AI analysis

`--ai` requires the `ai` extra and `ANTHROPIC_API_KEY`; the scan refuses to
start without them. A notice before the first request states what is sent.

- **Triage** annotates tool findings in place (`ai_triage`: verdict and
  rationale). It never removes or re-ranks findings.
- **Audit** reads action definition files, deduplicated by content, ordered
  deepest-first then unpinned-first, with official `actions/*` and `github/*`
  actions last, capped at 30 per scan. Local actions are included. Large
  files are sent as head and tail only. Findings it adds are labeled
  `AI Audit (Claude)`; the malicious flag requires at least medium model
  confidence.
- At most 12 API requests per scan.
- A failed request does not stop the scan. The terminal, the reports and the
  gate verdict give the reason (authentication, credit, unknown model, HTTP
  status) and how many requests were never sent.

## Reports

Each scan writes `<output-dir>/scan_<timestamp>_<id>/` with
`consolidated_report.json`, `consolidated_report.html`, optionally a PDF, one
`workflow_tree_<name>.txt` per workflow, the raw per-scanner reports and,
with `--create-pr`, `pinning_preview.diff`.

### Consolidated report (schema 1.2)

| Field | Content |
| ----- | ------- |
| `meta` | `timestamp`, `scan_id`, `total_reports`, `report_version` (`"1.2"`) |
| `workflow` | Name and path of the primary scanned workflow |
| `findings` | All findings, malicious first, then by severity |
| `dependencies` | `name`, `type`, `depth`, `findings_count` per resolved action |
| `statistics` | Severity, dependency and scanner counts. Every scanner that ran is listed, also with zero findings |
| `coverage` | What ran and what was not checked (below) |
| `gate` | With `--create-pr`: verdict, reasons, counts and the pin plan |
| `ai` | With `--ai`: model, request count, triage summary, audit coverage |
| `pr_url` | Added after the pull request is opened |

**Finding fields.** Always: `finding_id`, `rule_id`, `title`, `severity`,
`description`, `location` (`path`, `line`, `column`), `recommendation`,
`source_scanner`. When applicable: `confidence`, `malicious`, `ai_triage`,
`action_ref`, `references`, and

- `also_detected_by` — other engines that reported the same rule at the same
  place;
- `truncated`, `omitted_matches` — a built-in rule matched more lines than
  are listed;
- graph-check details: `advisory` (GHSA id, CVE id, URL, severity, range,
  first patched version), `matched_version`, `floating_tag`,
  `release_versions`, `commit_sha`,
  `repository`, `refs_checked`, `refs_total`, `affected_refs`,
  `current_name`, `old_owner_claimable`, `mutable_refs`,
  `mutable_ref_count`.

Graph-check findings are located at the workflow that uses the action (line
0), or at `action_<ref>` for an action deeper in the chain.

**`coverage`** (new in 1.2)

| Field | Content |
| ----- | ------- |
| `complete` | `true` when nothing below reports a gap |
| `scanners` | Names of the scanners that ran |
| `graph_checks` | `enabled`, `expected`, `ran`, `api_calls` |
| `honor_ignores` | Whether `--honor-ignores` was used |
| `errors`, `errors_total` | `{stage, item, message}` records (at most 200 listed) and their total |
| `skipped_workflows` | Workflows that could not be downloaded or parsed |
| `unscanned_references` | Count per status: `unresolved`, `error`, `limit`, `max_depth`, `reusable_workflow`, `unrecognised_status` |
| `discovery_truncated` | The action limit was reached |

**`gate`**: `evaluated`, `passed`, `threshold`, `reasons`,
`blocking_findings_count`, `excluded_findings`, `residual_findings` and
`honor_ignores` (both new in 1.2), and `pin_plan` (`files_changed`,
`entries`, `entries_total`, `skipped`, `skipped_total`).

## Limits and known limitations

**Not analysed**

- Reusable workflows are not scanned, and neither are the actions they call.
  They are reported as unscanned, make the scan exit with code 1 and block
  `--create-pr`. A repository that calls another repository's reusable
  workflow cannot pass the gate yet.
- A local action that a third-party action generates at run time is not in
  the repository and cannot be read. The reference stays unresolved, with
  the same effect.
- References written with the `$/` prefix are not supported and not scanned.
- Only `action.yml` / `action.yaml` is read. The code an action runs from
  other files (`dist/index.js`, shell scripts, a Dockerfile) and the content
  of container images are not analysed.
- Workflows and local actions are read at the tip of the default branch, not
  at the commit of a pull request or another branch.

**The built-in rules**

- They are regular expressions over text. They do not follow indirection: a
  command assembled from variables, an alias, a script downloaded in one
  step and run in another, or a spelling the pack does not list.
- Comments and prose count as matches, so documentation that quotes an
  attack can be reported.

**Pinning**

- A value that is not a step but is written exactly like a step line and
  equals a real step reference of the same file (for example a `with:` input
  named `uses`) is rewritten too.
- Files with YAML anchors or aliases are not rewritten at all.

**Graph checks**

- Advisory matching follows published version ranges, not analysis of the
  commit. A compromised release that has no advisory is not detected, and a
  finding does not prove that the scanned commit contains the code.
- Advisories identify releases by name. A commit whose only version tags are
  outside an advisory's range is reported clean, and a floating tag whose
  releases straddle an ordered range (`v45` against `<= 45.0.7`) is treated
  as unaffected when the same commit also carries a full release tag outside
  the range. Someone who can push tags to the action's repository can
  therefore hide an affected commit.
- An advisory filed under a repository's earlier name is found only when the
  repository-name part is unchanged and the earlier name still redirects.
- The impostor search is bounded. In a repository with many diverging
  branches the result can be `actchain-commit-unverified`, which blocks the
  gate until the pin is confirmed by hand or changed.
- The request budget is shared. On a very large action chain it can run out;
  the remaining actions are reported as not checked. Raise
  `--graph-checks-budget`.
- An advisory entry that ActChain cannot interpret is a coverage error
  naming the advisory.

**References**

- Abbreviated SHAs, `refs/pull/*` references and remote references with
  `.` or `..` path segments are not resolved.
- At most 250 actions per scan and `--max-depth` levels are followed.

**Scanner subprocess environment**

- Credentials are removed by variable name (a fixed list plus a pattern for
  names such as `*_TOKEN`, `*_SECRET`, `*_KEY`). Values are not inspected, so
  a secret stored under an unrelated name stays in the environment.

## Troubleshooting

| Symptom | Cause and fix |
| ------- | ------------- |
| `Coverage — INCOMPLETE`, exit code 1 | Part of the scan did not happen. The panel lists each item with its reason |
| "the zizmor scanner did not run" (gate) | zizmor is missing or blocked. `pip install zizmor`, then check `actchain info` |
| "graph checks reached their limit of N GitHub API requests" | Raise `--graph-checks-budget` |
| A reference is shown as "not resolved" | The note after it gives the reason: the tag or branch does not exist in the named repository, it is an abbreviated SHA or `refs/pull/*` reference, the definition file could not be used, or it is a local path that does not exist in the repository. Use a tag, a branch or a full SHA |
| A workflow is shown as "(skipped — could not be fetched or parsed)" | The file could not be downloaded or is not a valid workflow. The scan is incomplete (exit code 1) |
| Gate: "unpinned reference(s) in the repository's own files that this pull request does not pin" | The planner refused those lines; the reason is given per `file:line`. Pin them by hand or rewrite the step as a plain `uses: owner/repo@ref` line |
| A scanner is "Blocked by OS policy" (Windows) | Smart App Control or an App Control policy refused the unsigned binary. Allow it, turn Smart App Control off, or use WSL |
| `--ai` stops with a missing key or package | `pip install "actchain[ai]"` and set `ANTHROPIC_API_KEY` in the same terminal session |
| "Workflow must have an 'on' trigger" | The file is not a complete workflow (a template or an action definition) |
| GitHub rate limit or permission errors | Use a token with access to the repository; `--create-pr` needs `contents:write`, `pull-requests:write` and `workflows:write` |

`--debug` writes a detailed log to `<output-dir>/actchain_debug.log`. Log
output is filtered for token-shaped strings.

## Development

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the quality checks and the
security invariants.

### Package layout

```
actchain/
├── cli/          # Commands, option validation, terminal rendering
├── core/         # GitHub client, workflow parser, action resolver, reference grammar
├── pipeline/     # Stages, scan context, typed progress events
├── scanners/     # zizmor, built-in rule engine, OpenGrep/Semgrep, factory
├── rules/        # Bundled rule pack (github-actions/*.yaml)
├── checks/       # Graph checks: advisories, impostor, repo_health, transitive
├── ai/           # Opt-in triage and audit (Anthropic API)
├── pinning/      # Pin-plan builder and pull request creation
├── reports/      # JSON, HTML, PDF and graph output
├── utils/        # File, path, system and security helpers
└── constants.py  # Limits, rule ids, gate rule sets, exit codes
```

### Key data

- `ScanContext` (`pipeline/context.py`) is the shared state. `findings` is
  the single list of findings; each gets a stable `finding_id` when added.
- Errors are recorded with `context.add_error(stage, item, message)`. Errors
  under the `discovery` and `scan:*` stage names count as missing coverage.
- `GateResult` and `PinPlan` carry the gate verdict and the planned
  rewrites.

### Extending

- **A rule for the bundled pack:** add
  `actchain/rules/github-actions/<name>.yaml` with one rule whose id is
  `actchain-<name>`, inside the rule and regex subset described in
  `actchain/scanners/builtin.py`, and add `positive.yml` and `negative.yml`
  under `tests/fixtures/rules/actchain-<name>/`. `tests/test_rule_pack.py`
  checks every rule against its fixtures and, when Semgrep is installed,
  against the real engine.
- **A graph check:** subclass `GraphCheck` (`actchain/checks/base.py`), make
  requests only through `GraphApi`, return findings built with
  `make_finding` and report anything undetermined in `CheckResult.errors`.
  Add the rule id to `actchain/constants.py` and the check to
  `default_checks()` in `actchain/checks/__init__.py`.
- **A scanner:** subclass `BaseScanner`, implement `scan_workflow` and
  `scan_action`, register it in `actchain/scanners/factory.py` and
  `SCANNER_TYPES`. Resolve binaries with `SystemUtils.resolve_command`, run
  them with `run_bounded` and `SystemUtils.scanner_subprocess_env`, and
  return an error report when a file was not analysed.
- **A pipeline stage:** subclass `Stage` (`actchain/pipeline/base.py`), emit
  events instead of printing, record per-item failures with
  `context.add_error`, and register it in `ActChainDisplay._build_stages`
  (`actchain/cli/display.py`).
- **A report format:** convert the consolidated JSON in `ReportStage`, as the
  PDF converter does.

A new code path must never give the policy gate a way to pass that it would
otherwise fail.
