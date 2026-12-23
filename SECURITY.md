# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.3.x   | :white_check_mark: |

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

Instead, use [GitHub private vulnerability reporting](https://github.com/iggypopi/ActChain/security/advisories/new)
to report it privately. You can expect an initial response within 7 days.

Please include:

- A description of the issue and its impact
- Steps to reproduce (a minimal workflow/action file if relevant)
- The ActChain version and scanner versions involved

## Scope notes for researchers

ActChain analyzes **untrusted repository content** (workflow YAML, action
definitions, scanner output, GitHub API responses about third-party
repositories). Anything that lets scanned content execute code on the
analyst's machine, exfiltrate the GitHub token, suppress or falsify findings
and reports, or get the pinning policy gate to pass when it should not is in
scope and very welcome.

## Data handling

### Network destinations

| Destination | When | What is sent |
| ----------- | ---- | ------------ |
| GitHub API | Every scan | Authenticated requests for the workflows and actions being scanned and, for the graph checks, repository and account metadata, tags, branches, commit comparisons and the GitHub Advisory Database |
| Anthropic API | Only with `--ai` | The tool findings (sanitized, whitelisted fields) and up to 30 action definition files from the scanned action chain. The GitHub token is never included |
| semgrep.dev | Only with `--opengrep-registry` | The Semgrep/OpenGrep engine downloads the `p/github-actions` ruleset: your IP address and the ruleset name reach semgrep.dev. Scanned files are analyzed locally and not uploaded |

A default scan contacts the GitHub API and nothing else. Both opt-ins print
a notice naming the destination before anything is sent. There is no
telemetry.

`actchain setup --install-all` is the one other command that uses the
network: it runs `pip install` for `zizmor` and `semgrep`.

The graph checks query repositories named by the scanned content, so their
requests are capped per scan (`--graph-checks-budget`, default 400).

### Scanners

- zizmor always runs offline. The OpenGrep/Semgrep engine runs with its usage
  metrics and version check switched off, and without `--opengrep-registry`
  it makes no network request. The built-in rule engine runs inside the
  ActChain process.
- Each scanner subprocess receives a temporary copy of one file (a workflow
  or an action definition) and nothing else from the scanned repository.
- Scanner subprocesses do not receive credentials. GitHub and Anthropic
  variables are removed from their environment, together with any variable
  whose name looks like a credential (`*_TOKEN`, `*_SECRET`, `*_KEY`,
  `*_PASSWORD` and similar) and the scanner's own configuration variables
  (`ZIZMOR_*`, `SEMGREP_*`, `OPENGREP_*`). The filter works on variable
  names, not values: a secret stored under an unrelated name is not removed.
- Scanned content cannot switch the scanners off. zizmor runs with inline
  `# zizmor: ignore[...]` comments and `zizmor.yml` discovery disabled,
  OpenGrep/Semgrep runs with `# nosemgrep` comments disabled, and the
  built-in rules honour no suppression comments. The one exception is yours
  to make: `--honor-ignores` honours zizmor ignore comments in the scanned
  repository's own workflow files (never in actions), and the terminal,
  every report and the pinning pull request state that it was used.
- A file a scanner could not analyse is reported as an error and makes the
  scan incomplete (exit code 1); it is never counted as clean. That includes
  content that is empty, has no visible character or is not valid Unicode
  text, and, with `--opengrep-registry`, a registry rule that could not be
  applied to a file.
- Any gap in coverage ends the scan with exit code 1: an unresolved
  reference, a reference beyond `--max-depth` or the action limit, a
  reusable workflow that was not scanned, a graph check that did not run.

### Credentials

- The GitHub token is read from `--token` or the `GITHUB_TOKEN` environment
  variable (with `gh auth token` as a fallback) and passed only to the GitHub
  client. It is never written to reports or logs, and log output is
  additionally filtered for token-shaped strings.
- `ANTHROPIC_API_KEY` is read from the environment only (never a CLI flag),
  and log output is filtered for Anthropic-key-shaped strings.

### Reports

- All reports are written locally to the output directory you choose.
- Reports can contain repository names, file paths and finding details —
  treat the output directory accordingly and avoid committing it.

## Pinning PR safety

`--create-pr` is the only feature that writes to a scanned repository. Its
safeguards:

- **Policy gate.** The pull request opens only when the gate passes. The gate
  requires zizmor and every graph check to have run, and blocks on any scan
  error or coverage gap, on findings that say something could not be
  verified, on findings with a missing or unknown severity, and on unscanned
  reusable workflows. AI output can only make it stricter.
- **Scanned commits only.** The only commit SHAs written are the ones
  recorded when the content was fetched and scanned; references are never
  resolved again. References are resolved only through the named
  repository's own tags and branches, and a pinned SHA that does not belong
  to the repository it names is reported by the impostor-commit check.
- **Conservative rewrite.** Only plain `uses: owner/repo@ref` step lines and
  simple flow mappings are rewritten. Lines with more than one `uses`, other
  YAML shapes, files with unusual line-break characters and files that use
  YAML anchors or aliases are left alone, and the gate names each such
  reference with its reason. Known limit: a value that is not a step but is
  written exactly like a step line and equals a real step reference (for
  example a `with:` input named `uses`) is rewritten too.
- **No change between scan and commit.** Every changed file is compared byte
  for byte with its scan-time content before the commit is created.
- **Confirmation.** Interactive runs require explicit confirmation before any
  push, and `--dry-run` previews the full plan without writing to the
  repository.
- **One reviewable change.** The pull request is a single commit on a fresh
  branch and is never force-pushed.

Pinning does not freeze mutable references inside third-party actions; these
are reported as residual risk in the scan and in the pull request body.

## Known limits of the advisory check

Advisories identify releases by name, and ActChain derives the version in
use from the version tags on the scanned commit. A commit whose only version
tags are outside an advisory's range is reported clean, and a floating tag
whose releases straddle an ordered range is treated as unaffected when the
same commit also carries a full release tag outside the range. Someone with
tag-push rights on an action's repository can therefore hide an affected
commit. An advisory filed under a repository's earlier name is found only
when the repository-name part is unchanged and the earlier name still
redirects.

## Known dependency advisories

- `pynacl` (transitive, via PyGithub) is flagged by GHSA-mrfv-m5wm-5w6w
  (bundled libsodium point-validation issue). ActChain does not call the
  affected API; the pin will be bumped when a fixed release ships.
