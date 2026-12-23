# Contributing to ActChain

Thanks for your interest in contributing!

## Development setup

```bash
git clone https://github.com/iggypopi/ActChain.git
cd ActChain
python -m venv .venv
source .venv/bin/activate   # .venv\Scripts\activate on Windows
pip install -e ".[dev,ai,pdf]"
```

## Quality checks

Run these before opening a pull request (CI runs flake8 and pytest; mypy is
currently advisory):

```bash
flake8 actchain/ tests/ --max-line-length=120 --extend-ignore=E203,W503
pytest --cov=actchain
mypy actchain/
```

## Tests

The suite (about 3,100 tests) runs with plain `pytest` and does not touch the
network (two registry tests are skipped unless
`ACTCHAIN_TEST_SEMGREP_REGISTRY=1`). Pipeline tests build a `ScanContext` directly and run stages
against it; gate/PR tests reuse the `stub_pinning` fixture in
`tests/test_pipeline.py`, which replaces `actchain.pinning` with a recording
stub. Graph-check tests feed canned API responses through `GraphApi`.
Rule-pack tests compare the built-in engine with real Semgrep when a
`semgrep` binary is installed. A few tests assert wall-clock limits and can
fail on a heavily loaded machine.

## Dependencies

- Abstract dependencies (with minimum-secure floors) live in
  `pyproject.toml` and `requirements.in`.
- `requirements.txt` is a hash-pinned lockfile. Regenerate it with:

  ```bash
  uv pip compile requirements.in -o requirements.txt --generate-hashes --universal --python-version 3.10
  ```

- CI runs `pip-audit` against the lockfile; Dependabot keeps both pip and
  GitHub Actions dependencies current.

## Security

ActChain's input (workflow YAML, action definitions, scanner output, GitHub
API responses about third-party repositories) is untrusted. When touching
code that handles it, keep these invariants:

- No `shell=True`; external tools are resolved to absolute paths via
  `SystemUtils.resolve_command` (never invoked by bare name).
- Scanner subprocesses run through `run_bounded` with the environment from
  `SystemUtils.scanner_subprocess_env` (no credentials), on a temporary copy
  of one file, with suppression comments and configuration discovery
  disabled.
- "Could not check" is never "clean": a scanner returns an error report and a
  graph check returns an error for anything it could not analyse, and the
  pipeline records it with `context.add_error`. Scanners take their input
  through `SecurityUtils.text_to_scan`, so all of them refuse the same
  content (empty, no visible character, not valid Unicode) with the same
  error. Incomplete coverage ends the scan with exit code 1.
- Action references are resolved only through the named repository's own
  tags and branches (`GitHubClient._resolve_commit_sha`), and content is
  fetched at the resolved commit. `action.yml` is the definition when it
  exists; `action.yaml` is read only after a clean 404.
- Graph checks make requests only through `GraphApi`, so every request counts
  against the per-scan budget.
- Text taken from scanned content or API responses is stripped of control
  characters and length-capped before it enters a finding; findings do not
  quote matched text.
- Only the bundled rule pack, the graph checks and the AI audit may flag a
  finding as malicious.
- Anything printed to the terminal goes through `display.esc()`
  (Rich markup + control-character escaping).
- Anything written into HTML goes through `html.escape`; anything written
  into DOT goes through `ReportManager._escape_dot_string`.
- Log output is centrally redacted (`RedactingFilter`); never log tokens or
  raw workflow content.
- Traversals of parsed YAML must be bounded (see `MAX_TRAVERSAL_*`).
- The pinning policy gate is monotonic and fail-closed — AI output and new
  code paths may only make it stricter. A value it does not recognise (a
  severity, a node status, an audit status) blocks.
- The pin planner rewrites only the line shapes it recognises; a reference
  it leaves alone becomes a `SkippedPin` with a reason, never a silent skip.

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## Pull requests

- Create a feature branch, keep changes focused.
- Add tests for new functionality.
- Update documentation (README.md / Documentation.md) as needed.
- By contributing, you agree your contributions are licensed under the MIT
  License.

## Adding a new scanner

1. Create a scanner class in `actchain/scanners/` inheriting `BaseScanner`
2. Implement `scan_workflow` and `scan_action`
3. Register it in `actchain/scanners/factory.py`
4. Add it to `SCANNER_TYPES` in `actchain/constants.py`
5. Add tests and documentation

## Adding a rule to the built-in pack

1. Add `actchain/rules/github-actions/<name>.yaml` containing one rule with
   the id `actchain-<name>`. The rule must stay inside the rule and regex
   subset described at the top of `actchain/scanners/builtin.py`; anything
   outside it is rejected when the pack loads.
2. Set `actchain-severity` to match how common the pattern is in legitimate
   workflows: `high` and `critical` block the pinning gate. Set
   `malicious: true` only for a pattern with no legitimate use (today only
   `actchain-runner-memory-access` has it).
3. Add `tests/fixtures/rules/actchain-<name>/positive.yml` and
   `negative.yml`. A `# ruleid: actchain-<name>` comment marks the line
   before each expected match; no match may start anywhere else.
4. Run `pytest tests/test_rule_pack.py` (with `semgrep` installed, it also
   checks that both engines agree) and add the rule to the table in
   `Documentation.md`.

## Adding a graph check

1. Subclass `GraphCheck` (`actchain/checks/base.py`) in `actchain/checks/`
   and give it a short `name`.
2. In `run(graph, api)`, read the actions from the `ActionGraph`, make
   requests only through `api`, build findings with `make_finding`, and put
   anything that could not be determined in `CheckResult.errors`.
3. Add the rule id as a `RULE_*` constant in `actchain/constants.py`. If the
   finding means "could not be verified", add it to
   `GATE_COVERAGE_GAP_RULE_IDS`; if it describes risk that pinning leaves in
   place, to `TRANSITIVE_RESIDUAL_RULE_IDS`.
4. Add the check to `default_checks()` in `actchain/checks/__init__.py`.
5. Add tests with canned API responses and document the rule in
   `Documentation.md`.

## Releases

Releases are built with `python -m build`. When publishing to PyPI, use
[Trusted Publishing](https://docs.pypi.org/trusted-publishers/) from a
GitHub Actions workflow rather than long-lived API tokens.
