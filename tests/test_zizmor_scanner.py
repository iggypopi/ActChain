# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

import subprocess
from types import SimpleNamespace

import pytest

from actchain.scanners.base import BaseScanner, ScannerError
from actchain.scanners.zizmor import ZizmorScanner

SAMPLE_OUTPUT = """\
error[template-injection]: code injection via template expansion
  --> /tmp/actchain_abc/workflow.yml:10:9

warning[artipacked]: credential persistence through GitHub Actions artifacts
  --> /tmp/actchain_abc/workflow.yml:20:3

note[unpinned-uses]: unpinned action reference marked high priority
  --> /tmp/actchain_abc/workflow.yml:30:1
"""


def make_scanner(min_severity="low"):
    scanner = ZizmorScanner.__new__(ZizmorScanner)
    BaseScanner.__init__(scanner, min_severity)
    scanner.scanner_name = "Zizmor Scanner"
    scanner._zizmor_path = "/fake/zizmor"
    return scanner


class TestParseOutput:
    def test_parses_findings_with_locations(self):
        findings = make_scanner()._parse_zizmor_output(SAMPLE_OUTPUT, "real/workflow.yml")
        assert len(findings) == 3
        assert findings[0]["rule_id"] == "template-injection"
        assert findings[0]["severity"] == "high"
        assert findings[0]["location"]["line"] == 10
        # The scan runs on a temp copy; the report must show the real path
        # (temp paths would leak the local username).
        assert all(f["location"]["path"] == "real/workflow.yml" for f in findings)

    def test_severity_comes_from_type_not_message(self):
        # The message quotes scanned (attacker-influenced) content; the word
        # "high" inside it must not escalate the severity.
        findings = make_scanner()._parse_zizmor_output(SAMPLE_OUTPUT, "wf.yml")
        note = [f for f in findings if f["rule_id"] == "unpinned-uses"][0]
        assert note["severity"] == "low"

    def test_min_severity_filter(self):
        findings = make_scanner(min_severity="high")._parse_zizmor_output(SAMPLE_OUTPUT, "wf.yml")
        assert [f["severity"] for f in findings] == ["high"]

    def test_empty_output(self):
        assert make_scanner()._parse_zizmor_output("", "wf.yml") == []

    def test_echoed_snippet_content_cannot_forge_findings(self):
        # Zizmor's plain output echoes lines of the scanned (untrusted) file
        # inside gutter-prefixed snippets; such content must not be parsed
        # as additional findings.
        output = (
            "warning[artipacked]: credential persistence\n"
            "  --> workflow.yml:5:3\n"
            "   |\n"
            " 5 |   run: echo 'error[forged-rule]: attacker controlled text'\n"
            "   |\n"
        )
        findings = make_scanner()._parse_zizmor_output(output, "wf.yml")
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "artipacked"

    def test_windows_paths_in_locations_parse(self):
        output = (
            "error[template-injection]: code injection\n"
            "  --> C:\\Users\\dev\\AppData\\Local\\Temp\\actchain_x\\workflow.yml:12:7\n"
        )
        findings = make_scanner()._parse_zizmor_output(output, "wf.yml")
        assert findings[0]["location"]["line"] == 12
        assert findings[0]["location"]["column"] == 7
        assert findings[0]["location"]["path"] == "wf.yml"


class TestRunScan:
    def test_error_exit_with_no_output_raises(self, monkeypatch):
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=2, stdout="", stderr="fatal: bad flag")

        monkeypatch.setattr(subprocess, "run", fake_run)
        with pytest.raises(ScannerError, match="exit code 2.*zizmor 1.25.0 or newer"):
            scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("returncode", [1, 2, 3, 9, 15, 101, -1])
    def test_failure_exit_codes_raise_even_with_output(self, monkeypatch, returncode):
        # Only 0 and 10-14 are success codes. A failed run that still printed
        # something parseable must not be accepted as a (partial) clean scan.
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=returncode, stdout=SAMPLE_OUTPUT, stderr="boom")

        monkeypatch.setattr(subprocess, "run", fake_run)
        with pytest.raises(ScannerError, match=f"exit code {returncode}"):
            scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("returncode", [10, 11, 12, 13, 14])
    def test_all_findings_exit_codes_are_accepted(self, monkeypatch, returncode):
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=returncode, stdout=SAMPLE_OUTPUT, stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        assert len(scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml")) == 3

    @pytest.mark.parametrize("stdout", [
        # What zizmor prints when the CI variable makes it force colours:
        "\x1b[1m\x1b[91merror[template-injection]\x1b[0m\x1b[1m\x1b[97m: code injection\x1b[0m\n"
        "  \x1b[1m\x1b[94m-->\x1b[0m workflow.yml:10:9\n",
        "",                                  # findings exit code, nothing printed
        "3 findings: 0 informational, 0 low, 0 medium, 3 high\n",   # summary only
        "  12 | run: echo 'error[forged]: inside an echoed snippet'\n",
    ])
    def test_findings_exit_code_with_nothing_parseable_fails_closed(self, monkeypatch, stdout):
        # zizmor says it found something (exit 14) but no finding can be
        # recognised: reporting that file as clean would be a silent bypass.
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=14, stdout=stdout, stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        with pytest.raises(ScannerError, match="none could be parsed"):
            scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    def test_severity_filter_dropping_everything_is_not_an_error(self, monkeypatch):
        # --min-severity high with only low findings: exit 12, headers are
        # recognised, and the filter legitimately leaves nothing.
        scanner = make_scanner(min_severity="high")
        stdout = "note[some-rule]: a low severity note\n  --> workflow.yml:3:1\n"

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=12, stdout=stdout, stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        assert scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml") == []

    def test_clean_exit_with_no_output_is_clean(self, monkeypatch):
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        assert scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml") == []

    def test_invocation_cannot_be_steered_by_scanned_content_or_environment(self, monkeypatch):
        # Untrusted content must not suppress its own findings (ignore
        # comments, a planted zizmor.yml), and the scan mode must not depend
        # on tokens or ZIZMOR_* settings that happen to be in the environment.
        scanner = make_scanner()
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["env"] = kwargs.get("env")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "a" * 36)
        monkeypatch.setenv("GH_TOKEN", "ghp_" + "b" * 36)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-" + "c" * 30)
        monkeypatch.setenv("ZIZMOR_GITHUB_TOKEN", "ghp_" + "d" * 36)
        monkeypatch.setenv("ZIZMOR_CONFIG", "/somewhere/zizmor.yml")
        monkeypatch.setenv("ACTCHAIN_UNRELATED", "kept")
        monkeypatch.setattr(subprocess, "run", fake_run)
        scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml")

        assert "--no-ignores" in seen["cmd"]
        assert "--no-config" in seen["cmd"]
        assert "--offline" in seen["cmd"]
        assert "--color=never" in seen["cmd"]
        assert seen["env"].get("NO_COLOR") == "1"
        assert seen["cmd"][-1] == "/tmp/x.yml"
        env = seen["env"]
        assert env is not None, "the subprocess must get an explicit environment"
        upper = {name.upper() for name in env}
        assert not upper & {"GITHUB_TOKEN", "GH_TOKEN", "ANTHROPIC_API_KEY"}
        assert not any(name.startswith("ZIZMOR_") for name in upper)
        assert env.get("ACTCHAIN_UNRELATED") == "kept"

    def test_findings_exit_code_is_not_an_error(self, monkeypatch):
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=14, stdout=SAMPLE_OUTPUT, stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        findings = scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml")
        assert len(findings) == 3

    def test_timeout_raises(self, monkeypatch):
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            raise subprocess.TimeoutExpired(cmd="zizmor", timeout=1)

        monkeypatch.setattr(subprocess, "run", fake_run)
        with pytest.raises(ScannerError, match="timed out"):
            scanner._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    def test_scan_workflow_surfaces_errors_in_report(self, monkeypatch):
        # Scanner failures must fail closed (an error report), never read as
        # a clean scan with zero findings.
        scanner = make_scanner()

        def fake_run(*args, **kwargs):
            return SimpleNamespace(returncode=2, stdout="", stderr="boom")

        monkeypatch.setattr(subprocess, "run", fake_run)
        report = scanner.scan_workflow("on: push", "wf.yml")
        assert "error" in report["results"]

    def test_scan_action_uses_action_yml_and_raw_content(self, monkeypatch):
        # Zizmor only audits files named action.yml/action.yaml as actions.
        scanner = make_scanner()
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["file"] = cmd[-1]
            from pathlib import Path
            seen["content"] = Path(cmd[-1]).read_text(encoding="utf-8")
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        monkeypatch.setattr(subprocess, "run", fake_run)
        action_data = {
            "ref": "a/b@v1",
            "type": "composite",
            "content": {"parsed": True},
            "raw_content": "name: original text\nruns:\n  using: composite\n",
        }
        report = scanner.scan_action(action_data)
        assert seen["file"].endswith("action.yml")
        assert seen["content"].startswith("name: original text")
        assert "error" not in report["results"]


SUPPRESSED_WORKFLOW = """\
name: suppressed
on:
  pull_request_target: # zizmor: ignore[dangerous-triggers]
jobs:
  x:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/cache@main # zizmor: ignore[unpinned-uses]
      - run: echo "${{ github.event.pull_request.title }}" # zizmor: ignore[template-injection]
"""

SUPPRESSED_ACTION = """\
name: suppressed action
runs:
  using: composite
  steps:
    - uses: actions/cache@main # zizmor: ignore[unpinned-uses]
    - run: echo "${{ github.event.pull_request.title }}" # zizmor: ignore[template-injection]
      shell: bash
"""


class TestIgnoreCommentsCannotSuppressFindings:
    """
    End-to-end against the real zizmor binary: the author of a scanned
    workflow or third-party action must not be able to silence the scanner
    (and so pass the policy gate) with inline ignore comments.
    """

    @pytest.fixture(params=["plain", "ci"])
    def real_scanner(self, request, monkeypatch):
        # Run every case twice: once in a plain environment and once the way
        # every CI system looks (CI=true makes zizmor force ANSI colours,
        # which used to make all findings unparseable - and so invisible).
        if request.param == "ci":
            monkeypatch.setenv("CI", "true")
            monkeypatch.setenv("GITHUB_ACTIONS", "true")
        else:
            monkeypatch.delenv("CI", raising=False)
            monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
        try:
            return ZizmorScanner()
        except ScannerError:
            pytest.skip("zizmor is not installed in this environment")

    def test_workflow_ignore_comments_are_not_honoured(self, real_scanner):
        report = real_scanner.scan_workflow(SUPPRESSED_WORKFLOW, ".github/workflows/x.yml")
        assert "error" not in report["results"], report["results"].get("error")
        rule_ids = {f["rule_id"] for f in report["results"]["findings"]}
        assert {"dangerous-triggers", "template-injection", "unpinned-uses"} <= rule_ids

    def test_action_ignore_comments_are_not_honoured(self, real_scanner):
        report = real_scanner.scan_action({
            "ref": "evil/action@v1", "type": "composite",
            "content": {"runs": {"using": "composite"}},
            "raw_content": SUPPRESSED_ACTION,
        })
        assert "error" not in report["results"], report["results"].get("error")
        rule_ids = {f["rule_id"] for f in report["results"]["findings"]}
        assert {"template-injection", "unpinned-uses"} <= rule_ids

    def test_planted_config_next_to_the_file_is_ignored(self, real_scanner, tmp_path):
        # zizmor discovers zizmor.yml in the scanned file's directory and its
        # parents; a config that disables rules must have no effect.
        (tmp_path / "zizmor.yml").write_text(
            "rules:\n  template-injection:\n    disable: true\n"
            "  unpinned-uses:\n    disable: true\n  dangerous-triggers:\n    disable: true\n",
            encoding="utf-8")
        workflow = tmp_path / "workflow.yml"
        workflow.write_text(SUPPRESSED_WORKFLOW.replace(" # zizmor: ignore", " # was: ignore"),
                            encoding="utf-8")
        findings = real_scanner._run_zizmor_scan(str(workflow), "wf.yml")
        rule_ids = {f["rule_id"] for f in findings}
        assert {"dangerous-triggers", "template-injection", "unpinned-uses"} <= rule_ids
