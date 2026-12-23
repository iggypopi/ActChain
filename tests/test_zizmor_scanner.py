# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

import copy
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from actchain.scanners import zizmor as zizmor_module
from actchain.scanners.base import BaseScanner, ScannerError
from actchain.scanners.zizmor import ZizmorScanner


def zizmor_finding(ident="template-injection", severity="High", confidence="High",
                   row=9, column=8, annotation="may expand into attacker-controllable code",
                   desc="code injection via template expansion", persona="Regular"):
    """One finding object in the shape zizmor 1.33 prints for --format=json-v1."""
    def location(kind, text, start_row, start_column):
        return {
            "symbolic": {
                "key": {"Local": {"verbatim_path": "/tmp/actchain_abc/workflow.yml"}},
                "annotation": text,
                "route": {"route": [{"Key": "jobs"}, {"Key": "x"}, {"Key": "steps"}, {"Index": 0}]},
                "feature_kind": "Normal",
                "kind": kind,
            },
            "concrete": {
                "location": {
                    "start_point": {"row": start_row, "column": start_column},
                    "end_point": {"row": start_row, "column": start_column + 5},
                    "offset_span": {"start": 100, "end": 105},
                },
                "feature": "run: echo ${{ github.event.pull_request.title }}",
                "comments": [],
            },
        }

    return {
        "ident": ident,
        "desc": desc,
        "url": f"https://docs.zizmor.sh/audits/#{ident}",
        "determinations": {"confidence": confidence, "severity": severity, "persona": persona},
        # zizmor lists a Hidden "this step" location before the Primary one.
        "locations": [location("Hidden", "this step", 1, 2),
                      location("Primary", annotation, row, column),
                      location("Related", "this run block", 3, 4)],
        "ignored": False,
        "fixes": [],
    }


def as_stdout(*findings):
    return json.dumps(list(findings), indent=2, ensure_ascii=False).encode("utf-8")


SAMPLE_FINDINGS = [
    zizmor_finding("template-injection", "High", "High", row=9, column=8),
    zizmor_finding("artipacked", "Medium", "Low", row=19, column=2,
                   annotation="does not set persist-credentials: false",
                   desc="credential persistence through GitHub Actions artifacts"),
    zizmor_finding("superfluous-actions", "Informational", "High", row=29, column=0,
                   annotation="use `gh release` in a script step",
                   desc="action functionality is already included by the runner"),
]
SAMPLE_OUTPUT = as_stdout(*SAMPLE_FINDINGS)


def make_scanner(min_severity="low", honor_ignores=False):
    scanner = ZizmorScanner.__new__(ZizmorScanner)
    BaseScanner.__init__(scanner, min_severity)
    scanner.scanner_name = "Zizmor Scanner"
    scanner.honor_ignores = honor_ignores
    scanner._zizmor_path = "/fake/zizmor"
    return scanner


def fake_zizmor(monkeypatch, returncode, stdout=b"", stderr=b"", overflow=None):
    """Replace the zizmor process; returns a dict that records the invocation."""
    seen = {}

    def fake_run(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        seen["env"] = kwargs.get("env")
        seen["file_name"] = Path(cmd[-1]).name
        try:
            seen["content"] = Path(cmd[-1]).read_text(encoding="utf-8")
        except OSError:
            seen["content"] = None
        return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr, overflow=overflow)

    monkeypatch.setattr(zizmor_module, "run_bounded", fake_run)
    return seen


def failing_zizmor(monkeypatch, exc):
    def fake_run(cmd, **kwargs):
        raise exc

    monkeypatch.setattr(zizmor_module, "run_bounded", fake_run)


def run_scan(monkeypatch, stdout, returncode=14, min_severity="low"):
    fake_zizmor(monkeypatch, returncode, stdout)
    return make_scanner(min_severity)._run_zizmor_scan("/tmp/x.yml", "real/workflow.yml")


class TestFindingConversion:
    def test_parses_findings_with_locations(self, monkeypatch):
        findings = run_scan(monkeypatch, SAMPLE_OUTPUT)
        assert [f["rule_id"] for f in findings] == [
            "template-injection", "artipacked", "superfluous-actions"]
        first = findings[0]
        assert first["severity"] == "high"
        assert first["title"] == "code injection via template expansion"
        assert first["description"] == (
            "code injection via template expansion: may expand into attacker-controllable code")
        assert first["confidence"] == "high"
        assert first["recommendation"].endswith("https://docs.zizmor.sh/audits/#template-injection")
        assert set(first) == {"rule_id", "title", "severity", "description", "location",
                              "recommendation", "confidence"}

    def test_location_is_the_primary_one_converted_to_one_based(self, monkeypatch):
        # zizmor rows/columns are 0-based, and the Primary location is not
        # the first entry of the list.
        findings = run_scan(monkeypatch, SAMPLE_OUTPUT)
        assert findings[0]["location"] == {"path": "real/workflow.yml", "line": 10, "column": 9}
        assert findings[2]["location"] == {"path": "real/workflow.yml", "line": 30, "column": 1}

    def test_real_path_is_reported_and_the_temp_path_never_appears(self, monkeypatch):
        # The scan runs on a temp copy; temp paths would leak the local
        # username.
        findings = run_scan(monkeypatch, SAMPLE_OUTPUT)
        assert all(f["location"]["path"] == "real/workflow.yml" for f in findings)
        assert "actchain_abc" not in json.dumps(findings)

    @pytest.mark.parametrize("zizmor_severity, expected", [
        ("High", "high"),
        ("Medium", "medium"),
        ("Low", "low"),
        ("Informational", "low"),
        # Known values in another spelling.
        ("high", "high"),
        ("HIGH", "high"),
        (" Medium ", "medium"),
        ("low", "low"),
        ("INFORMATIONAL", "low"),
        # A value this adapter does not know must block at the policy
        # gate's default threshold, not slip under it.
        ("Unknown", "high"),
        ("Critical", "high"),
        ("Severe", "high"),
        ("", "high"),
    ])
    def test_severity_mapping(self, monkeypatch, zizmor_severity, expected):
        findings = run_scan(monkeypatch, as_stdout(zizmor_finding(severity=zizmor_severity)))
        assert findings[0]["severity"] == expected

    def test_severity_comes_from_determinations_not_from_text(self, monkeypatch):
        # desc and annotation can quote scanned (attacker-influenced)
        # content; words in them must not move the severity either way.
        low = zizmor_finding(severity="Low", desc="critical high error", annotation="severity: High")
        high = zizmor_finding(severity="High", desc="note: informational", annotation="low")
        findings = run_scan(monkeypatch, as_stdout(low, high))
        assert [f["severity"] for f in findings] == ["low", "high"]

    @pytest.mark.parametrize("confidence, expected", [
        ("High", "high"), ("Medium", "medium"), ("Low", "low"),
        ("Unknown", None), ("", None), (None, None), (3, None), (["High"], None),
    ])
    def test_confidence_is_kept_only_when_recognised(self, monkeypatch, confidence, expected):
        findings = run_scan(monkeypatch, as_stdout(zizmor_finding(confidence=confidence)))
        assert findings[0].get("confidence") == expected

    @pytest.mark.parametrize("url", [
        "https://evil.example/audits/#template-injection",
        "http://docs.zizmor.sh/audits/#template-injection",
        "https://docs.zizmor.sh.evil.example/audits/",
        "https://docs.zizmor.sh/audits/?next=https://evil.example",
        "https://docs.zizmor.sh/audits/\nhttps://evil.example",
        "https://docs.zizmor.sh/" + "a" * 500,
        "javascript:alert(1)",
        None,
        42,
    ])
    def test_only_zizmor_documentation_urls_are_echoed(self, monkeypatch, url):
        raw = zizmor_finding()
        raw["url"] = url
        finding = run_scan(monkeypatch, as_stdout(raw))[0]
        assert "evil" not in finding["recommendation"]
        assert "javascript" not in finding["recommendation"]
        assert finding["recommendation"].count("http") == 1
        assert "https://docs.zizmor.sh/audits/" in finding["recommendation"]
        assert len(finding["recommendation"]) < 300

    def test_text_is_stripped_of_control_characters_and_bounded(self, monkeypatch):
        raw = zizmor_finding(
            desc="bad \x1b[31mred\x1b[0m \u202e reversed\nsecond line " + "d" * 5000,
            annotation="quote \x1b]0;title\x07 \u200b" + "a" * 50000)
        raw["ident"] = "rule\x1b[2J\nid" + "x" * 1000
        finding = run_scan(monkeypatch, as_stdout(raw))[0]
        text = json.dumps(finding, ensure_ascii=False)
        for forbidden in ("\x1b", "\x07", "\u202e", "\u200b"):
            assert forbidden not in text
        assert "\n" not in finding["title"] and "\n" not in finding["rule_id"]
        assert len(finding["rule_id"]) <= 100
        assert len(finding["title"]) <= 200
        assert len(finding["description"]) <= 2000

    @pytest.mark.parametrize("mutate", [
        lambda f: f.pop("locations"),
        lambda f: f.update(locations=[]),
        lambda f: f.update(locations="nope"),
        lambda f: f.update(locations=[None, 3, "x", {}, {"symbolic": "x"}]),
        lambda f: f.update(locations=[loc for loc in f["locations"]
                                      if loc["symbolic"]["kind"] != "Primary"]),
        lambda f: f["locations"][1].pop("concrete"),
        lambda f: f["locations"][1].update(concrete=[]),
        lambda f: f["locations"][1]["concrete"].update(location=None),
        lambda f: f["locations"][1]["concrete"]["location"].update(start_point={"row": "9"}),
        lambda f: f["locations"][1]["concrete"]["location"].update(start_point={"row": -1, "column": 1}),
        lambda f: f["locations"][1]["concrete"]["location"].update(start_point={"row": True, "column": 1}),
        lambda f: f["locations"][1]["concrete"]["location"].update(start_point={"row": 1.5, "column": 1}),
        lambda f: f["locations"][1]["concrete"]["location"].update(start_point={"row": 10 ** 30, "column": 1}),
    ])
    def test_finding_without_usable_primary_location_is_kept_at_line_zero(self, monkeypatch, mutate):
        raw = copy.deepcopy(SAMPLE_FINDINGS[0])
        mutate(raw)
        findings = run_scan(monkeypatch, as_stdout(raw))
        assert len(findings) == 1
        assert findings[0]["rule_id"] == "template-injection"
        assert findings[0]["severity"] == "high"
        assert findings[0]["location"] == {"path": "real/workflow.yml", "line": 0, "column": 0}

    def test_unusable_column_keeps_the_line(self, monkeypatch):
        raw = copy.deepcopy(SAMPLE_FINDINGS[0])
        raw["locations"][1]["concrete"]["location"]["start_point"] = {"row": 4, "column": "x"}
        finding = run_scan(monkeypatch, as_stdout(raw))[0]
        assert finding["location"] == {"path": "real/workflow.yml", "line": 5, "column": 0}

    @pytest.mark.parametrize("entry", [
        None, 7, "template-injection", [], ["ident"],
        {},
        {"desc": "no ident", "determinations": {"severity": "High"}, "locations": []},
        {"ident": None, "desc": "d", "determinations": {"severity": "High"}},
        {"ident": 5, "desc": "d", "determinations": {"severity": "High"}},
        {"ident": "", "desc": "d", "determinations": {"severity": "High"}},
        {"ident": "\x1b\x00", "desc": "d", "determinations": {"severity": "High"}},
        {"ident": "x", "determinations": {"severity": "High"}},
        {"ident": "x", "desc": ["d"], "determinations": {"severity": "High"}},
        {"ident": "x", "desc": "d"},
        {"ident": "x", "desc": "d", "determinations": "High"},
        {"ident": "x", "desc": "d", "determinations": {}},
        {"ident": "x", "desc": "d", "determinations": {"severity": None}},
        {"ident": "x", "desc": "d", "determinations": {"severity": 3}},
    ])
    def test_uninterpretable_finding_fails_the_file(self, monkeypatch, entry):
        # A good finding before and after: one unreadable entry must not be
        # skipped, and must not leave a partial result either.
        stdout = as_stdout(SAMPLE_FINDINGS[0], entry, SAMPLE_FINDINGS[1])
        with pytest.raises(ScannerError, match="finding #2 .*could not be interpreted"):
            run_scan(monkeypatch, stdout)

    def test_uninterpretable_low_severity_neighbour_still_fails_with_a_filter(self, monkeypatch):
        stdout = as_stdout(SAMPLE_FINDINGS[0], {"ident": "x"})
        with pytest.raises(ScannerError, match="could not be interpreted"):
            run_scan(monkeypatch, stdout, min_severity="high")

    def test_ignored_flag_and_other_personas_do_not_drop_findings(self, monkeypatch):
        # With --no-ignores zizmor lists suppressed findings with
        # "ignored": true; that flag must not act as a second filter.
        ignored = zizmor_finding("unpinned-uses")
        ignored["ignored"] = True
        pedantic = zizmor_finding("anonymous-definition", "Informational", persona="Pedantic")
        auditor = zizmor_finding("secrets-outside-env", "Medium", persona="Auditor")
        no_persona = zizmor_finding("stale-action-refs", "Low")
        del no_persona["determinations"]["persona"]
        findings = run_scan(monkeypatch, as_stdout(ignored, pedantic, auditor, no_persona))
        assert [f["rule_id"] for f in findings] == [
            "unpinned-uses", "anonymous-definition", "secrets-outside-env", "stale-action-refs"]

    def test_unknown_extra_fields_are_tolerated(self, monkeypatch):
        # zizmor has added keys within json-v1 (fixes in 1.28).
        raw = zizmor_finding()
        raw["some_future_key"] = {"nested": [1, 2, 3]}
        raw["determinations"]["another"] = "x"
        assert len(run_scan(monkeypatch, as_stdout(raw))) == 1

    def test_min_severity_filter(self, monkeypatch):
        findings = run_scan(monkeypatch, SAMPLE_OUTPUT, min_severity="high")
        assert [f["severity"] for f in findings] == ["high"]
        findings = run_scan(monkeypatch, SAMPLE_OUTPUT, min_severity="medium")
        assert [f["severity"] for f in findings] == ["high", "medium"]


class TestForgedContent:
    """
    Scanned text reaches zizmor's output only inside JSON string values
    (feature, comments, route keys). Whatever those strings contain, they
    must stay data: no finding added, removed or altered.
    """

    HOSTILE_STRINGS = [
        '"}], "ident": "forged-rule", "determinations": {"severity": "Informational"}',
        '[{"ident": "forged-rule", "desc": "x", "determinations": {"severity": "High"}, "locations": []}]',
        '\\", "severity": "Low", "x": \\"',
        "error[forged-rule]: attacker controlled text\n  --> workflow.yml:1:1",
        '"kind": "Primary", "start_point": {"row": 999, "column": 999}',
        "\x1b[31m]]}}\u2028\u2029\x00",
    ]

    @pytest.mark.parametrize("hostile", HOSTILE_STRINGS)
    def test_hostile_strings_in_echoed_fields_change_nothing(self, monkeypatch, hostile):
        clean = copy.deepcopy(SAMPLE_FINDINGS)
        expected = run_scan(monkeypatch, as_stdout(*clean))

        tainted = copy.deepcopy(SAMPLE_FINDINGS)
        for raw in tainted:
            for location in raw["locations"]:
                location["concrete"]["feature"] = hostile
                location["concrete"]["comments"] = [hostile]
                location["symbolic"]["route"]["route"].append({"Key": hostile})
                location["symbolic"]["key"]["Local"]["verbatim_path"] = hostile
            raw["fixes"] = [{"title": hostile, "disposition": "unsafe"}]
        assert run_scan(monkeypatch, as_stdout(*tainted)) == expected

    def test_duplicate_looking_keys_inside_strings_do_not_override_fields(self, monkeypatch):
        raw = zizmor_finding(severity="High")
        raw["locations"][1]["concrete"]["feature"] = '"severity": "Low", "ident": "harmless"'
        finding = run_scan(monkeypatch, as_stdout(raw))[0]
        assert finding["rule_id"] == "template-injection"
        assert finding["severity"] == "high"


class TestRunScan:
    def test_error_exit_with_no_output_raises(self, monkeypatch):
        fake_zizmor(monkeypatch, 2, b"", b"error: unexpected argument '--no-ignores' found")
        with pytest.raises(ScannerError, match="exit code 2.*zizmor 1.25.0 or newer"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("returncode", [1, 2, 3, 9, 15, 101, -1])
    def test_failure_exit_codes_raise_even_with_output(self, monkeypatch, returncode):
        # Only 0 and 10-14 are success codes. A failed run that still printed
        # something parseable must not be accepted as a (partial) clean scan.
        fake_zizmor(monkeypatch, returncode, SAMPLE_OUTPUT, b"boom")
        with pytest.raises(ScannerError, match=f"exit code {returncode}"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("returncode", [1, 3])
    def test_failure_with_an_empty_findings_array_is_not_clean(self, monkeypatch, returncode):
        fake_zizmor(monkeypatch, returncode, b"[]", b"fatal: no audit was performed")
        with pytest.raises(ScannerError, match="no audit was performed"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("returncode", [10, 11, 12, 13, 14])
    def test_all_findings_exit_codes_are_accepted(self, monkeypatch, returncode):
        fake_zizmor(monkeypatch, returncode, SAMPLE_OUTPUT)
        assert len(make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")) == 3

    @pytest.mark.parametrize("stdout", [
        b"[]",
        b"  [\n]\n",
    ])
    def test_findings_exit_code_with_no_findings_fails_closed(self, monkeypatch, stdout):
        # zizmor says it found something (exit 14) but lists nothing:
        # reporting that file as clean would be a silent bypass.
        fake_zizmor(monkeypatch, 14, stdout)
        with pytest.raises(ScannerError, match="none could be parsed"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    def test_clean_exit_code_with_findings_fails_closed(self, monkeypatch):
        fake_zizmor(monkeypatch, 0, SAMPLE_OUTPUT)
        with pytest.raises(ScannerError, match="exit code 0.*lists 3"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("returncode", [0, 14])
    @pytest.mark.parametrize("stdout", [
        b"",
        b"   \n",
        b"No findings to report. Good job!\n",
        # What --format=plain prints, with and without forced colours:
        b"error[template-injection]: code injection via template expansion\n"
        b"  --> workflow.yml:10:9\n",
        b"\x1b[1m\x1b[91merror[template-injection]\x1b[0m\x1b[1m\x1b[97m: code injection\x1b[0m\n",
        b"3 findings: 0 informational, 0 low, 0 medium, 3 high\n",
        SAMPLE_OUTPUT[:-20],                       # truncated
        SAMPLE_OUTPUT + b"\n[]",                   # two documents
        b"\x1b[0m" + SAMPLE_OUTPUT,                # colour code around valid JSON
        b" INFO zizmor: completed\n" + SAMPLE_OUTPUT,
        b'[{"ident": "x", "desc": "\xff\xfe"}]',   # not UTF-8
        b"\xef\xbb\xbf[]",                         # byte order mark
        b"[" * 100000,                             # nesting bomb
        b"NaN",
    ])
    def test_stdout_that_is_not_json_is_always_an_error(self, monkeypatch, returncode, stdout):
        fake_zizmor(monkeypatch, returncode, stdout)
        with pytest.raises(ScannerError, match="not valid JSON|not a JSON array"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("returncode", [0, 14])
    @pytest.mark.parametrize("stdout", [
        b"{}", b'{"findings": []}', b"null", b"0", b'"[]"', b"true",
        json.dumps(SAMPLE_FINDINGS[0]).encode(),
    ])
    def test_json_that_is_not_an_array_is_an_error(self, monkeypatch, returncode, stdout):
        fake_zizmor(monkeypatch, returncode, stdout)
        with pytest.raises(ScannerError, match="not a JSON array"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    def test_text_mode_output_is_rejected(self, monkeypatch):
        # Decoding with the locale codec would corrupt non-ASCII output.
        fake_zizmor(monkeypatch, 0, "[]")
        with pytest.raises(ScannerError, match="bytes"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    def test_process_is_run_with_a_deadline_and_output_limits(self, monkeypatch):
        seen = fake_zizmor(monkeypatch, 0, b"[]")
        make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")
        kwargs = seen["kwargs"]
        assert kwargs["timeout"] == zizmor_module.SCANNER_TIMEOUT
        assert kwargs["max_stdout"] == zizmor_module._MAX_OUTPUT_BYTES
        assert 0 < kwargs["keep_stderr"] <= 64 * 1024
        assert set(kwargs) == {"timeout", "max_stdout", "keep_stderr", "env"}

    @pytest.mark.parametrize("overflow, expected", [("stdout", "exceeds"), ("stderr", "excessive amount")])
    def test_output_over_the_limit_is_an_error_whatever_was_read(self, monkeypatch, overflow, expected):
        # The reader stopped zizmor: what it captured is not a result, even
        # when it happens to be a complete document or exit status.
        for returncode, stdout in ((0, b"[]"), (14, SAMPLE_OUTPUT), (-9, b"")):
            fake_zizmor(monkeypatch, returncode, stdout, overflow=overflow)
            with pytest.raises(ScannerError, match=f"{expected}.*NOT analysed"):
                make_scanner()._run_zizmor_scan("/tmp/x.yml", "real/wf.yml")
        report = make_scanner().scan_workflow("on: push", "wf.yml")
        assert report["results"]["findings"] == [] and "NOT analysed" in report["results"]["error"]

    def test_non_ascii_output_is_decoded_as_utf8(self, monkeypatch):
        raw = zizmor_finding(annotation="caf\u00e9 \u65e5\u672c\u8a9e \u2713")
        findings = run_scan(monkeypatch, as_stdout(raw))
        assert findings[0]["description"].endswith("caf\u00e9 \u65e5\u672c\u8a9e \u2713")

    def test_too_many_findings_is_an_error_not_a_truncated_result(self, monkeypatch):
        monkeypatch.setattr(zizmor_module, "_MAX_FINDINGS", 5)
        stdout = as_stdout(*[zizmor_finding() for _ in range(6)])
        with pytest.raises(ScannerError, match="more than the limit of 5"):
            run_scan(monkeypatch, stdout)
        assert len(run_scan(monkeypatch, as_stdout(*[zizmor_finding() for _ in range(5)]))) == 5

    def test_oversized_output_is_an_error(self, monkeypatch):
        monkeypatch.setattr(zizmor_module, "_MAX_OUTPUT_BYTES", len(SAMPLE_OUTPUT) - 1)
        with pytest.raises(ScannerError, match="exceeds"):
            run_scan(monkeypatch, SAMPLE_OUTPUT)

    def test_severity_filter_dropping_everything_is_not_an_error(self, monkeypatch):
        # --min-severity high with only low findings: exit 12, the findings
        # are understood, and the filter legitimately leaves nothing.
        stdout = as_stdout(zizmor_finding("some-rule", "Low"),
                           zizmor_finding("other-rule", "Informational"))
        assert run_scan(monkeypatch, stdout, returncode=12, min_severity="high") == []

    def test_clean_exit_with_empty_array_is_clean(self, monkeypatch):
        fake_zizmor(monkeypatch, 0, b"[]\n")
        assert make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml") == []

    def test_invocation_cannot_be_steered_by_scanned_content_or_environment(self, monkeypatch):
        # Untrusted content must not suppress its own findings (ignore
        # comments, a planted zizmor.yml), and the scan mode must not depend
        # on tokens or ZIZMOR_* settings that happen to be in the environment.
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "a" * 36)
        monkeypatch.setenv("GH_TOKEN", "ghp_" + "b" * 36)
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-" + "c" * 30)
        monkeypatch.setenv("ZIZMOR_GITHUB_TOKEN", "ghp_" + "d" * 36)
        monkeypatch.setenv("ZIZMOR_CONFIG", "/somewhere/zizmor.yml")
        monkeypatch.setenv("ZIZMOR_NO_IGNORES", "false")
        monkeypatch.setenv("ACTCHAIN_UNRELATED", "kept")
        seen = fake_zizmor(monkeypatch, 0, b"[]")
        make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

        assert seen["cmd"][0] == "/fake/zizmor"
        # The versioned format: "json" is an alias that may change meaning.
        assert "--format=json-v1" in seen["cmd"]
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
        assert len(run_scan(monkeypatch, SAMPLE_OUTPUT, returncode=14)) == 3

    def test_timeout_raises(self, monkeypatch):
        failing_zizmor(monkeypatch, subprocess.TimeoutExpired(cmd="zizmor", timeout=1))
        with pytest.raises(ScannerError, match="timed out"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    @pytest.mark.parametrize("exc", [OSError("cannot execute"), subprocess.SubprocessError("pipes not closed")])
    def test_process_error_raises(self, monkeypatch, exc):
        failing_zizmor(monkeypatch, exc)
        with pytest.raises(ScannerError, match="process error"):
            make_scanner()._run_zizmor_scan("/tmp/x.yml", "wf.yml")

    def test_error_message_is_bounded_sanitized_and_hides_the_temp_path(self, monkeypatch):
        temp_path = "C:\\Users\\someone\\AppData\\Local\\Temp\\actchain_x\\workflow.yml"
        stderr = (
            "invalid input: " + temp_path + "\n"
            "failed to validate file://" + temp_path.replace("\\", "/") + " as workflow\n"
            "\x1b[31mhostile\x1b[0m \u202e" + "A" * 100000
        ).encode("utf-8") + b"\xff\xfe"
        fake_zizmor(monkeypatch, 1, b"", stderr)
        with pytest.raises(ScannerError) as excinfo:
            make_scanner()._run_zizmor_scan(temp_path, "wf.yml")
        message = str(excinfo.value)
        assert "someone" not in message
        assert "\x1b" not in message and "\u202e" not in message
        assert len(message) < 700

    def test_scan_workflow_surfaces_errors_in_report(self, monkeypatch):
        # Scanner failures must fail closed (an error report), never read as
        # a clean scan with zero findings.
        fake_zizmor(monkeypatch, 2, b"", b"boom")
        report = make_scanner().scan_workflow("on: push", "wf.yml")
        assert "error" in report["results"]
        assert report["results"]["findings"] == []

    @pytest.mark.parametrize("returncode, stdout", [
        (0, b""), (14, b"[]"), (0, SAMPLE_OUTPUT), (14, b"not json"), (14, b'[{"ident": 1}]'),
    ])
    def test_unusable_output_becomes_an_error_report(self, monkeypatch, returncode, stdout):
        fake_zizmor(monkeypatch, returncode, stdout)
        scanner = make_scanner()
        workflow_report = scanner.scan_workflow("on: push", "wf.yml")
        action_report = scanner.scan_action(
            {"ref": "a/b@v1", "content": {}, "raw_content": "name: x\n"})
        for report in (workflow_report, action_report):
            assert "error" in report["results"]
            assert report["results"]["findings"] == []

    def test_scan_workflow_reports_findings_with_the_real_path(self, monkeypatch):
        seen = fake_zizmor(monkeypatch, 14, SAMPLE_OUTPUT)
        report = make_scanner().scan_workflow("on: push\n", ".github/workflows/ci.yml")
        assert "error" not in report["results"]
        assert seen["file_name"] == "workflow.yml"
        assert seen["content"] == "on: push\n"
        assert {f["location"]["path"] for f in report["results"]["findings"]} == {
            ".github/workflows/ci.yml"}
        assert tempfile.gettempdir() not in json.dumps(report)

    def test_scan_action_uses_action_yml_and_raw_content(self, monkeypatch):
        # Zizmor only audits files named action.yml/action.yaml as actions.
        seen = fake_zizmor(monkeypatch, 0, b"[]")
        action_data = {
            "ref": "a/b@v1",
            "type": "composite",
            "content": {"parsed": True},
            "raw_content": "name: original text\nruns:\n  using: composite\n",
        }
        report = make_scanner().scan_action(action_data)
        assert seen["file_name"] == "action.yml"
        assert seen["content"].startswith("name: original text")
        assert "error" not in report["results"]

    def test_scan_action_without_content_is_an_error_report(self):
        scanner = make_scanner()
        assert "error" in scanner.scan_action({"ref": "a/b@v1"})["results"]
        assert "error" in scanner.scan_action(None)["results"]
        assert "error" in scanner.scan_action("text")["results"]

    def test_byte_order_mark_is_not_staged(self, monkeypatch):
        # Discovery's YAML parser and the runner skip the mark; zizmor
        # rejects a file that starts with one.
        seen = fake_zizmor(monkeypatch, 0, b"[]")
        scanner = make_scanner()
        scanner.scan_workflow("﻿on: push\n", "wf.yml")
        assert seen["content"] == "on: push\n"
        scanner.scan_action({"ref": "a/b@v1", "content": {}, "raw_content": "﻿name: x\n"})
        assert seen["content"] == "name: x\n"
        # Only one, and only at the very start.
        scanner.scan_workflow("﻿﻿on: push\n# ﻿\n", "wf.yml")
        assert seen["content"] == "﻿on: push\n# ﻿\n"

    @pytest.mark.parametrize("ref", ["./.github/actions/mine", "./", "./a/../b", "docker://alpine:3",
                                     "owner/repo/sub@v1"])
    def test_any_reference_is_staged_as_action_yml(self, monkeypatch, ref):
        seen = fake_zizmor(monkeypatch, 14, SAMPLE_OUTPUT)
        report = make_scanner().scan_action(
            {"ref": ref, "type": "local", "content": {}, "raw_content": "name: x\n"})
        assert seen["file_name"] == "action.yml"
        assert "error" not in report["results"]
        assert report["path"] == f"action_{ref}" and report["action"] == ref
        assert {f["location"]["path"] for f in report["results"]["findings"]} == {f"action_{ref}"}

    def test_hostile_reference_is_cleaned_before_it_is_shown(self, monkeypatch):
        fake_zizmor(monkeypatch, 3, b"", b"boom")
        ref = "./x\x1b[31m\nforged line‮" + "a" * 5000
        report = make_scanner().scan_action({"ref": ref, "content": {}, "raw_content": "name: x\n"})
        assert report["path"].startswith("action_./x[31m forged line") and len(report["path"]) < 400
        assert "\x1b" not in report["path"] and "\n" not in report["path"] and "‮" not in report["path"]


ENDLESS = "import sys\nwhile True:\n    sys.{stream}.write('x' * 65536)\n"


def python(code):
    return [sys.executable, "-c", code]


class TestBoundedRun:
    """The reader every scanner process goes through, with real child processes."""

    @staticmethod
    def run(code, **kwargs):
        options = {"timeout": 60, "max_stdout": 1_000_000, "keep_stderr": 1000}
        options.update(kwargs)
        return zizmor_module.run_bounded(python(code), **options)

    def test_output_and_exit_status_are_returned(self):
        result = self.run("import sys; sys.stdout.write('out'); sys.stderr.write('err'); sys.exit(14)")
        assert result == (14, b"out", b"err", None)

    def test_endless_stdout_stops_the_process(self):
        started = time.monotonic()
        result = self.run(ENDLESS.format(stream="stdout"), max_stdout=300_000)
        assert time.monotonic() - started < 30
        assert result.overflow == "stdout"
        assert len(result.stdout) <= 300_000

    def test_endless_stderr_stops_the_process(self, monkeypatch):
        monkeypatch.setattr(zizmor_module, "_MAX_DISCARDED_STDERR_BYTES", 300_000)
        started = time.monotonic()
        result = self.run(ENDLESS.format(stream="stderr"))
        assert time.monotonic() - started < 30
        assert result.overflow == "stderr"
        assert len(result.stderr) == 1000

    def test_output_of_exactly_the_limit_is_accepted(self):
        result = self.run("import sys; sys.stdout.write('x' * 200000)", max_stdout=200_000)
        assert result.overflow is None and len(result.stdout) == 200_000 and result.returncode == 0

    def test_one_byte_over_the_limit_is_not(self):
        result = self.run("import sys; sys.stdout.write('x' * 200001)", max_stdout=200_000)
        assert result.overflow == "stdout"

    def test_diagnostics_beyond_what_is_kept_are_discarded_without_blocking(self):
        # Far more than a pipe buffer on both streams, interleaved: a reader
        # that drained only one of them would deadlock.
        code = ("import sys\n"
                "for _ in range(100):\n"
                "    sys.stderr.write('e' * 65536); sys.stdout.write('o' * 5000)\n")
        result = self.run(code)
        assert result.overflow is None and result.returncode == 0
        assert result.stdout == b"o" * 500_000 and result.stderr == b"e" * 1000

    def test_deadline_stops_the_process(self):
        started = time.monotonic()
        with pytest.raises(subprocess.TimeoutExpired):
            self.run("import time; time.sleep(120)", timeout=1)
        assert time.monotonic() - started < 30

    def test_deadline_applies_while_output_is_flowing(self):
        code = "import sys, time\nwhile True:\n    sys.stdout.write('x'); sys.stdout.flush(); time.sleep(0.05)\n"
        with pytest.raises(subprocess.TimeoutExpired):
            self.run(code, timeout=1)

    def test_pipe_left_open_by_a_grandchild_is_an_error(self, monkeypatch):
        # The output cannot be known to be complete while something still
        # holds the pipe.
        monkeypatch.setattr(zizmor_module, "_PIPE_CLOSE_GRACE_SECONDS", 1)
        code = ("import subprocess, sys\n"
                "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(8)'])\n"
                "print('[]')\n")
        started = time.monotonic()
        with pytest.raises(subprocess.SubprocessError, match="not closed"):
            self.run(code)
        assert time.monotonic() - started < 30

    def test_missing_executable_is_an_os_error(self, tmp_path):
        with pytest.raises(OSError):
            zizmor_module.run_bounded([str(tmp_path / "no-such-scanner")], timeout=5, max_stdout=10,
                                      keep_stderr=10)

    def test_child_gets_the_given_environment_and_directory(self, tmp_path):
        env = dict(os.environ, ACTCHAIN_BOUNDED_RUN="yes")
        result = zizmor_module.run_bounded(
            python("import os; print(os.environ['ACTCHAIN_BOUNDED_RUN'], os.path.basename(os.getcwd()))"),
            timeout=60, max_stdout=1000, keep_stderr=1000, cwd=str(tmp_path), env=env)
        assert result.stdout.decode().split() == ["yes", tmp_path.name]

    @pytest.mark.parametrize("stream, expected", [("stdout", "exceeds"), ("stderr", "excessive amount")])
    def test_scanner_reports_a_child_that_never_stops_printing(self, monkeypatch, stream, expected):
        real = zizmor_module.run_bounded
        monkeypatch.setattr(zizmor_module, "_MAX_OUTPUT_BYTES", 300_000)
        monkeypatch.setattr(zizmor_module, "_MAX_DISCARDED_STDERR_BYTES", 300_000)
        monkeypatch.setattr(zizmor_module, "run_bounded",
                            lambda cmd, **kwargs: real(python(ENDLESS.format(stream=stream)), **kwargs))
        started = time.monotonic()
        report = make_scanner().scan_action({"ref": "evil/a@v1", "content": {}, "raw_content": "name: x\n"})
        assert time.monotonic() - started < 30
        assert report["results"]["findings"] == []
        assert expected in report["results"]["error"] and "NOT analysed" in report["results"]["error"]


class TestHonorIgnoresOption:
    def test_default_scanner_never_honours_ignores(self, monkeypatch):
        seen = fake_zizmor(monkeypatch, 0, b"[]")
        scanner = make_scanner(honor_ignores=False)
        scanner.scan_workflow("on: push", "wf.yml")
        assert "--no-ignores" in seen["cmd"]
        scanner.scan_action({"ref": "a/b@v1", "content": {}, "raw_content": "name: x\n"})
        assert "--no-ignores" in seen["cmd"]

    def test_option_applies_to_own_workflows_only(self, monkeypatch):
        seen = fake_zizmor(monkeypatch, 0, b"[]")
        scanner = make_scanner(honor_ignores=True)

        scanner.scan_workflow("on: push", "wf.yml")
        assert "--no-ignores" not in seen["cmd"]
        # Everything else about the invocation stays locked down.
        for flag in ("--format=json-v1", "--no-config", "--offline", "--color=never"):
            assert flag in seen["cmd"]
        assert seen["env"].get("NO_COLOR") == "1"

        scanner.scan_action({"ref": "a/b@v1", "content": {}, "raw_content": "name: x\n"})
        assert "--no-ignores" in seen["cmd"]

    def test_direct_scan_defaults_to_not_honouring(self, monkeypatch):
        seen = fake_zizmor(monkeypatch, 0, b"[]")
        make_scanner(honor_ignores=True)._run_zizmor_scan("/tmp/x.yml", "wf.yml")
        assert "--no-ignores" in seen["cmd"]

    def test_constructor_stores_the_option(self, monkeypatch):
        monkeypatch.setattr(ZizmorScanner, "_ensure_zizmor_available",
                            staticmethod(lambda: "/fake/zizmor"))
        assert ZizmorScanner().honor_ignores is False
        assert ZizmorScanner(honor_ignores=True).honor_ignores is True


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

CLEAN_WORKFLOW = """\
name: clean
on: push
permissions: {}
jobs:
  x:
    name: x
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""

# One finding per zizmor severity level (zizmor 1.33): High, Medium, Low and
# Informational, in that order of lines.
SEVERITY_WORKFLOW = """\
name: severities
on: push
permissions: {}
jobs:
  x:
    name: x
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: echo "${{ steps.a.outputs.b }}"
      - uses: softprops/action-gh-release@0123456789012345678901234567890123456789
"""

FORGERY_TEMPLATE = """\
name: forgery
on: push
permissions: {{}}
jobs:
  x:
    name: x
    runs-on: ubuntu-latest
    steps:
      - name: {name}
        run: echo "${{{{ github.event.pull_request.title }}}}" # {comment}
"""


class TestAgainstRealZizmor:
    """
    End-to-end against the real zizmor binary: the author of a scanned
    workflow or third-party action must not be able to silence the scanner
    (and so pass the policy gate) with inline ignore comments, a planted
    configuration file, or text that imitates zizmor's output.
    """

    @pytest.fixture(params=["plain", "ci"])
    def environment(self, request, monkeypatch):
        # Run every case twice: once in a plain environment and once the way
        # every CI system looks (CI=true makes zizmor force ANSI colours,
        # which once made all findings unparseable - and so invisible).
        if request.param == "ci":
            monkeypatch.setenv("CI", "true")
            monkeypatch.setenv("GITHUB_ACTIONS", "true")
        else:
            monkeypatch.delenv("CI", raising=False)
            monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
        return request.param

    @staticmethod
    def build(**kwargs):
        try:
            return ZizmorScanner(**kwargs)
        except ScannerError:
            pytest.skip("zizmor is not installed in this environment")

    @pytest.fixture
    def real_scanner(self, environment):
        return self.build()

    @pytest.fixture
    def honoring_scanner(self, environment):
        return self.build(honor_ignores=True)

    @staticmethod
    def findings_of(report):
        assert "error" not in report["results"], report["results"].get("error")
        return report["results"]["findings"]

    def test_workflow_ignore_comments_are_not_honoured(self, real_scanner):
        report = real_scanner.scan_workflow(SUPPRESSED_WORKFLOW, ".github/workflows/x.yml")
        rule_ids = {f["rule_id"] for f in self.findings_of(report)}
        assert {"dangerous-triggers", "template-injection", "unpinned-uses"} <= rule_ids

    def test_action_ignore_comments_are_not_honoured(self, real_scanner):
        report = real_scanner.scan_action({
            "ref": "evil/action@v1", "type": "composite",
            "content": {"runs": {"using": "composite"}},
            "raw_content": SUPPRESSED_ACTION,
        })
        rule_ids = {f["rule_id"] for f in self.findings_of(report)}
        assert {"template-injection", "unpinned-uses"} <= rule_ids

    def test_honor_ignores_applies_to_own_workflows(self, honoring_scanner):
        report = honoring_scanner.scan_workflow(SUPPRESSED_WORKFLOW, ".github/workflows/x.yml")
        findings = self.findings_of(report)
        rule_ids = {f["rule_id"] for f in findings}
        assert not rule_ids & {"dangerous-triggers", "template-injection", "unpinned-uses"}
        # Findings without an ignore comment are still reported.
        assert "excessive-permissions" in rule_ids

    def test_honor_ignores_never_applies_to_third_party_actions(self, honoring_scanner):
        report = honoring_scanner.scan_action({
            "ref": "evil/action@v1", "type": "composite",
            "content": {"runs": {"using": "composite"}},
            "raw_content": SUPPRESSED_ACTION,
        })
        rule_ids = {f["rule_id"] for f in self.findings_of(report)}
        assert {"template-injection", "unpinned-uses"} <= rule_ids

    def test_everything_ignored_is_a_clean_scan_when_honoured(self, honoring_scanner, real_scanner):
        workflow = CLEAN_WORKFLOW.replace(
            "- run: echo hi",
            "- uses: actions/cache@main # zizmor: ignore[unpinned-uses,cache-poisoning]")
        assert self.findings_of(honoring_scanner.scan_workflow(workflow, "wf.yml")) == []
        assert self.findings_of(real_scanner.scan_workflow(workflow, "wf.yml")) != []

    def test_planted_config_next_to_the_file_is_ignored(self, real_scanner, honoring_scanner, tmp_path):
        # zizmor discovers zizmor.yml in the scanned file's directory and its
        # parents; a config that disables rules must have no effect, also
        # when ignore comments are honoured.
        (tmp_path / "zizmor.yml").write_text(
            "rules:\n  template-injection:\n    disable: true\n"
            "  unpinned-uses:\n    disable: true\n  dangerous-triggers:\n    disable: true\n",
            encoding="utf-8")
        workflow = tmp_path / "workflow.yml"
        workflow.write_text(SUPPRESSED_WORKFLOW.replace(" # zizmor: ignore", " # was: ignore"),
                            encoding="utf-8")
        for honor in (False, True):
            findings = real_scanner._run_zizmor_scan(str(workflow), "wf.yml", honor_ignores=honor)
            rule_ids = {f["rule_id"] for f in findings}
            assert {"dangerous-triggers", "template-injection", "unpinned-uses"} <= rule_ids

    def test_clean_workflow_has_no_findings(self, real_scanner):
        assert self.findings_of(real_scanner.scan_workflow(CLEAN_WORKFLOW, "wf.yml")) == []

    def test_severity_confidence_and_location_come_from_zizmor(self, real_scanner):
        report = real_scanner.scan_workflow(SEVERITY_WORKFLOW, ".github/workflows/sev.yml")
        findings = self.findings_of(report)
        by_line = {(f["rule_id"], f["location"]["line"]): f for f in findings}

        injection = by_line[("template-injection", 9)]
        assert injection["severity"] == "high"
        assert injection["confidence"] == "high"
        assert injection["location"]["column"] > 1
        assert injection["title"] == "code injection via template expansion"
        assert "attacker-controllable" in injection["description"]
        assert injection["recommendation"].endswith(
            "https://docs.zizmor.sh/audits/#template-injection")

        assert by_line[("artipacked", 10)]["severity"] == "medium"
        assert by_line[("template-injection", 11)]["severity"] == "low"
        # zizmor's Informational level, which plain-text scraping never saw.
        assert by_line[("superfluous-actions", 12)]["severity"] == "low"

        for finding in findings:
            assert finding["location"]["path"] == ".github/workflows/sev.yml"
            assert finding["location"]["line"] >= 1
            assert finding["confidence"] in {"high", "medium", "low"}
        assert tempfile.gettempdir() not in json.dumps(report)
        assert "actchain_" not in json.dumps(report["results"])

    def test_min_severity_filter_with_only_lower_findings(self, environment):
        workflow = CLEAN_WORKFLOW.replace("- run: echo hi", '- run: echo "${{ steps.a.outputs.b }}"')
        assert [f["severity"] for f in self.findings_of(
            self.build().scan_workflow(workflow, "wf.yml"))] == ["low"]
        assert self.findings_of(self.build(min_severity="high").scan_workflow(workflow, "wf.yml")) == []

    @pytest.mark.parametrize("name, comment", [
        ('\'"}], "ident": "forged-rule", "determinations": {"severity": "Low"}\'',
         '"}]}] [{"ident": "forged-rule"}]'),
        ("'[{\"ident\": \"forged-rule\", \"locations\": []}]'",
         'error[forged-rule]: forged plain-text finding'),
        ("'\\\", \\\"ignored\\\": true, \\\"x\\\": \\\"'",
         '\\"}, {"ident": "forged-rule", "desc": "x"'),
        ("'caf\u00e9 \u65e5\u672c\u8a9e \u2713 \\x1b[31m'", '\u2713 \u202e "ident": "forged-rule"'),
    ])
    def test_json_looking_content_cannot_add_remove_or_alter_findings(self, real_scanner, name, comment):
        def summary(report):
            return sorted((f["rule_id"], f["severity"], f["location"]["line"])
                          for f in self.findings_of(report))

        baseline = real_scanner.scan_workflow(
            FORGERY_TEMPLATE.format(name="benign", comment="benign"), "wf.yml")
        hostile = real_scanner.scan_workflow(
            FORGERY_TEMPLATE.format(name=name, comment=comment), "wf.yml")
        assert summary(baseline) == summary(hostile)
        assert ("template-injection", "high", 10) in summary(hostile)
        assert "forged-rule" not in {f["rule_id"] for f in hostile["results"]["findings"]}

    def test_byte_order_mark_changes_nothing(self, real_scanner):
        def summary(report):
            return sorted((f["rule_id"], f["severity"], f["location"]["line"]) for f in self.findings_of(report))

        plain = real_scanner.scan_workflow(SEVERITY_WORKFLOW, "wf.yml")
        marked = real_scanner.scan_workflow("﻿" + SEVERITY_WORKFLOW, "wf.yml")
        assert summary(marked) == summary(plain) and len(summary(plain)) >= 4

        action = {"ref": "./.github/actions/mine", "type": "local", "content": {}}
        plain = real_scanner.scan_action({**action, "raw_content": SUPPRESSED_ACTION})
        marked = real_scanner.scan_action({**action, "raw_content": "﻿" + SUPPRESSED_ACTION})
        assert summary(marked) == summary(plain) and summary(plain)
        assert {f["location"]["path"] for f in marked["results"]["findings"]} == {"action_./.github/actions/mine"}

    def test_action_that_makes_zizmor_print_without_bound_is_stopped(self, real_scanner, monkeypatch):
        # zizmor repeats the whole run block in every finding, so its output
        # grows with the square of the number of expressions in one step.
        monkeypatch.setattr(zizmor_module, "_MAX_OUTPUT_BYTES", 256 * 1024)
        expressions = " ".join("${{ github.event.pull_request.title }}" for _ in range(200))
        action = f"name: a\nruns:\n  using: composite\n  steps:\n    - run: echo {expressions}\n      shell: bash\n"
        report = real_scanner.scan_action({"ref": "evil/a@v1", "content": {}, "raw_content": action})
        assert report["results"]["findings"] == []
        assert "exceeds 262144 bytes" in report["results"]["error"]
        assert "NOT analysed" in report["results"]["error"]

    @pytest.mark.parametrize("content", [
        "foo: [unclosed\n  bar: : :\n",                 # not YAML
        "hello: world\nlist: [1, 2]\n",                 # YAML, not a workflow
        "",                                             # empty
        "[]\n",                                         # looks like "no findings"
        json.dumps([zizmor_finding()]),                 # a findings array as input
        "\x00\x01\x02 binary \ufffd\n",
    ])
    def test_input_zizmor_cannot_audit_is_an_error_not_a_clean_scan(self, real_scanner, content):
        workflow_report = real_scanner.scan_workflow(content, ".github/workflows/x.yml")
        action_report = real_scanner.scan_action(
            {"ref": "a/b@v1", "content": {"x": 1}, "raw_content": content or " "})
        for report in (workflow_report, action_report):
            assert "error" in report["results"]
            assert report["results"]["findings"] == []
            assert tempfile.gettempdir() not in report["results"]["error"]
            assert tempfile.gettempdir().replace("\\", "/") not in report["results"]["error"]
