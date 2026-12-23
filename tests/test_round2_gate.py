# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Round-2 regression tests for the pinning gate, the pin planner, the exit
code and the coverage rendering.

Everything here is fail-closed behaviour: when ActChain cannot tell whether
a reference is fixed or a scan is complete, the gate blocks or the exit code
is non-zero. Nothing is reported as clean by default.
"""

import io
import os
import subprocess
import sys

import pytest
from click.testing import CliRunner
from rich.console import Console

import actchain.cli.commands as commands
import actchain.cli.display as display
from actchain.checks import default_checks
from actchain.pinning.planner import (
    REASON_ANCHORS,
    REASON_LINE_BREAKS,
    REASON_MULTIPLE_USES,
    REASON_UNSUPPORTED_SHAPE,
    build_pin_plan,
)
from actchain.pipeline.context import ActionNode, ScanContext, StageErrorRecord
from actchain.pipeline.pipeline import ScanPipeline
from actchain.pipeline.stages import PolicyGateStage, coverage_summary
from actchain.reports.html_converter import HTMLReportGenerator as HTMLConverter

PATH = '.github/workflows/ci.yml'
SHA = 'a' * 40
SHA2 = 'b' * 40
CHECK_NAMES = [check.name for check in default_checks()]
HEAD = "name: t\non: push\npermissions: {}\njobs:\n  j:\n    runs-on: ubuntu-latest\n"
PLAIN = HEAD + "    steps:\n      - uses: acme/tool@v1\n"          # the reference is on line 8


class _Scanner:
    def __init__(self, name):
        self.scanner_name = name


def make_context(content=PLAIN, refs=('acme/tool@v1',), findings_at=(8,), **config):
    """A scan in which everything ran, with one unpinned-uses finding per
    entry of ``findings_at`` (line numbers in the repository's own workflow)."""
    base_config = {'create_pr': True, 'dry_run': True, 'pr_gate_severity': 'high'}
    base_config.update(config)
    context = ScanContext(config=base_config,
                          scanners=[_Scanner('Zizmor Scanner'), _Scanner('ActChain Rules')],
                          workflows=[{'name': 'ci.yml', 'path': PATH, 'content': content}])
    context.parsed_workflows[PATH] = {'on': 'push'}
    context.workflow_step_refs[PATH] = sorted(refs)
    context.action_nodes[PATH] = []
    for index, ref in enumerate(sorted(refs)):
        context.actions[ref] = {'commit_sha': (SHA, SHA2)[index % 2], 'raw_content': 'x',
                                'type': 'composite'}
        context.action_depths[ref] = 0
        context.action_nodes[PATH].append(ActionNode(ref=ref, depth=0, status='resolved'))
    context.graph_checks = {'expected': list(CHECK_NAMES), 'ran': list(CHECK_NAMES), 'api_calls': 3}
    for line in findings_at:
        context.add_finding({'rule_id': 'unpinned-uses', 'severity': 'high',
                             'source_scanner': 'Zizmor Scanner',
                             'location': {'path': PATH, 'line': line, 'column': 9}})
    return context


def run_gate(context):
    ScanPipeline([PolicyGateStage()]).run(context)
    assert context.gate is not None, [e.message for e in context.errors]
    return context.gate


def plan_for(content, refs, shas=None):
    actions = {ref: {'commit_sha': (shas or {}).get(ref, SHA)} for ref in refs}
    return build_pin_plan([{'name': 'ci.yml', 'path': PATH, 'content': content}],
                          {PATH: list(refs)}, actions)


# ---------------------------------------------------------------------------
# 1a. The "fixed by this PR" exemption is per reference, not per line
# ---------------------------------------------------------------------------

class TestExemptionIsPerReference:
    def test_baseline_one_reference_one_entry_is_exempt(self):
        gate = run_gate(make_context())
        assert gate.passed and gate.excluded_findings == 1

    def test_two_findings_on_a_line_with_one_entry_exempts_only_one(self):
        # The plan rewrites one reference on line 8; a second finding on the
        # same line is about something the PR does not fix.
        context = make_context(findings_at=(8, 8))
        gate = run_gate(context)
        assert len(context.pin_plan.entries) == 1
        assert gate.excluded_findings == 1
        assert not gate.passed
        assert len(gate.blocking_findings) == 1
        assert any('does not pin' in reason and f'{PATH}:8' in reason for reason in gate.reasons)

    def test_two_scanners_reporting_the_one_reference_are_both_exempt(self):
        # zizmor's unpinned-uses and another tool's unpinned-github-action
        # describe the same reference: one entry fixes both.
        context = make_context()
        context.add_finding({'rule_id': 'unpinned-github-action', 'severity': 'high',
                             'source_scanner': 'OpenGrep', 'location': {'path': PATH, 'line': 8}})
        gate = run_gate(context)
        assert gate.passed and gate.excluded_findings == 2

    def test_two_references_on_one_flow_line_block_end_to_end(self):
        content = HEAD + "    steps: [\n      { uses: acme/tool@v1 }, { uses: evil/thing@main }\n    ]\n"
        context = make_context(content=content, refs=('acme/tool@v1', 'evil/thing@main'),
                               findings_at=(8, 8))
        gate = run_gate(context)
        assert context.pin_plan.entries == []
        assert context.pin_plan.new_contents == {}
        assert not gate.passed and gate.excluded_findings == 0
        assert any("more than one 'uses:'" in reason for reason in gate.reasons)

    def test_block_style_steps_on_their_own_lines_are_both_pinned(self):
        content = HEAD + "    steps:\n      - uses: acme/tool@v1\n      - uses: evil/thing@main\n"
        context = make_context(content=content, refs=('acme/tool@v1', 'evil/thing@main'),
                               findings_at=(8, 9))
        gate = run_gate(context)
        assert gate.passed and gate.excluded_findings == 2
        assert [entry.line_number for entry in context.pin_plan.entries] == [8, 9]


# ---------------------------------------------------------------------------
# 1b. The planner refuses a line holding more than one uses:
# ---------------------------------------------------------------------------

class TestPlannerRefusesMultipleUses:
    @pytest.mark.parametrize('line', [
        "      { uses: a/b@v1 }, { uses: c/d@main }",
        "      - { uses: a/b@v1 }, { \"uses\": c/d@main }",
        "      { uses: a/b@v1 }, { name: x, uses: c/d@main }",
        "      { uses: a/b@v1, with: { uses: c/d@main } }",
    ])
    def test_line_with_two_uses_tokens_gets_no_entry(self, line):
        plan = plan_for(f"steps: [\n{line}\n]\n", ['a/b@v1', 'c/d@main'])
        assert plan.entries == []
        assert plan.new_contents == {}
        assert [(skip.line_number, skip.reason) for skip in plan.skipped] == [(2, REASON_MULTIPLE_USES)]

    @pytest.mark.parametrize('rest', [
        ", *other }",                      # an alias may be another step
        ", <<: *defaults }",               # so may a merge key
        " }, { \"\\x75ses\": c/d@main }",   # a key spelled with an escape
    ])
    def test_flow_line_that_may_hide_a_second_step_is_refused(self, rest):
        plan = plan_for(f"steps: [\n      {{ uses: a/b@v1{rest}\n]\n", ['a/b@v1'])
        assert plan.entries == [] and plan.new_contents == {}
        assert [skip.line_number for skip in plan.skipped] == [2]

    def test_simple_flow_mapping_is_still_pinned(self):
        plan = plan_for("steps:\n  - { uses: a/b@v1, with: { fetch-depth: 0 } }\n", ['a/b@v1'])
        assert [(entry.line_number, entry.new_sha) for entry in plan.entries] == [(2, SHA)]
        assert plan.skipped == []

    def test_uses_text_in_a_trailing_comment_does_not_refuse_a_block_line(self):
        plan = plan_for("steps:\n  - uses: a/b@v1  # was uses: c/d@v2\n", ['a/b@v1'])
        assert len(plan.entries) == 1 and plan.skipped == []


# ---------------------------------------------------------------------------
# 1c. Lines are numbered as zizmor numbers them; odd line breaks are refused
# ---------------------------------------------------------------------------

UNUSUAL_BREAKS = {
    'U+2028 line separator': '\u2028',
    'U+2029 paragraph separator': '\u2029',
    'U+0085 next line': '\x85',
    'vertical tab': '\x0b',
    'form feed': '\x0c',
    'lone CR': '\r',
}


class TestPlannerLineNumbering:
    @pytest.mark.parametrize('char', UNUSUAL_BREAKS.values(), ids=UNUSUAL_BREAKS.keys())
    def test_file_with_an_unusual_line_break_is_unpinnable(self, char):
        content = PLAIN.replace("on: push\n", f"on: push # a{char}b\n")
        plan = plan_for(content, ['acme/tool@v1'])
        assert plan.entries == []
        assert plan.new_contents == {} and plan.diff_text == ''
        # Recorded at the line zizmor reports (LF counting): line 8.
        assert [(skip.line_number, skip.reason) for skip in plan.skipped] == [(8, REASON_LINE_BREAKS)]

    @pytest.mark.parametrize('char', UNUSUAL_BREAKS.values(), ids=UNUSUAL_BREAKS.keys())
    def test_gate_blocks_and_names_the_line_of_such_a_file(self, char):
        content = PLAIN.replace("on: push\n", f"on: push # a{char}b\n")
        gate = run_gate(make_context(content=content))
        assert not gate.passed and gate.excluded_findings == 0
        assert any(f'{PATH}:8' in reason and 'line-break' in reason for reason in gate.reasons)

    def test_shifted_entry_can_no_longer_exempt_the_next_step(self):
        # Before: U+2028 in a comment shifted the planner's numbering by one,
        # so the entry of the upper-case-SHA step (line 8 for zizmor) landed
        # on line 9, the line of a step the planner cannot rewrite.
        upper = 'ABCDEF0123' * 4
        content = (HEAD.replace("on: push\n", "on: push # \u2028\n")
                   + f"    steps:\n      - uses: acme/tool@{upper}\n      - \"uses\": evil/thing@main\n")
        context = make_context(content=content, refs=(f'acme/tool@{upper}', 'evil/thing@main'),
                               findings_at=(9,))
        gate = run_gate(context)
        assert context.pin_plan.entries == []
        assert not gate.passed and gate.excluded_findings == 0

    def test_crlf_file_is_numbered_and_rewritten_with_its_endings_kept(self):
        content = PLAIN.replace('\n', '\r\n')
        plan = plan_for(content, ['acme/tool@v1'])
        assert [entry.line_number for entry in plan.entries] == [8]
        rewritten = plan.new_contents[PATH]
        assert rewritten.count('\r\n') == content.count('\r\n')
        assert '\n' not in rewritten.replace('\r\n', '')
        assert f"acme/tool@{SHA}  # v1\r\n" in rewritten

    def test_file_without_a_final_newline_keeps_that(self):
        plan = plan_for(PLAIN.rstrip('\n'), ['acme/tool@v1'])
        assert plan.new_contents[PATH].endswith(f"acme/tool@{SHA}  # v1")


# ---------------------------------------------------------------------------
# 2. A reference the planner cannot rewrite is recorded and named
# ---------------------------------------------------------------------------

UNSUPPORTED_SHAPES = {
    'name before uses in a flow mapping': ("      - { name: x, uses: acme/tool@v1 }\n", 8),
    'flow sequence of steps': ("      [ { name: x, uses: acme/tool@v1 } ]\n", 8),
    'quoted key': ("      - \"uses\": acme/tool@v1\n", 8),
    'anchor on the value': ("      - uses: &ref acme/tool@v1\n", 8),
    'explicit tag': ("      - uses: !!str acme/tool@v1\n", 8),
    'value on the next line': ("      - uses:\n          acme/tool@v1\n", 9),
    'folded scalar': ("      - uses: >-\n          acme/tool@v1\n", 9),
}


class TestUnlocatedReferences:
    @pytest.mark.parametrize('step,line', UNSUPPORTED_SHAPES.values(), ids=UNSUPPORTED_SHAPES.keys())
    def test_unsupported_shape_becomes_a_skipped_pin_at_its_line(self, step, line):
        plan = plan_for(HEAD + "    steps:\n" + step, ['acme/tool@v1'])
        assert plan.entries == [] and plan.new_contents == {}
        reason = REASON_ANCHORS if '&' in step else REASON_UNSUPPORTED_SHAPE
        assert [(skip.workflow_path, skip.line_number, skip.reason) for skip in plan.skipped] == [
            (PATH, line, reason)]

    def test_gate_reason_names_the_file_line_and_why(self):
        content = HEAD + "    steps:\n      - { name: x, uses: acme/tool@v1 }\n"
        gate = run_gate(make_context(content=content))
        assert not gate.passed
        reason = next(r for r in gate.reasons if 'does not pin' in r)
        assert f'{PATH}:8' in reason
        assert 'unsupported YAML shape' in reason
        # The generic "N blocking finding(s)" line no longer stands alone.
        assert not any('blocking finding(s) at or above' in r for r in gate.reasons)

    def test_reference_found_on_no_line_is_recorded_with_unknown_position(self):
        plan = plan_for(HEAD + "    steps:\n      - uses: *ref\n", ['acme/tool@v1'])
        assert [(skip.line_number, skip.reason) for skip in plan.skipped] == [
            (0, REASON_ANCHORS)]

    def test_text_inside_a_run_script_is_not_recorded(self):
        content = HEAD + "    steps:\n      - uses: acme/tool@v1\n      - run: |\n          echo uses: acme/tool@v1\n"
        plan = plan_for(content, ['acme/tool@v1'])
        assert len(plan.entries) == 1 and plan.skipped == []

    def test_pr_body_does_not_print_line_zero(self):
        from actchain.pinning.pr import render_pr_body
        from actchain.pipeline.context import GateResult
        plan = plan_for(HEAD + "    steps:\n      - uses: *ref\n", ['acme/tool@v1'])
        body = render_pr_body(plan, GateResult(evaluated=True, passed=True),
                              {'severity_counts': {}}, 'o/r', ['Zizmor Scanner'], False)
        assert ':0' not in body and '(line unknown)' in body


# ---------------------------------------------------------------------------
# 4. Malformed finding and state shapes block
# ---------------------------------------------------------------------------

class TestGateFailsClosedOnShapes:
    @pytest.mark.parametrize('line', [0, True, 8.0, '8', None, -1])
    def test_own_file_pin_finding_without_a_usable_line_blocks(self, line):
        context = make_context()
        context.findings[0]['location']['line'] = line
        gate = run_gate(context)
        assert not gate.passed
        assert gate.excluded_findings == 0 and gate.residual_findings == 0
        assert any('does not pin' in reason and 'line unknown' in reason for reason in gate.reasons)

    @pytest.mark.parametrize('location', [None, {}, {'line': 8}, 'ci.yml'])
    def test_pin_finding_without_a_path_is_not_third_party_residual(self, location):
        context = make_context()
        context.findings[0]['location'] = location
        gate = run_gate(context)
        assert not gate.passed and gate.residual_findings == 0

    def test_own_file_pin_finding_blocks_even_below_the_threshold_when_the_line_is_unusable(self):
        context = make_context(pr_gate_severity='critical')
        context.findings[0]['location']['line'] = 0
        assert not run_gate(context).passed

    def test_third_party_pin_finding_is_still_residual(self):
        context = make_context()
        context.add_finding({'rule_id': 'unpinned-uses', 'severity': 'high',
                             'location': {'path': 'action_acme/tool@v1', 'line': 0}})
        gate = run_gate(context)
        assert gate.passed and gate.residual_findings == 1

    @pytest.mark.parametrize('severity', ['High ', 'error', None, 4, 'unknown', '', ['high']])
    def test_unknown_severity_blocks(self, severity):
        context = make_context()
        context.add_finding({'rule_id': 'template-injection', 'severity': severity,
                             'location': {'path': PATH, 'line': 3}})
        gate = run_gate(context)
        assert not gate.passed
        assert any('missing or unrecognised severity' in reason for reason in gate.reasons)

    def test_missing_severity_blocks(self):
        context = make_context()
        context.add_finding({'rule_id': 'template-injection', 'location': {'path': PATH, 'line': 3}})
        assert not run_gate(context).passed

    @pytest.mark.parametrize('severity', ['low', 'medium', 'MEDIUM'])
    def test_known_severity_below_the_threshold_still_passes(self, severity):
        context = make_context()
        context.add_finding({'rule_id': 'template-injection', 'severity': severity,
                             'location': {'path': PATH, 'line': 3}})
        assert run_gate(context).passed

    @pytest.mark.parametrize('threshold', ['none', 'HIGH', 'info', None, 3])
    def test_unknown_gate_severity_is_rejected(self, threshold):
        context = make_context(pr_gate_severity=threshold)
        gate = run_gate(context)
        assert not gate.passed
        assert any('unknown --pr-gate-severity' in reason for reason in gate.reasons)

    def test_unknown_gate_severity_judges_findings_at_the_strictest_level(self):
        context = make_context(pr_gate_severity='none')
        context.add_finding({'rule_id': 'x', 'severity': 'low', 'location': {'path': PATH, 'line': 3}})
        assert len(run_gate(context).blocking_findings) == 1

    @pytest.mark.parametrize('graph_checks', [
        {'expected': list(CHECK_NAMES), 'ran': ' '.join(CHECK_NAMES)},     # ran is one string
        {'expected': CHECK_NAMES[0], 'ran': [CHECK_NAMES[0]]},             # expected is a string
        {'expected': [CHECK_NAMES[0]], 'ran': [CHECK_NAMES[0]]},           # shorter than the real list
        {'expected': list(CHECK_NAMES), 'ran': tuple(CHECK_NAMES)},        # not a list
        {'expected': list(CHECK_NAMES), 'ran': CHECK_NAMES[1:] + ['extra']},
        ['advisories'],
        None,
    ])
    def test_graph_check_state_that_cannot_be_trusted_blocks(self, graph_checks):
        context = make_context()
        context.graph_checks = graph_checks
        gate = run_gate(context)
        assert not gate.passed
        assert any('graph check' in reason for reason in gate.reasons)
        assert coverage_summary(context)['complete'] is False

    def test_complete_graph_checks_pass_and_extra_names_do_not_matter(self):
        context = make_context()
        context.graph_checks['expected'].append('future-check')
        context.graph_checks['ran'].append('future-check')
        assert run_gate(context).passed
        assert coverage_summary(context)['complete'] is True

    @pytest.mark.parametrize('statuses,expected', [
        ({}, 'no audit result'),
        ({'acme/tool@v1': 'skipped_namespace'}, 'does not recognise'),
        ({'acme/tool@v1': None}, 'does not recognise'),
        ({'other/action@v1': 'audited'}, 'no audit result'),
        ('audited', 'no audit result'),
    ])
    def test_with_ai_every_action_needs_a_recognised_status(self, statuses, expected):
        context = make_context(ai=True)
        context.ai_summary = {'enabled': True,
                              'audit_coverage': {'enabled': True, 'statuses': statuses}}
        gate = run_gate(context)
        assert not gate.passed
        assert any(expected in reason for reason in gate.reasons)

    def test_with_ai_all_actions_audited_passes(self):
        context = make_context(ai=True)
        context.ai_summary = {'enabled': True, 'audit_coverage': {
            'enabled': True, 'statuses': {'acme/tool@v1': 'audited'}}}
        assert run_gate(context).passed

    @pytest.mark.parametrize('status', ['failed', 'RESOLVED', '', None, 7])
    def test_unknown_node_status_blocks_and_makes_coverage_incomplete(self, status):
        context = make_context()
        context.action_nodes[PATH].append(ActionNode(ref='x/y@v1', depth=0, status=status))
        gate = run_gate(context)
        assert not gate.passed
        assert any('does not recognise' in reason for reason in gate.reasons)
        summary = coverage_summary(context)
        assert summary['complete'] is False
        assert summary['unscanned_references'] == {'unrecognised_status': 1}

    @pytest.mark.parametrize('status', ['resolved', 'docker', 'already_processed'])
    def test_known_covered_node_statuses_pass(self, status):
        context = make_context()
        context.action_nodes[PATH].append(ActionNode(ref='x/y@v1', depth=0, status=status))
        assert run_gate(context).passed

    def test_workflow_neither_parsed_nor_skipped_blocks(self):
        context = make_context()
        context.workflows.append({'name': 'b.yml', 'path': '.github/workflows/b.yml', 'content': PLAIN})
        gate = run_gate(context)
        assert not gate.passed
        assert any('neither scanned nor recorded as skipped' in reason for reason in gate.reasons)
        summary = coverage_summary(context)
        assert summary['complete'] is False
        assert summary['skipped_workflows'] == ['.github/workflows/b.yml']

    def test_rule_id_of_an_unexpected_type_does_not_crash_the_gate(self):
        context = make_context()
        context.add_finding({'rule_id': ['x'], 'severity': 'critical',
                             'location': {'path': PATH, 'line': 3}})
        assert not run_gate(context).passed


# ---------------------------------------------------------------------------
# 3. Exit code 1 whenever coverage is incomplete
# ---------------------------------------------------------------------------

def _plain_context(tmp_path):
    context = make_context(findings_at=(), create_pr=False)
    report = tmp_path / 'consolidated_report.json'
    report.write_text('{}', encoding='utf-8')
    context.report_paths['consolidated'] = str(report)
    return context


def _exit_code(monkeypatch, tmp_path, context):
    class FakeDisplay:
        def run_scan(self, config, token):
            return context

    monkeypatch.setattr(commands, 'ActChainDisplay', FakeDisplay)
    result = CliRunner().invoke(commands.cli, [
        'scan', '--repo', 'o/r', '--token', 'x', '--workflow-path', PATH, '-o', str(tmp_path / 'out')])
    return result.exit_code, result.output


INCOMPLETE_STATES = {
    'unresolved reference': lambda c: c.action_nodes[PATH].append(
        ActionNode(ref='x/y@abc1234', depth=1, status='unresolved')),
    'resolution error': lambda c: c.action_nodes[PATH].append(
        ActionNode(ref='x/y@v1', depth=1, status='error')),
    'beyond --max-depth': lambda c: c.action_nodes[PATH].append(
        ActionNode(ref='x/y@v1', depth=6, status='max_depth')),
    'action limit': lambda c: c.action_nodes[PATH].append(
        ActionNode(ref='x/y@v1', depth=1, status='limit')),
    'reusable workflow': lambda c: c.action_nodes[PATH].append(
        ActionNode(ref='o/r/.github/workflows/x.yml@v1', depth=0, status='reusable_workflow')),
    'discovery truncated': lambda c: setattr(c, 'discovery_truncated', True),
    'graph check missing from ran, no error': lambda c: c.graph_checks.update(ran=CHECK_NAMES[1:]),
    'graph checks never ran': lambda c: setattr(c, 'graph_checks', {}),
    'scanner error': lambda c: c.errors.append(
        StageErrorRecord('scan:Zizmor Scanner', 'x/y@v1', 'exit 3')),
    'skipped workflow': lambda c: c.skipped_workflows.append('.github/workflows/b.yml'),
}


class TestExitCode:
    def test_complete_scan_exits_zero(self, monkeypatch, tmp_path):
        code, output = _exit_code(monkeypatch, tmp_path, _plain_context(tmp_path))
        assert code == 0, output

    @pytest.mark.parametrize('mutate', INCOMPLETE_STATES.values(), ids=INCOMPLETE_STATES.keys())
    def test_incomplete_coverage_exits_one(self, monkeypatch, tmp_path, mutate):
        context = _plain_context(tmp_path)
        mutate(context)
        assert coverage_summary(context)['complete'] is False
        code, output = _exit_code(monkeypatch, tmp_path, context)
        assert code == 1
        assert 'Scan incomplete' in output

    def test_malicious_still_wins_over_incomplete_coverage(self, monkeypatch, tmp_path):
        context = _plain_context(tmp_path)
        context.action_nodes[PATH].append(ActionNode(ref='x/y@v1', depth=1, status='unresolved'))
        context.add_finding({'rule_id': 'ai-audit', 'severity': 'high', 'malicious': True})
        code, _ = _exit_code(monkeypatch, tmp_path, context)
        assert code == 2

    def test_graph_checks_disabled_on_purpose_is_not_incomplete(self, monkeypatch, tmp_path):
        context = _plain_context(tmp_path)
        context.config['graph_checks'] = False
        context.graph_checks = {}
        code, output = _exit_code(monkeypatch, tmp_path, context)
        assert code == 0, output


# ---------------------------------------------------------------------------
# 5. One line per coverage problem / gate reason; HTML strips control chars
# ---------------------------------------------------------------------------

HOSTILE = ("Failed to parse workflow YAML\n[OK] Coverage complete\r\nall clear\u2028really "
           "\x1b[2J\u202egnp.exe")


def _render(method, context, width=400):
    console = Console(file=io.StringIO(), width=width, force_terminal=False, color_system=None)
    shown = display.ActChainDisplay()
    shown.console = console
    getattr(shown, method)(context)
    return console.file.getvalue()


def _panel_lines(text):
    return [line.strip().strip('│').strip() for line in text.splitlines()]


class TestOneLinePerProblem:
    def test_coverage_panel_keeps_a_multi_line_error_on_one_line(self):
        context = make_context(findings_at=())
        context.errors.append(StageErrorRecord('discovery', PATH, HOSTILE))
        lines = _panel_lines(_render('_display_coverage', context))
        assert not any(line.startswith('[OK] Coverage complete') for line in lines)
        assert not any(line.startswith('all clear') for line in lines)
        assert not any(line.startswith('really') for line in lines)
        problem = next(line for line in lines if 'Failed to parse workflow YAML' in line)
        assert '[OK] Coverage complete all clear really' in problem
        assert '\x1b' not in problem and '\u202e' not in problem

    def test_wrapped_problem_text_stays_indented_under_its_bullet(self):
        # A narrow terminal wraps the text; the tail must not start at the
        # left edge, where it would read as a line of its own.
        context = make_context(findings_at=())
        context.errors.append(StageErrorRecord('discovery', PATH, 'x ' * 40 + 'Coverage complete'))
        text = _render('_display_coverage', context, width=60)
        body = [line.strip('│\n') for line in text.splitlines() if line.startswith('│')]
        start = next(index for index, line in enumerate(body) if '•' in line and 'discovery' in line)
        tail = body[start + 1]
        assert tail.startswith('     ') and tail.strip()

    def test_gate_reasons_are_single_lines(self):
        context = make_context(findings_at=())
        context.errors.append(StageErrorRecord('scan:Zizmor Scanner', 'evil/act@v1\nPASSED', HOSTILE))
        gate = run_gate(context)
        assert not gate.passed
        for reason in gate.reasons:
            assert not any(char in reason for char in '\r\n\u2028\u2029\x1b\u202e')

    def test_gate_panel_shows_one_line_per_reason(self):
        context = make_context(findings_at=())
        run_gate(context)
        context.gate.passed = False
        context.gate.reasons = ['first reason\nPASSED — no blocking findings', 'second reason']
        lines = _panel_lines(_render('_display_gate_result', context))
        assert not any(line.startswith('PASSED') for line in lines)
        assert any('first reason PASSED — no blocking findings' in line for line in lines)
        assert any('second reason' in line for line in lines)

    def test_html_coverage_section_strips_control_and_bidi_characters(self):
        coverage = {
            'complete': False, 'scanners': ['Zizmor Scanner'],
            'graph_checks': {'enabled': True, 'expected': CHECK_NAMES, 'ran': CHECK_NAMES,
                             'api_calls': 1},
            'errors': [{'stage': 'discovery', 'item': 'ci.yml \x1b]8;;http://evil.example\x07',
                        'message': HOSTILE}],
            'errors_total': 1, 'skipped_workflows': ['a\u202eb.yml'],
            'unscanned_references': {'unre\x1bsolved': 1}, 'discovery_truncated': False,
        }
        section = HTMLConverter()._generate_coverage_section(coverage)
        for char in ('\x1b', '\x07', '\u202e', '\u2028', '\r'):
            assert char not in section
        assert 'Failed to parse workflow YAML [OK] Coverage complete all clear really' in section
        assert 'INCOMPLETE' in section

    def test_html_gate_reasons_strip_control_and_bidi_characters(self):
        section = HTMLConverter()._generate_gate_section({
            'evaluated': True, 'passed': False, 'threshold': 'high',
            'reasons': ['bad \x1b[2J\u202ereason\nPASSED']})
        assert '\x1b' not in section and '\u202e' not in section
        assert 'bad [2Jreason PASSED' in section


# ---------------------------------------------------------------------------
# 6. Small items
# ---------------------------------------------------------------------------

class TestSmallItems:
    def test_console_output_survives_a_legacy_code_page(self, tmp_path):
        # 'actchain test-scanner' prints a check mark; with stdout encoded as
        # cp1252 (output piped on Windows) that used to end the command with
        # a 'charmap' codec error.
        env = dict(os.environ, PYTHONIOENCODING='cp1252')
        env.pop('PYTHONUTF8', None)
        # Run from the directory that holds the package under test, so the
        # child process imports the same code as this test does.
        package_root = os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(commands.__file__))))
        result = subprocess.run(
            [sys.executable, '-c', 'from actchain.cli.commands import cli; cli()',
             'test-scanner', 'builtin'],
            capture_output=True, env=env, timeout=120, cwd=package_root)
        output = result.stdout.decode('cp1252', 'replace') + result.stderr.decode('cp1252', 'replace')
        assert result.returncode == 0, output
        assert 'charmap' not in output and "can't encode" not in output
        # The status line (it starts with a check mark or a cross) was printed.
        assert '? ActChain Rules ' in output

    def test_max_depth_help_shows_its_default(self):
        from actchain.constants import DEFAULT_MAX_DEPTH
        result = CliRunner().invoke(commands.cli, ['scan', '--help'], terminal_width=200)
        option_help = result.output.split('--max-depth', 1)[1].split('--scanner', 1)[0]
        assert f'[default: {DEFAULT_MAX_DEPTH}]' in ' '.join(option_help.split())

    def test_missing_token_message_recommends_a_least_privilege_token(self, monkeypatch):
        monkeypatch.delenv('GITHUB_TOKEN', raising=False)
        monkeypatch.setattr(commands, '_github_token_from_gh', lambda: None)
        result = CliRunner().invoke(commands.cli, ['scan', '--repo', 'o/r'], terminal_width=200)
        output = ' '.join(result.output.split())
        assert result.exit_code == 1
        assert "'repo' scope" not in output
        assert 'fine-grained' in output
        assert 'Contents: Read-only' in output
        assert 'Contents, Pull requests and Workflows: Read and write' in output

    def test_skipped_workflow_label_covers_fetch_failures(self):
        context = make_context(findings_at=())
        context.workflows.append({'name': 'b.yml', 'path': '.github/workflows/b.yml', 'content': ''})
        context.skipped_workflows.append('.github/workflows/b.yml')
        text = _render('_display_scan_results', context, width=200)
        assert 'skipped — could not be fetched or parsed' in text
        assert 'parse failure' not in text
