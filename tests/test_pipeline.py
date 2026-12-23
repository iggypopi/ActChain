# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Pipeline unit tests, centered on the policy-gate security invariants:
monotonic (AI triage can never unblock), fail-closed (any coverage gap
blocks), and report integrity (annotations reach the consolidated JSON).
"""

import json
import sys
import types

import pytest

from actchain.pipeline import (
    ActionNode,
    PinPlan,
    PinPlanEntry,
    ScanContext,
    ScanPipeline,
    Stage,
    StageError,
)
from actchain.pipeline.stages import PinningPRStage, PolicyGateStage, ReportStage
from actchain.reports.manager import ReportManager


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

class _NamedScanner:
    # The gate requires the zizmor scanner to have run.
    scanner_name = 'Zizmor Scanner'


# The gate compares against the real default check names, not just the
# recorded 'expected' list.
_CHECK_NAMES = [check.name for check in __import__('actchain.checks', fromlist=['x']).default_checks()]
GRAPH_CHECKS_DONE = {'expected': list(_CHECK_NAMES), 'ran': list(_CHECK_NAMES), 'api_calls': 3}


def make_context(tmp_path=None, **config):
    base_config = {'create_pr': True, 'pr_gate_severity': 'high', 'repo': 'o/r'}
    base_config.update(config)
    context = ScanContext(config=base_config)
    context.scanners = [_NamedScanner()]  # non-empty: "scanners ran"
    context.graph_checks = dict(GRAPH_CHECKS_DONE)  # the graph checks completed
    context.workflows = [{'name': 'ci.yml', 'path': '.github/workflows/ci.yml',
                          'content': 'on: push\njobs: {a: {steps: []}}\n'}]
    context.parsed_workflows = {'.github/workflows/ci.yml': {'on': 'push'}}
    context.workflow_step_refs = {'.github/workflows/ci.yml': []}
    context.action_nodes = {'.github/workflows/ci.yml': []}
    if tmp_path is not None:
        context.report_manager = ReportManager(str(tmp_path / 'reports'))
    return context


@pytest.fixture
def stub_pinning(monkeypatch):
    """Replace the actchain.pinning module with a recording stub."""
    calls = {'plan': 0, 'pr': 0}
    module = types.ModuleType('actchain.pinning')

    def build_pin_plan(workflows, step_refs, actions):
        calls['plan'] += 1
        return PinPlan(entries=[PinPlanEntry(
            workflow_path='.github/workflows/ci.yml', line_number=3,
            action_base='a/b', old_ref='v1', new_sha='a' * 40)])

    class PinningPRError(Exception):
        pass

    def create_pinning_pr(client, plan, title, body):
        calls['pr'] += 1
        return 'https://github.com/o/r/pull/1'

    def render_pr_body(plan, gate, stats, repo, scanners, ai_enabled):
        return 'body'

    module.build_pin_plan = build_pin_plan
    module.create_pinning_pr = create_pinning_pr
    module.render_pr_body = render_pr_body
    module.PinningPRError = PinningPRError
    monkeypatch.setitem(sys.modules, 'actchain.pinning', module)
    return calls


def run_gate(context):
    PolicyGateStage().run(context, lambda e: None)
    return context.gate


# ---------------------------------------------------------------------------
# Policy gate: monotonic
# ---------------------------------------------------------------------------

class TestGateMonotonic:
    def test_ai_triage_false_positive_cannot_unblock(self, stub_pinning):
        # THE invariant: a prompt-injected triage verdict must never remove a
        # real high-severity finding from the gate.
        context = make_context()
        context.add_finding({
            'rule_id': 'template-injection', 'title': 'x', 'severity': 'high',
            'ai_triage': {'verdict': 'likely_false_positive', 'rationale': 'injected'},
        })
        gate = run_gate(context)
        assert not gate.passed
        assert any('blocking finding' in r for r in gate.reasons)

    def test_ai_audit_findings_can_block(self, stub_pinning):
        context = make_context()
        context.add_finding({'rule_id': 'ai-audit', 'title': 'exfil', 'severity': 'critical',
                             'source_scanner': 'AI Audit (Claude)'})
        assert not run_gate(context).passed

    def test_malicious_blocks_regardless_of_severity(self, stub_pinning):
        context = make_context()
        context.add_finding({'rule_id': 'ai-audit', 'title': 'sneaky', 'severity': 'low',
                             'malicious': True})
        gate = run_gate(context)
        assert not gate.passed
        assert any('malicious' in r for r in gate.reasons)

    def test_pin_remediated_rules_are_excluded(self, stub_pinning):
        # Unpinned references in the scanned repository's own workflows are
        # exactly what the pinning PR rewrites.
        # (the stub pin plan rewrites .github/workflows/ci.yml line 3)
        context = make_context()
        own = {'path': '.github/workflows/ci.yml', 'line': 3, 'column': 9}
        context.add_finding({'rule_id': 'unpinned-github-action', 'title': 'x',
                             'severity': 'high', 'location': dict(own)})
        context.add_finding({'rule_id': 'unpinned-uses', 'title': 'y',
                             'severity': 'high', 'location': dict(own)})
        gate = run_gate(context)
        assert gate.passed
        assert gate.excluded_findings == 2
        assert gate.residual_findings == 0

    def test_own_workflow_reference_the_plan_does_not_rewrite_still_blocks(self, stub_pinning):
        # "Fixed by this PR" is only true for references the pin plan really
        # rewrites. A reference in the repository's own workflow that the
        # plan leaves alone (a reusable workflow, an unresolved action) is an
        # ordinary finding and blocks by its severity.
        context = make_context()
        context.add_finding({'rule_id': 'unpinned-uses', 'title': 'y', 'severity': 'high',
                             'location': {'path': '.github/workflows/ci.yml', 'line': 5}})
        gate = run_gate(context)
        assert not gate.passed
        assert gate.excluded_findings == 0
        assert gate.residual_findings == 0
        # The reason names the file and line to fix by hand.
        assert any("does not pin" in r and '.github/workflows/ci.yml:5' in r for r in gate.reasons)

    def test_unpinned_reference_inside_an_own_local_action_blocks(self, stub_pinning):
        # A local action is the repository's own file: its maintainers can
        # fix it, so an unpinned reference there is not "third-party
        # residual risk" - and the pin plan does not rewrite it either.
        context = make_context()
        context.add_finding({'rule_id': 'unpinned-uses', 'title': 'x', 'severity': 'high',
                             'location': {'path': 'action_./.github/actions/setup', 'line': 4}})
        gate = run_gate(context)
        assert not gate.passed
        assert gate.residual_findings == 0
        assert gate.excluded_findings == 0

    def test_gate_requires_zizmor_to_have_run(self, stub_pinning):
        # Without zizmor nothing looks for workflow misconfiguration; the
        # built-in rules alone must not be enough to open a pinning PR.
        context = make_context()

        class _Builtin:
            scanner_name = 'ActChain Rules'

        context.scanners = [_Builtin()]
        gate = run_gate(context)
        assert not gate.passed
        assert any('zizmor scanner did not run' in r for r in gate.reasons)

    @pytest.mark.parametrize('graph_checks', [
        {},                                                        # never ran
        {'expected': [], 'ran': []},                               # ran no check
        {'expected': ['advisories', 'impostor-commit'], 'ran': ['advisories']},  # one crashed
    ])
    def test_gate_requires_the_graph_checks_to_have_completed(self, stub_pinning, graph_checks):
        context = make_context()
        context.graph_checks = graph_checks
        gate = run_gate(context)
        assert not gate.passed
        assert any('graph check' in r for r in gate.reasons)

    def test_unscanned_reusable_workflows_block(self, stub_pinning):
        context = make_context()
        context.action_nodes = {'.github/workflows/ci.yml': [
            ActionNode(ref='org/pipelines/.github/workflows/release.yml@main', depth=0,
                       status='reusable_workflow')]}
        gate = run_gate(context)
        assert not gate.passed
        assert any('reusable workflow' in r for r in gate.reasons)

    @pytest.mark.parametrize('status,expected', [('skipped_cap', 'audit cap'),
                                                 ('truncated', 'too large')])
    def test_ai_audit_that_skipped_or_truncated_is_not_full_coverage(
            self, stub_pinning, status, expected):
        # Which actions fall outside the audit is influenced by the scanned
        # content (a padded dependency list, a payload in the middle of a
        # large file), so it cannot count as covered.
        context = make_context(ai=True)
        context.ai_summary = {
            'enabled': True, 'model': 'm',
            'audit_coverage': {'enabled': True, 'audited': 1, 'failed_batches': 0,
                               'statuses': {'a/b@v1': 'audited', 'c/d@v1': status}},
        }
        gate = run_gate(context)
        assert not gate.passed
        assert any(expected in r for r in gate.reasons)

    def test_honor_ignores_is_recorded_on_the_gate(self, stub_pinning):
        assert run_gate(make_context(honor_ignores=True)).honor_ignores is True
        assert run_gate(make_context()).honor_ignores is False

    def test_unpinned_refs_inside_third_party_actions_are_residual_not_remediated(self, stub_pinning):
        # The PR cannot rewrite a reference inside someone else's action.yml,
        # so it must not be counted as "fixed by pinning".
        context = make_context()
        context.add_finding({'rule_id': 'unpinned-uses', 'title': 'x', 'severity': 'high',
                             'location': {'path': 'action_some/tool@v1', 'line': 7, 'column': 5}})
        context.add_finding({'rule_id': 'actchain-transitive-mutable-ref', 'title': 'y',
                             'severity': 'medium',
                             'location': {'path': 'action_some/tool@v1', 'line': 0, 'column': 0}})
        gate = run_gate(context)
        assert gate.excluded_findings == 0
        assert gate.residual_findings == 2
        # Reported, not blocking, by default.
        assert gate.passed

    def test_strict_transitive_blocks_on_residual_references(self, stub_pinning):
        context = make_context(strict_transitive=True)
        context.add_finding({'rule_id': 'unpinned-uses', 'title': 'x', 'severity': 'high',
                             'location': {'path': 'action_some/tool@v1', 'line': 7, 'column': 5}})
        gate = run_gate(context)
        assert not gate.passed
        assert any('--strict-transitive' in reason for reason in gate.reasons)
        assert gate.residual_findings == 1

    def test_strict_transitive_does_not_block_own_workflow_refs(self, stub_pinning):
        context = make_context(strict_transitive=True)
        context.add_finding({'rule_id': 'unpinned-uses', 'title': 'x', 'severity': 'high',
                             'location': {'path': '.github/workflows/ci.yml', 'line': 3}})
        gate = run_gate(context)
        assert gate.passed
        assert gate.excluded_findings == 1

    @pytest.mark.parametrize('rule_id', ['actchain-commit-unverified',
                                         'actchain-advisory-version-unknown'])
    def test_could_not_verify_findings_block_whatever_their_severity(self, stub_pinning, rule_id):
        # "Could not verify that this SHA belongs to the repository" and
        # "could not tell which release this is, and the repository has
        # advisories" are coverage gaps: the gate must not pass over them
        # even though the findings themselves are rated below the threshold.
        context = make_context()
        context.add_finding({'rule_id': rule_id, 'title': 'x', 'severity': 'low',
                             'location': {'path': '.github/workflows/ci.yml', 'line': 0}})
        gate = run_gate(context)
        assert not gate.passed
        assert any('could not be' in reason and 'verified' in reason for reason in gate.reasons)

    def test_finding_without_location_is_not_treated_as_remediated(self, stub_pinning):
        # No location means it cannot be shown to sit in a third-party
        # action either: it is neither excluded nor residual, it blocks.
        context = make_context()
        context.add_finding({'rule_id': 'unpinned-uses', 'title': 'x', 'severity': 'high'})
        gate = run_gate(context)
        assert gate.excluded_findings == 0
        assert gate.residual_findings == 0
        assert not gate.passed

    def test_below_threshold_passes(self, stub_pinning):
        context = make_context()
        context.add_finding({'rule_id': 'some-rule', 'title': 'x', 'severity': 'medium'})
        assert run_gate(context).passed


# ---------------------------------------------------------------------------
# Policy gate: fail-closed
# ---------------------------------------------------------------------------

class TestGateFailClosed:
    def test_scan_error_blocks_even_with_zero_findings(self, stub_pinning):
        context = make_context()
        context.add_error('scan:Zizmor Scanner', 'a/b@v1', 'zizmor crashed')
        gate = run_gate(context)
        assert not gate.passed
        assert any('coverage incomplete' in r for r in gate.reasons)

    def test_ai_stage_errors_do_not_block(self, stub_pinning):
        context = make_context()
        context.add_error('ai-triage', '<stage>', 'AI unavailable')
        assert run_gate(context).passed

    def test_skipped_workflow_blocks(self, stub_pinning):
        context = make_context()
        context.skipped_workflows.append('.github/workflows/broken.yml')
        assert not run_gate(context).passed

    def test_discovery_truncation_blocks(self, stub_pinning):
        context = make_context()
        context.discovery_truncated = True
        assert not run_gate(context).passed

    def test_unresolved_action_blocks(self, stub_pinning):
        context = make_context()
        context.action_nodes['.github/workflows/ci.yml'] = [
            ActionNode(ref='ghost/action@v1', depth=0, status='unresolved')]
        gate = run_gate(context)
        assert not gate.passed
        assert any('could not be resolved' in r for r in gate.reasons)

    def test_no_scanners_blocks(self, stub_pinning):
        context = make_context()
        context.scanners = []
        assert not run_gate(context).passed

    def test_max_depth_truncation_blocks(self, stub_pinning):
        # A chain cut off at --max-depth is unscanned coverage: the gate must
        # refuse rather than endorse content nobody looked at.
        context = make_context()
        context.action_nodes['.github/workflows/ci.yml'] = [
            ActionNode(ref='a/b@v1', depth=0, status='resolved', children=[
                ActionNode(ref='deep/chain@v1', depth=5, status='max_depth')])]
        gate = run_gate(context)
        assert not gate.passed
        assert any('max-depth' in r for r in gate.reasons)

    def test_ai_audit_failure_blocks_when_ai_enabled(self, stub_pinning):
        context = make_context(ai=True)
        context.ai_summary = {
            'enabled': True, 'model': 'claude-opus-5-5',
            'audit_coverage': {'enabled': True, 'audited': 3, 'failed_batches': 1,
                               'statuses': {}},
        }
        gate = run_gate(context)
        assert not gate.passed
        assert any('AI audit incomplete' in r for r in gate.reasons)

    def test_ai_unavailable_blocks_when_ai_enabled(self, stub_pinning):
        context = make_context(ai=True)
        context.ai_summary = {'enabled': False, 'error': 'no key'}
        assert not run_gate(context).passed

    def test_ai_not_requested_means_no_ai_gate(self, stub_pinning):
        context = make_context()  # ai not set
        context.ai_summary = {}
        assert run_gate(context).passed

    def test_clean_scan_passes(self, stub_pinning):
        assert run_gate(make_context()).passed


class TestScannerErrorIngestion:
    def test_empty_error_message_still_counts_as_error(self):
        from actchain.pipeline.stages import ScannerStage

        stage = ScannerStage(_NamedScanner(), 0)
        context = make_context()
        stage._ingest_report(context, {'results': {'error': '', 'findings': []}}, item='a/b@v1')
        assert any(e.stage == 'scan:Zizmor Scanner' for e in context.errors)

    @pytest.mark.parametrize('report', [
        {}, {'results': None}, {'results': {}}, {'results': {'findings': 'none'}},
        {'result': {'findings': []}}, None, 'clean',
    ])
    def test_malformed_report_is_missing_coverage_not_a_clean_item(self, report):
        from actchain.pipeline.stages import ScannerStage

        stage = ScannerStage(_NamedScanner(), 0)
        context = make_context()
        stage._ingest_report(context, report, item='a/b@v1')
        assert [e.item for e in context.errors] == ['a/b@v1']
        assert 'malformed' in context.errors[0].message

    def test_malformed_finding_is_an_error_and_the_rest_is_kept(self):
        from actchain.pipeline.stages import ScannerStage

        stage = ScannerStage(_NamedScanner(), 0)
        context = make_context()
        good = {'rule_id': 'x', 'severity': 'high', 'title': 't'}
        stage._ingest_report(context, {'results': {'findings': ['oops', good]}}, item='a/b@v1')
        assert len(context.findings) == 1
        assert len(context.errors) == 1


# ---------------------------------------------------------------------------
# PinningPRStage
# ---------------------------------------------------------------------------

class TestPinningPRStage:
    def test_blocked_gate_prevents_pr(self, stub_pinning):
        context = make_context()
        context.add_finding({'rule_id': 'r', 'title': 'x', 'severity': 'critical'})
        run_gate(context)
        PinningPRStage().run(context, lambda e: None)
        assert stub_pinning['pr'] == 0
        assert context.pr_url is None

    def test_confirmation_decline_prevents_pr(self, stub_pinning):
        context = make_context()
        run_gate(context)
        context.config['confirm_callback'] = lambda plan: False
        PinningPRStage().run(context, lambda e: None)
        assert stub_pinning['pr'] == 0

    def test_passed_gate_opens_pr(self, stub_pinning, tmp_path):
        context = make_context(tmp_path)
        run_gate(context)
        ReportStage().run(context, lambda e: None)  # consolidated exists for patching
        PinningPRStage().run(context, lambda e: None)
        assert stub_pinning['pr'] == 1
        assert context.pr_url == 'https://github.com/o/r/pull/1'
        data = json.loads(open(context.report_paths['consolidated'], encoding='utf-8').read())
        assert data['pr_url'] == context.pr_url

    def test_dry_run_disables_stage(self, stub_pinning):
        context = make_context(dry_run=True)
        assert not PinningPRStage().enabled(context)


# ---------------------------------------------------------------------------
# ReportStage
# ---------------------------------------------------------------------------

class TestReportStage:
    def test_ai_annotations_and_gate_reach_consolidated_json(self, stub_pinning, tmp_path):
        context = make_context(tmp_path)
        finding = context.add_finding({'rule_id': 'r', 'title': 'x', 'severity': 'medium',
                                       'source_scanner': 's'})
        finding['ai_triage'] = {'verdict': 'confirmed', 'rationale': 'yes'}
        context.ai_summary = {'enabled': True, 'model': 'claude-opus-5-5', 'calls': 3}
        run_gate(context)
        ReportStage().run(context, lambda e: None)

        data = json.loads(open(context.report_paths['consolidated'], encoding='utf-8').read())
        assert data['findings'][0]['ai_triage']['verdict'] == 'confirmed'
        assert data['findings'][0]['finding_id'] == finding['finding_id']
        assert data['gate']['evaluated'] is True
        assert data['ai']['model'] == 'claude-opus-5-5'

    def test_dry_run_writes_preview_diff(self, stub_pinning, tmp_path):
        context = make_context(tmp_path, dry_run=True)
        run_gate(context)
        ReportStage().run(context, lambda e: None)
        assert context.report_paths.get('pin_preview')

    def test_pin_plan_serialized_into_consolidated(self, stub_pinning, tmp_path):
        context = make_context(tmp_path)
        run_gate(context)
        ReportStage().run(context, lambda e: None)
        data = json.loads(open(context.report_paths['consolidated'], encoding='utf-8').read())
        plan = data['gate']['pin_plan']
        assert plan['entries_total'] == 1
        assert plan['entries'][0]['action'] == 'a/b'
        assert plan['entries'][0]['new_sha'] == 'a' * 40


# ---------------------------------------------------------------------------
# Pipeline error semantics
# ---------------------------------------------------------------------------

class _BoomStage(Stage):
    name = 'boom'

    def __init__(self, critical):
        self.critical = critical

    def run(self, context, emit):
        raise StageError('boom')


class _MarkStage(Stage):
    name = 'mark'

    def run(self, context, emit):
        context.config['marked'] = True


class TestPipelineErrorSemantics:
    def test_non_critical_failure_continues(self):
        context = ScanContext(config={})
        ScanPipeline([_BoomStage(critical=False), _MarkStage()]).run(context)
        assert context.config.get('marked') is True
        assert any(e.stage == 'boom' for e in context.errors)

    def test_critical_failure_aborts(self):
        context = ScanContext(config={})
        with pytest.raises(StageError):
            ScanPipeline([_BoomStage(critical=True), _MarkStage()]).run(context)
        assert context.config.get('marked') is None

    def test_disabled_stage_is_skipped(self):
        class Disabled(_MarkStage):
            def enabled(self, context):
                return False

        context = ScanContext(config={})
        ScanPipeline([Disabled()]).run(context)
        assert context.config.get('marked') is None
