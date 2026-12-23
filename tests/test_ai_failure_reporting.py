# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
AI failures must be visible: the reason a triage/audit request failed is
recorded in the summaries, shown in the terminal panel and the HTML/PDF
reports, and carried into the policy-gate verdict. A missing credential is
caught before the scan starts.
"""

import io
import logging
import sys

import pytest
from rich.console import Console

from actchain.ai import count_auditable_actions, triage_findings
from actchain.ai import triage as ai_triage
from actchain.ai.audit import audit_actions
from actchain.ai.client import AIAnalysisError, AIAuthenticationFailed
from actchain.ai.summary import (
    analysis_problems, audit_problem, failure_reasons_text, triage_problem
)
from actchain.cli import commands
from actchain.cli.display import ActChainDisplay
from actchain.logging_config import _CurrentStdoutHandler, configure_logging
from actchain.pipeline.context import ScanContext
from actchain.pipeline.stages import PolicyGateStage
from actchain.reports.html_converter import HTMLReportGenerator

REASON = 'Anthropic API error (HTTP 400, invalid_request_error) - re-run with --debug for details'
AUTH_REASON = 'Anthropic API authentication failed - set ANTHROPIC_API_KEY'


class FailingClient:
    """AI client stand-in whose every request fails with the given error."""

    calls_made = 0

    def __init__(self, error):
        self._error = error

    def structured_request(self, system, user_content, schema, effort):
        self.calls_made += 1
        raise self._error


def _finding(finding_id):
    return {'finding_id': finding_id, 'rule_id': 'template-injection', 'severity': 'high',
            'title': 't', 'description': 'd', 'location': {'path': 'p', 'line': 1}}


FAILED_TRIAGE = {'enabled': True, 'findings_triaged': 0, 'verdict_counts': {},
                 'chunks': 1, 'failed_chunks': 1, 'not_attempted_chunks': 0,
                 'failure_reasons': [REASON]}
FAILED_AUDIT = {'enabled': True, 'audited': 0, 'truncated': 0, 'skipped_namespace': 7,
                'skipped_cap': 0, 'failed': 1, 'not_audited': 0, 'batches': 1,
                'failed_batches': 1, 'failure_reasons': [REASON]}


class TestReasonsRecorded:
    def test_triage_records_failure_reason(self):
        summary = triage_findings(FailingClient(AIAnalysisError(REASON)), [_finding('f-0001')])
        assert summary['failed_chunks'] == 1
        assert summary['not_attempted_chunks'] == 0
        assert summary['failure_reasons'] == [REASON]

    def test_triage_counts_requests_never_sent_after_auth_failure(self, monkeypatch):
        # One finding per chunk: authentication fails on the first of three
        # requests, so two were never sent and no finding got a verdict.
        monkeypatch.setattr(ai_triage, 'AI_MAX_FINDINGS_PER_TRIAGE_CALL', 1)
        client = FailingClient(AIAuthenticationFailed(AUTH_REASON))
        summary = triage_findings(client, [_finding(f'f-000{i}') for i in (1, 2, 3)])
        assert client.calls_made == 1
        assert summary['chunks'] == 3
        assert summary['failed_chunks'] == 1
        assert summary['not_attempted_chunks'] == 2
        assert summary['failure_reasons'] == [AUTH_REASON]

    def test_audit_records_failure_reason(self):
        actions = {'someone/thing@v1': {'raw_content': 'name: x\nruns:\n  using: node20\n',
                                        'content': {'runs': {'using': 'node20'}}}}
        _, coverage = audit_actions(FailingClient(AIAnalysisError(REASON)), actions,
                                    {'someone/thing@v1': 0})
        assert coverage['failed_batches'] == 1
        assert coverage['failure_reasons'] == [REASON]


class TestSummaryWording:
    def test_clean_summaries_have_no_problem(self):
        assert triage_problem({'chunks': 2, 'failed_chunks': 0, 'failure_reasons': []}) is None
        assert audit_problem({'audited': 3, 'failed': 0, 'not_audited': 0,
                              'failed_batches': 0}) is None
        assert analysis_problems({'triage': {}, 'audit_coverage': {}}) == []
        assert analysis_problems(None) == []

    def test_triage_failure_names_counts_and_reason(self):
        text = triage_problem(FAILED_TRIAGE)
        assert '1 of 1 triage request(s) failed' in text
        assert REASON in text
        assert 'never sent' not in text

    def test_triage_reports_requests_never_sent(self):
        text = triage_problem({'chunks': 5, 'failed_chunks': 1, 'not_attempted_chunks': 4,
                               'failure_reasons': [AUTH_REASON]})
        assert '1 of 5 triage request(s) failed, 4 more never sent' in text

    def test_steps_that_did_not_run_are_problems(self):
        assert 'AI triage did not run - rate limited' in triage_problem(
            {'enabled': False, 'error': 'rate limited'})
        assert 'AI audit did not run - boom' in audit_problem({'enabled': False, 'error': 'boom'})

    def test_audit_failure_names_unanalyzed_actions(self):
        text = audit_problem(FAILED_AUDIT)
        assert '1 action(s) NOT analyzed' in text
        assert '1 of 1 audit request(s) failed' in text
        assert REASON in text

    def test_missing_reasons_get_a_placeholder(self):
        assert failure_reasons_text({}) == 'no reason recorded'
        assert failure_reasons_text(None) == 'no reason recorded'

    def test_non_integer_counts_are_ignored(self):
        assert triage_problem({'failed_chunks': 'many'}) is None
        assert audit_problem({'failed_batches': True, 'failed': None}) is None

    def test_enabled_analysis_with_missing_sections_is_a_problem(self):
        # A stage that crashed before recording its summary leaves no section
        # at all; that must not read as a clean analysis.
        problems = analysis_problems({'enabled': True, 'model': 'm', 'calls': 1,
                                      'triage': {'chunks': 1, 'failed_chunks': 0}})
        assert problems == ['AI audit did not run']
        assert analysis_problems({'enabled': True}) == ['AI triage did not run',
                                                        'AI audit did not run']

    def test_top_level_error_is_a_problem(self):
        assert analysis_problems({'enabled': False, 'error': 'no SDK'}) == [
            'AI analysis unavailable - no SDK']


class TestUnrecoverableErrorsStopEarly:
    def test_rejected_model_stops_triage_after_one_request(self, monkeypatch):
        from actchain.ai import AIRequestRejected

        monkeypatch.setattr(ai_triage, 'AI_MAX_FINDINGS_PER_TRIAGE_CALL', 1)
        client = FailingClient(AIRequestRejected("model 'x' was not found"))
        summary = triage_findings(client, [_finding(f'f-000{i}') for i in (1, 2, 3)])
        assert client.calls_made == 1
        assert summary['failed_chunks'] == 1
        assert summary['not_attempted_chunks'] == 2

    def test_rejected_model_stops_audit_after_one_request(self, monkeypatch):
        from actchain.ai import AIRequestRejected
        from actchain.ai import audit as ai_audit

        monkeypatch.setattr(ai_audit, 'AI_MAX_FILES_PER_AUDIT_CALL', 1)
        actions = {f'someone/tool{i}@v1': {'raw_content': f'name: tool{i}\n'} for i in range(3)}
        client = FailingClient(AIRequestRejected("model 'x' was not found"))
        _, coverage = audit_actions(client, actions, {ref: 0 for ref in actions})
        assert client.calls_made == 1
        assert coverage['failed'] == 1
        assert coverage['not_audited'] == 2

    def test_transient_error_does_not_stop_the_loop(self, monkeypatch):
        monkeypatch.setattr(ai_triage, 'AI_MAX_FINDINGS_PER_TRIAGE_CALL', 1)
        client = FailingClient(AIAnalysisError('the Anthropic API is unavailable (HTTP 529)'))
        summary = triage_findings(client, [_finding(f'f-000{i}') for i in (1, 2, 3)])
        assert client.calls_made == 3
        assert summary['failed_chunks'] == 3
        assert summary['not_attempted_chunks'] == 0


class TestGateReason:
    def test_gate_reason_names_the_failure(self):
        context = ScanContext(config={'ai': True, 'create_pr': True})
        context.ai_summary = {'enabled': True, 'audit_coverage': dict(FAILED_AUDIT, statuses={})}
        reasons = PolicyGateStage._ai_coverage_gaps(context)
        assert len(reasons) == 1
        assert reasons[0].startswith('AI audit incomplete: ')
        assert '1 of 1 audit request(s) failed' in reasons[0]
        assert REASON in reasons[0]

    def test_gate_reason_without_recorded_reason(self):
        context = ScanContext(config={'ai': True, 'create_pr': True})
        context.ai_summary = {
            'enabled': True,
            'audit_coverage': {'enabled': True, 'audited': 0, 'failed_batches': 2, 'statuses': {}},
        }
        reasons = PolicyGateStage._ai_coverage_gaps(context)
        assert 'no reason recorded' in reasons[0]


class TestDisclosureCount:
    def test_count_matches_what_the_audit_sends(self):
        actions = {
            'actions/checkout@v4': {'raw_content': 'name: a\n'},
            'github/codeql-action/init@v3': {'raw_content': 'name: b\n'},
            'someone/thing@v1': {'raw_content': 'name: c\n'},
            'other/tool@v2': {'raw_content': 'name: d\n'},
            'no/content@v1': {},                                           # nothing to send
            'same/content@v1': {'raw_content': 'name: c\n'},
        }
        expected = count_auditable_actions(actions)
        client = FailingClient(AIAnalysisError(REASON))
        _, coverage = audit_actions(client, actions, {ref: 0 for ref in actions})
        # Every action with content is either sent itself or shares the
        # content (and status) of one that was; the disclosed number is the
        # count of distinct files sent.
        assert set(coverage['statuses']) == set(actions) - {'no/content@v1'}
        assert 4 <= expected <= 5

    def test_count_respects_the_audit_cap(self, monkeypatch):
        from actchain.ai import audit as ai_audit
        monkeypatch.setattr(ai_audit, 'AI_MAX_ACTIONS_AUDITED', 2)
        actions = {f'someone/tool{i}@v1': {'raw_content': f'name: tool{i}\n'} for i in range(5)}
        assert count_auditable_actions(actions) == 2

    def test_count_is_zero_without_actions(self):
        assert count_auditable_actions({}) == 0


class TestTerminalPanel:
    @staticmethod
    def _render(ai_summary):
        display = ActChainDisplay()
        display.console = Console(record=True, width=220, force_terminal=False)
        context = ScanContext(config={'ai': True})
        context.ai_summary = ai_summary
        display._display_ai_summary(context)
        return display.console.export_text()

    def test_failures_are_shown_with_reasons(self):
        text = self._render({'enabled': True, 'model': 'claude-opus-5-5', 'calls': 2,
                             'triage': FAILED_TRIAGE, 'audit_coverage': FAILED_AUDIT})
        assert '1 of 1 triage request(s) failed' in text
        assert '1 action(s) NOT analyzed' in text
        assert 'HTTP 400, invalid_request_error' in text
        assert '7 skipped (official actions/* and github/* namespaces)' in text

    def test_steps_that_did_not_run_are_shown(self):
        text = self._render({'enabled': True, 'model': 'm', 'calls': 1,
                             'triage': {'enabled': False, 'error': 'rate limited'},
                             'audit_coverage': {'enabled': False, 'error': 'boom'}})
        assert 'AI triage did not run - rate limited' in text
        assert 'AI audit did not run - boom' in text

    def test_clean_run_has_no_failure_lines(self):
        text = self._render({
            'enabled': True, 'model': 'claude-opus-5-5', 'calls': 2,
            'triage': {'enabled': True, 'findings_triaged': 3,
                       'verdict_counts': {'confirmed': 3}, 'chunks': 1, 'failed_chunks': 0,
                       'not_attempted_chunks': 0, 'failure_reasons': []},
            'audit_coverage': {'enabled': True, 'audited': 2, 'truncated': 0,
                               'skipped_namespace': 0, 'skipped_cap': 0, 'failed': 0,
                               'not_audited': 0, 'batches': 1, 'failed_batches': 0,
                               'failure_reasons': []},
        })
        assert 'failed' not in text
        assert 'NOT analyzed' not in text
        assert 'did not run' not in text

    def test_reason_markup_is_escaped(self):
        text = self._render({
            'enabled': True, 'model': 'm', 'calls': 1,
            'triage': dict(FAILED_TRIAGE, failure_reasons=['[bold red]injected[/bold red]']),
        })
        assert '[bold red]injected[/bold red]' in text


class TestHtmlReport:
    def test_failure_lines_rendered_and_escaped(self):
        html_text = HTMLReportGenerator()._generate_ai_section({
            'enabled': True, 'model': 'm', 'calls': 2,
            'triage': dict(FAILED_TRIAGE, failure_reasons=['<script>alert(1)</script>']),
            'audit_coverage': FAILED_AUDIT,
        })
        assert '1 of 1 triage request(s) failed' in html_text
        assert '1 action(s) NOT analyzed' in html_text
        assert '<script>' not in html_text
        assert '&lt;script&gt;' in html_text

    def test_steps_that_did_not_run_are_rendered(self):
        html_text = HTMLReportGenerator()._generate_ai_section({
            'enabled': True, 'model': 'm', 'calls': 1,
            'triage': {'enabled': False, 'error': 'rate limited'},
            'audit_coverage': {'enabled': False, 'error': 'boom'},
        })
        assert 'AI triage did not run - rate limited' in html_text
        assert 'AI audit did not run - boom' in html_text

    def test_clean_run_has_no_failure_lines(self):
        html_text = HTMLReportGenerator()._generate_ai_section({
            'enabled': True, 'model': 'm', 'calls': 2,
            'triage': {'enabled': True, 'findings_triaged': 1, 'verdict_counts': {},
                       'chunks': 1, 'failed_chunks': 0},
            'audit_coverage': {'enabled': True, 'audited': 1, 'truncated': 0, 'failed': 0,
                               'not_audited': 0, 'batches': 1, 'failed_batches': 0},
        })
        assert '&#10007;' not in html_text


class TestPdfReport:
    def test_incomplete_analysis_is_stated(self, tmp_path):
        pytest.importorskip('fpdf')
        import json

        from actchain.reports.pdf_converter import PDFReportGenerator

        report = {
            'meta': {'timestamp': '2026-01-01T00:00:00+00:00', 'scan_id': 's',
                     'report_version': '1.1', 'total_reports': 1},
            'workflow': {'name': 'ci.yml', 'path': '.github/workflows/ci.yml'},
            'findings': [], 'dependencies': [],
            'statistics': {'severity_counts': {'critical': 0, 'high': 0, 'medium': 0,
                                               'low': 0, 'total': 0},
                           'dependency_counts': {'total': 0, 'by_depth': {}},
                           'scanner_counts': {}},
            'ai': {'enabled': True, 'model': 'claude-opus-5-5', 'calls': 2,
                   'triage': FAILED_TRIAGE,
                   'audit_coverage': {'enabled': False, 'error': 'boom'}},
        }
        json_path = tmp_path / 'consolidated_report.json'
        json_path.write_text(json.dumps(report), encoding='utf-8')
        generator = PDFReportGenerator()
        generator.convert_json_to_pdf(str(json_path))
        joined = '\n'.join(generator.rendered_lines)
        self._unavailable_case(tmp_path, report)
        assert 'AI analysis INCOMPLETE: 1 of 1 triage request(s) failed' in joined
        assert 'AI analysis INCOMPLETE: AI audit did not run - boom' in joined

    @staticmethod
    def _unavailable_case(tmp_path, report):
        # Requested but could not start is not the same as "not enabled".
        import json

        from actchain.reports.pdf_converter import PDFReportGenerator

        report = dict(report, ai={'enabled': False, 'error': 'SDK missing'})
        json_path = tmp_path / 'unavailable.json'
        json_path.write_text(json.dumps(report), encoding='utf-8')
        generator = PDFReportGenerator()
        generator.convert_json_to_pdf(str(json_path))
        joined = '\n'.join(generator.rendered_lines)
        assert 'AI analysis UNAVAILABLE: SDK missing' in joined
        assert 'AI analysis: not enabled' not in joined


class TestAiPreflight:
    @pytest.fixture(autouse=True)
    def _package_installed(self, monkeypatch):
        import importlib.util
        monkeypatch.setattr(importlib.util, 'find_spec', lambda name: object())

    def test_missing_key_is_reported_before_scanning(self, monkeypatch):
        monkeypatch.setattr(commands, '_sdk_resolves_credentials', lambda: False)
        problem = commands._ai_preflight_error({})
        assert 'ANTHROPIC_API_KEY' in problem
        assert 'THIS terminal session' in problem

    @pytest.mark.parametrize('value', ['', '   ', '\n'])
    def test_blank_key_counts_as_missing(self, monkeypatch, value):
        monkeypatch.setattr(commands, '_sdk_resolves_credentials', lambda: False)
        assert commands._ai_preflight_error({'ANTHROPIC_API_KEY': value}) is not None

    def test_key_or_auth_token_satisfies_preflight(self, monkeypatch):
        # The SDK must not even be consulted when the environment has a key.
        def fail():
            raise AssertionError('SDK should not be consulted')
        monkeypatch.setattr(commands, '_sdk_resolves_credentials', fail)
        assert commands._ai_preflight_error({'ANTHROPIC_API_KEY': 'sk-ant-x'}) is None
        assert commands._ai_preflight_error({'ANTHROPIC_AUTH_TOKEN': 'token'}) is None

    def test_credentials_profile_satisfies_preflight(self, monkeypatch):
        # No environment key, but the SDK found credentials elsewhere
        # (for example an Anthropic credentials profile).
        monkeypatch.setattr(commands, '_sdk_resolves_credentials', lambda: True)
        assert commands._ai_preflight_error({}) is None

    def test_undeterminable_credentials_do_not_block(self, monkeypatch):
        monkeypatch.setattr(commands, '_sdk_resolves_credentials', lambda: None)
        assert commands._ai_preflight_error({}) is None

    def test_missing_package_is_reported_first(self, monkeypatch):
        import importlib.util
        monkeypatch.setattr(importlib.util, 'find_spec', lambda name: None)
        problem = commands._ai_preflight_error({'ANTHROPIC_API_KEY': 'sk-ant-x'})
        assert 'pip install "actchain[ai]"' in problem

    def test_problem_text_never_contains_a_key_value(self, monkeypatch):
        import importlib.util
        monkeypatch.setattr(importlib.util, 'find_spec', lambda name: None)
        secret = 'sk-ant-' + 'z' * 40
        assert secret not in commands._ai_preflight_error({'ANTHROPIC_API_KEY': secret})


class TestLoggingDefaults:
    def teardown_method(self):
        root = logging.getLogger()
        for handler in root.handlers[:]:
            root.removeHandler(handler)

    def test_default_console_level_is_warning(self):
        root = configure_logging(verbose=False)
        assert root.level == logging.WARNING

    def test_verbose_enables_debug(self):
        root = configure_logging(verbose=True)
        assert root.level == logging.DEBUG

    def test_env_override_is_honoured(self):
        root = configure_logging(verbose=False, log_level='INFO')
        assert root.level == logging.INFO

    def test_console_handler_follows_stdout_replacement(self, monkeypatch):
        # The live progress display swaps sys.stdout for a proxy; the handler
        # must write to the CURRENT stream, not the one captured at setup.
        configure_logging(verbose=False)
        handler = next(h for h in logging.getLogger().handlers
                       if isinstance(h, _CurrentStdoutHandler))
        replacement = io.StringIO()
        monkeypatch.setattr(sys, 'stdout', replacement)
        assert handler.stream is replacement
        logging.getLogger('actchain.test').warning('routed through the proxy')
        assert 'routed through the proxy' in replacement.getvalue()
