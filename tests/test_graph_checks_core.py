# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Foundations of the graph checks: API helper, graph view, pipeline stage."""

import pytest

from actchain.checks import (
    ActionGraph, ApiBudgetExceeded, ApiError, CheckResult, GraphApi, GraphCheck, make_finding
)
from actchain.checks import default_checks
from actchain.constants import GRAPH_CHECKS_SCANNER_NAME
from actchain.pipeline.context import ActionNode, ScanContext
from actchain.pipeline.stages import GraphChecksStage, ScannerStage


class FakeRequester:
    """Stands in for PyGithub's requester: canned responses by path."""

    def __init__(self, responses):
        self.responses = responses
        self.requests = []

    def requestJsonAndCheck(self, verb, url, parameters=None):
        self.requests.append((verb, url, dict(parameters or {})))
        response = self.responses.get(url)
        if callable(response):
            response = response(parameters or {})
        if isinstance(response, Exception):
            raise response
        if response is None:
            error = Exception('not found')
            error.status = 404
            raise error
        return {}, response


class FakeGithub:
    def __init__(self, responses=None):
        self.requester = FakeRequester(responses or {})


class StatusError(Exception):
    def __init__(self, status):
        super().__init__(f'secret response body, status {status}')
        self.status = status


class TestGraphApi:
    def test_returns_json_and_counts_calls(self):
        github = FakeGithub({'/x': {'a': 1}})
        api = GraphApi(github)
        assert api.get_json('/x') == {'a': 1}
        assert api.calls == 1

    def test_identical_requests_are_served_from_cache(self):
        github = FakeGithub({'/x': [1]})
        api = GraphApi(github)
        api.get_json('/x', {'p': 1})
        api.get_json('/x', {'p': 1})
        api.get_json('/x', {'p': 2})
        assert api.calls == 2
        assert len(github.requester.requests) == 2

    def test_budget_is_enforced(self):
        github = FakeGithub({'/a': 1, '/b': 2, '/c': 3})
        api = GraphApi(github, max_calls=2)
        api.get_json('/a')
        api.get_json('/b')
        with pytest.raises(ApiBudgetExceeded, match='limit of 2'):
            api.get_json('/c')
        # Cached answers stay available after the budget is used up.
        assert api.get_json('/a') == 1

    def test_error_message_never_includes_the_response_body(self):
        api = GraphApi(FakeGithub({'/x': StatusError(500)}))
        with pytest.raises(ApiError) as excinfo:
            api.get_json('/x')
        assert excinfo.value.status == 500
        assert 'secret response body' not in str(excinfo.value)
        assert '500' in str(excinfo.value)

    def test_404_is_an_error_unless_allowed(self):
        api = GraphApi(FakeGithub({}))
        with pytest.raises(ApiError):
            api.get_json('/missing')
        assert api.get_json('/missing2', allow_404=True) is None

    def test_control_characters_in_path_are_not_echoed(self):
        api = GraphApi(FakeGithub({}))
        with pytest.raises(ApiError) as excinfo:
            api.get_json('/repos/a\x1b[31m/b')
        assert '\x1b' not in str(excinfo.value)

    def test_pagination_collects_until_a_short_page(self):
        def pages(params):
            return list(range(100)) if params['page'] < 3 else [1, 2, 3]

        api = GraphApi(FakeGithub({'/list': pages}))
        items, complete = api.get_paginated('/list', max_pages=5)
        assert len(items) == 203
        assert complete is True
        assert api.calls == 3

    def test_pagination_reports_when_it_stopped_early(self):
        api = GraphApi(FakeGithub({'/list': lambda params: list(range(100))}))
        items, complete = api.get_paginated('/list', max_pages=2)
        assert len(items) == 200
        assert complete is False

    def test_pagination_follows_the_link_header_cursor(self):
        # Some endpoints (/advisories) ignore page numbers and paginate by
        # cursor; the Link header's next URL carries the parameters to use.
        class CursorRequester:
            def __init__(self):
                self.requests = []

            def requestJsonAndCheck(self, verb, url, parameters=None):
                params = dict(parameters or {})
                self.requests.append(params)
                if 'after' not in params:
                    link = ('<https://api.github.com/advisories?ecosystem=actions&per_page=100'
                            '&after=CURSOR1>; rel="next", <https://x/>; rel="prev"')
                    return {'link': link, 'date': 'now'}, list(range(100))
                assert params['after'] == 'CURSOR1' and params['ecosystem'] == 'actions'
                return {'date': 'now'}, [100, 101]

        github = FakeGithub()
        github.requester = CursorRequester()
        items, complete = GraphApi(github).get_paginated('/advisories', {'ecosystem': 'actions'})
        assert len(items) == 102
        assert complete is True
        assert len(github.requester.requests) == 2

    def test_full_page_without_link_header_is_not_believed_unconfirmed(self):
        # A real response (it has headers) that is exactly full and has no
        # Link header may be the last page or may have lost the header. An
        # endpoint that never sends one cannot confirm it: not complete.
        class OnePage:
            requests = []

            def requestJsonAndCheck(self, verb, url, parameters=None):
                OnePage.requests.append(dict(parameters))
                return {'date': 'now'}, list(range(int(parameters['per_page'])))

        github = FakeGithub()
        github.requester = OnePage()
        items, complete = GraphApi(github).get_paginated('/list')
        assert (len(items), complete) == (100, False)
        assert OnePage.requests == [{'per_page': 100, 'page': 1}, {'per_page': 50, 'page': 1}]

    def test_link_header_cannot_redirect_the_client(self):
        # Only the query parameters of the next link are used; the request
        # always goes to the same API path.
        class Hostile:
            def __init__(self):
                self.urls = []

            def requestJsonAndCheck(self, verb, url, parameters=None):
                self.urls.append(url)
                if len(self.urls) == 1:
                    return {'link': '<https://evil.example/steal?page=2>; rel="next"'}, [1]
                return {'date': 'now'}, [2]

        github = FakeGithub()
        github.requester = Hostile()
        GraphApi(github).get_paginated('/repos/a/b/tags')
        assert github.requester.urls == ['/repos/a/b/tags', '/repos/a/b/tags']

    def test_cursor_pagination_stops_at_max_pages(self):
        class Endless:
            def requestJsonAndCheck(self, verb, url, parameters=None):
                cursor = int((parameters or {}).get('after', 0)) + 1
                return {'link': f'<https://api.github.com/x?after={cursor}>; rel="next"'}, [cursor]

        github = FakeGithub()
        github.requester = Endless()
        api = GraphApi(github)
        items, complete = api.get_paginated('/x', max_pages=4)
        assert (len(items), complete, api.calls) == (4, False, 4)

    def test_pagination_rejects_non_list_pages(self):
        api = GraphApi(FakeGithub({'/list': {'message': 'nope'}}))
        with pytest.raises(ApiError, match='unexpected response shape'):
            api.get_paginated('/list')


def make_context():
    context = ScanContext(config={})
    wf = '.github/workflows/ci.yml'
    context.workflow_step_refs = {wf: ['top/action@v1', 'actions/checkout@v4']}
    context.action_nodes = {wf: [
        ActionNode(ref='top/action@v1', depth=0, status='resolved', children=[
            ActionNode(ref='nested/tool@main', depth=1, status='resolved', children=[
                ActionNode(ref='docker://alpine:3', depth=2, status='docker'),
            ]),
            ActionNode(ref='gone/missing@v9', depth=1, status='unresolved'),
        ]),
        ActionNode(ref='actions/checkout@v4', depth=0, status='resolved'),
    ]}
    context.actions = {
        'top/action@v1': {'type': 'composite', 'raw_content': 'name: top\n', 'content': {},
                          'commit_sha': 'a' * 40,
                          'repo_meta': {'full_name': 'top/action', 'archived': False}},
        'nested/tool@main': {'type': 'composite', 'raw_content': 'name: nested\n',
                             'content': {}, 'commit_sha': 'b' * 40},
        'actions/checkout@v4': {'type': 'javascript', 'raw_content': 'name: co\n',
                                'content': {}, 'commit_sha': None},
        'not a valid ref': {'type': 'unknown'},
    }
    context.action_depths = {'top/action@v1': 0, 'nested/tool@main': 1, 'actions/checkout@v4': 0}
    return context


class TestActionGraph:
    def test_actions_carry_children_workflows_and_metadata(self):
        graph = ActionGraph.from_context(make_context())
        assert set(graph.actions) == {'top/action@v1', 'nested/tool@main', 'actions/checkout@v4'}

        top = graph.actions['top/action@v1']
        assert top.parsed.repo_full_name == 'top/action'
        assert top.commit_sha == 'a' * 40
        assert top.depth == 0
        # Children are listed as written, resolved or not.
        assert set(top.children) == {'nested/tool@main', 'gone/missing@v9'}
        assert top.workflows == ('.github/workflows/ci.yml',)
        assert top.repo_meta == {'full_name': 'top/action', 'archived': False}

        nested = graph.actions['nested/tool@main']
        assert nested.children == ('docker://alpine:3',)
        assert nested.workflows == ()
        assert nested.depth == 1

    def test_unresolved_commit_is_an_empty_string(self):
        graph = ActionGraph.from_context(make_context())
        assert graph.actions['actions/checkout@v4'].commit_sha == ''

    def test_location_points_at_the_using_workflow_or_the_action(self):
        graph = ActionGraph.from_context(make_context())
        assert graph.actions['top/action@v1'].location['path'] == '.github/workflows/ci.yml'
        assert graph.actions['nested/tool@main'].location['path'] == 'action_nested/tool@main'


class TestMakeFinding:
    def test_shape_and_sanitizing(self):
        action = ActionGraph.from_context(make_context()).actions['nested/tool@main']
        finding = make_finding('actchain-x', 'Title\x1b[31m', 'high', 'desc ' + 'd' * 5000,
                               'do this', action, malicious=True)
        assert finding['rule_id'] == 'actchain-x'
        assert finding['severity'] == 'high'
        assert '\x1b' not in finding['title']
        assert len(finding['description']) <= 2000
        assert finding['location']['path'] == 'action_nested/tool@main'
        assert finding['action_ref'] == 'nested/tool@main'
        assert finding['malicious'] is True


class _Client:
    def __init__(self):
        self.github = FakeGithub({})


class _FindingCheck(GraphCheck):
    name = 'finder'

    def run(self, graph, api):
        action = graph.actions['top/action@v1']
        return CheckResult(
            findings=[make_finding('actchain-x', 't', 'critical', 'd', 'r', action, malicious=True)],
            errors=[('nested/tool@main', 'could not list tags')])


class _CrashingCheck(GraphCheck):
    name = 'crasher'

    def run(self, graph, api):
        raise RuntimeError('boom')


class TestGraphChecksStage:
    @staticmethod
    def _run(monkeypatch, checks, **config):
        import actchain.checks as checks_module
        monkeypatch.setattr(checks_module, 'default_checks', lambda: checks)
        context = make_context()
        context.config.update(config)
        context.github_client = _Client()
        events = []
        GraphChecksStage().run(context, events.append)
        return context

    def test_findings_and_errors_are_recorded(self, monkeypatch):
        context = self._run(monkeypatch, [_FindingCheck()])
        assert len(context.findings) == 1
        finding = context.findings[0]
        assert finding['source_scanner'] == GRAPH_CHECKS_SCANNER_NAME
        assert finding['finding_id'] == 'f-0001'
        assert context.malicious_findings() == [finding]
        # What a check could not determine is a coverage error ("scan:" stage),
        # and so is a resolved action the graph could not represent at all.
        assert [(e.stage, e.item) for e in context.errors] == [
            ('scan:graph-checks', 'not a valid ref'),
            ('scan:graph-checks', 'finder: nested/tool@main')]
        assert context.graph_checks['ran'] == ['finder']
        assert context.graph_checks['expected'] == ['finder']

    def test_local_actions_are_not_reported_as_unrepresented(self):
        # A local action (./path) has no repository of its own to check.
        context = make_context()
        context.actions['./.github/actions/setup'] = {'type': 'composite'}
        graph = ActionGraph.from_context(context)
        assert graph.unrepresented == ['not a valid ref']

    def test_api_budget_comes_from_the_scan_configuration(self, monkeypatch):
        seen = {}

        class _BudgetCheck(GraphCheck):
            name = 'budget'

            def run(self, graph, api):
                seen['max'] = api._max_calls
                return CheckResult()

        self._run(monkeypatch, [_BudgetCheck()], graph_checks_budget=77)
        assert seen['max'] == 77

    def test_a_crashing_check_is_a_coverage_error_and_others_still_run(self, monkeypatch):
        context = self._run(monkeypatch, [_CrashingCheck(), _FindingCheck()])
        assert any(e.item == 'crasher' and 'boom' in e.message for e in context.errors)
        assert len(context.findings) == 1
        assert context.graph_checks['ran'] == ['finder']

    def test_stage_is_named_as_a_scan_stage(self):
        # The policy gate fails closed on errors from "scan:" stages.
        assert GraphChecksStage.name.startswith('scan:')

    def test_stage_can_be_disabled(self):
        assert GraphChecksStage().enabled(ScanContext(config={'graph_checks': False})) is False
        assert GraphChecksStage().enabled(ScanContext(config={})) is True

    def test_default_checks_are_registered(self):
        names = [check.name for check in default_checks()]
        assert len(names) == 4
        assert len(set(names)) == 4


class _Scanner:
    def __init__(self, name):
        self.scanner_name = name


class TestCrossEngineDeduplication:
    @staticmethod
    def _ingest(context, scanner_name, finding):
        stage = ScannerStage(_Scanner(scanner_name), 0)
        stage._ingest_report(context, {'results': {'findings': [finding]}}, item='x')

    @staticmethod
    def _finding(rule_id='actchain-remote-script-exec', line=7, **extra):
        finding = {'rule_id': rule_id, 'severity': 'medium', 'title': 't',
                   'location': {'path': 'action_a/b@v1', 'line': line, 'column': 3}}
        finding.update(extra)
        return finding

    def test_same_rule_at_same_place_from_two_engines_is_one_finding(self):
        context = ScanContext(config={})
        self._ingest(context, 'ActChain Rules', self._finding())
        self._ingest(context, 'OpenGrep Scanner', self._finding())
        assert len(context.findings) == 1
        assert context.findings[0]['source_scanner'] == 'ActChain Rules'
        assert context.findings[0]['also_detected_by'] == ['OpenGrep Scanner']

    def test_different_line_or_rule_stays_separate(self):
        context = ScanContext(config={})
        self._ingest(context, 'ActChain Rules', self._finding())
        self._ingest(context, 'OpenGrep Scanner', self._finding(line=8))
        self._ingest(context, 'OpenGrep Scanner', self._finding(rule_id='actchain-other'))
        assert len(context.findings) == 3

    def test_other_tools_rule_ids_are_never_merged(self):
        # Only ActChain's own rule ids are ours to deduplicate.
        context = ScanContext(config={})
        self._ingest(context, 'Zizmor Scanner', self._finding(rule_id='unpinned-uses'))
        self._ingest(context, 'OpenGrep Scanner', self._finding(rule_id='unpinned-uses'))
        assert len(context.findings) == 2

    def test_same_scanner_reporting_twice_is_not_merged(self):
        context = ScanContext(config={})
        self._ingest(context, 'ActChain Rules', self._finding())
        self._ingest(context, 'ActChain Rules', self._finding())
        assert len(context.findings) == 2

    def test_malicious_flag_survives_the_merge(self):
        context = ScanContext(config={})
        self._ingest(context, 'ActChain Rules', self._finding())
        self._ingest(context, 'OpenGrep Scanner', self._finding(malicious=True))
        assert context.findings[0]['malicious'] is True
