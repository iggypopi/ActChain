# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Discovery: local actions, reusable workflows and references that cannot be resolved."""

import pytest
import yaml

from actchain.checks import ActionGraph
from actchain.core.action_resolver import ActionResolver
from actchain.core.refs import normalize_local_path, parse_action_ref
from actchain.core.workflow_parser import WorkflowParser
from actchain.pinning import build_pin_plan
from actchain.pipeline.context import ScanContext
from actchain.pipeline.events import null_callback
from actchain.pipeline.stages import DiscoveryStage, PolicyGateStage, ScannerStage, coverage_summary
from actchain.reports.manager import ReportManager
from actchain.scanners import ScannerError

SHA = 'a' * 40
CI = '.github/workflows/ci.yml'

LEAF = "name: leaf\nruns:\n  using: node20\n  main: index.js\n"
LOCAL_SETUP = """name: setup
runs:
  using: composite
  steps:
    - uses: third/party@v1
    - uses: ./.github/actions/inner
    - run: echo "${{ inputs.x }}"
      shell: bash
"""
LOCAL_INNER = "name: inner\nruns:\n  using: composite\n  steps:\n    - uses: deep/dep@v2\n"
REMOTE_COMPOSITE = "name: remote\nruns:\n  using: composite\n  steps:\n    - uses: ./.github/actions/inner\n"


def workflow(*step_uses, jobs=''):
    steps = ''.join(f"      - uses: {ref}\n" for ref in step_uses)
    return ("name: ci\non: push\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - run: echo\n{steps}{jobs}")


class StubClient:
    """Offline client: remote actions by reference, local actions by repository path."""

    def __init__(self, remote=None, local=None):
        self.remote = remote or {}
        self.local = local or {}
        self.reasons = {}
        self.requests = []

    def get_action_content(self, action_ref):
        self.requests.append(action_ref)
        text = self.remote.get(action_ref)
        parsed = parse_action_ref(action_ref)
        if text is None or parsed is None:
            self.reasons[action_ref] = "'x' is not a tag or branch of the repository"
            return None
        content = yaml.safe_load(text)
        return {'ref': action_ref, 'type': content['runs']['using'], 'content': content, 'raw_content': text,
                'commit_sha': SHA, 'repo_full_name': parsed.repo_full_name, 'subpath': parsed.subpath,
                'repo_meta': {'full_name': parsed.repo_full_name}}

    def get_local_action_content(self, action_ref):
        self.requests.append(action_ref)
        path = normalize_local_path(action_ref)
        text = self.local.get(path)
        if text is None:
            self.reasons[action_ref] = f"no readable action.yml or action.yaml at '{path}'"
            return None
        content = yaml.safe_load(text)
        return {'ref': action_ref, 'type': content['runs']['using'], 'content': content, 'raw_content': text,
                'commit_sha': None, 'repo_full_name': 'me/project', 'subpath': path, 'local': True}

    def failure_reason(self, action_ref):
        return self.reasons.get(action_ref, '')


class RecordingScanner:
    scanner_name = 'Recording Scanner'

    def __init__(self):
        self.actions = []

    def scan_workflow(self, content, path):
        return {'results': {'findings': []}}

    def scan_action(self, action_data):
        self.actions.append(action_data)
        return {'results': {'findings': []}}


def discover(workflows, remote=None, local=None, **config):
    """Run discovery over {path: text}; returns (context, client)."""
    client = StubClient(remote, local)
    context = ScanContext(
        config={'max_depth': 5, **config},
        github_client=client, workflow_parser=WorkflowParser(), action_resolver=ActionResolver(client),
        workflows=[{'name': path.rsplit('/', 1)[-1], 'path': path, 'content': text}
                   for path, text in workflows.items()])
    DiscoveryStage().run(context, null_callback)
    return context, client


def nodes(context):
    """Every node of every tree as {ref: node} (first occurrence wins)."""
    found = {}
    stack = [node for roots in context.action_nodes.values() for node in roots]
    while stack:
        node = stack.pop(0)
        found.setdefault(node.ref, node)
        stack.extend(node.children)
    return found


def gate_reasons(context):
    context.config['create_pr'] = True
    PolicyGateStage().run(context, null_callback)
    return context.gate


class TestLocalActions:
    LOCAL = {'.github/actions/setup': LOCAL_SETUP, '.github/actions/inner': LOCAL_INNER}
    REMOTE = {'third/party@v1': LEAF, 'deep/dep@v2': LEAF}

    def test_real_definition_is_read_and_keyed_by_the_reference_as_written(self):
        context, _ = discover({CI: workflow('./.github/actions/setup')}, self.REMOTE, self.LOCAL)
        data = context.actions['./.github/actions/setup']
        assert data['raw_content'] == LOCAL_SETUP
        assert data['content']['runs']['using'] == 'composite'
        assert data['type'] == 'composite'
        assert nodes(context)['./.github/actions/setup'].status == 'resolved'
        assert context.workflow_step_refs[CI] == ['./.github/actions/setup']

    def test_what_a_local_action_uses_is_followed_recursively(self):
        context, _ = discover({CI: workflow('./.github/actions/setup')}, self.REMOTE, self.LOCAL)
        assert set(context.actions) == {
            './.github/actions/setup', './.github/actions/inner', 'third/party@v1', 'deep/dep@v2'}
        assert context.action_depths == {
            './.github/actions/setup': 0, './.github/actions/inner': 1, 'third/party@v1': 1, 'deep/dep@v2': 2}
        assert all(node.status == 'resolved' for node in nodes(context).values())

    def test_local_reference_inside_a_remote_composite_action_is_the_calling_repository(self):
        remote = dict(self.REMOTE, **{'octo/composite@v1': REMOTE_COMPOSITE})
        context, client = discover({CI: workflow('octo/composite@v1')}, remote, self.LOCAL)
        assert context.actions['./.github/actions/inner']['raw_content'] == LOCAL_INNER
        assert 'deep/dep@v2' in context.actions
        assert './.github/actions/inner' in client.requests

    def test_local_action_that_cannot_be_read_is_unresolved_never_clean(self):
        context, _ = discover({CI: workflow('./.github/actions/missing', 'third/party@v1')}, self.REMOTE, {})
        assert './.github/actions/missing' not in context.actions
        node = nodes(context)['./.github/actions/missing']
        assert node.status == 'unresolved'
        assert 'action.yml' in node.note
        assert coverage_summary(context)['unscanned_references'] == {'unresolved': 1}
        assert coverage_summary(context)['complete'] is False
        assert any('could not be resolved' in reason for reason in gate_reasons(context).reasons)

    @pytest.mark.parametrize('ref', ['./../other/action', './a/../../b', './.github/../../x'])
    def test_path_leaving_the_repository_is_unresolved_without_a_request(self, ref):
        context, client = discover({CI: workflow(ref)}, {}, {'b': LEAF, 'x': LEAF, 'other/action': LEAF})
        assert context.actions == {}
        node = nodes(context)[ref]
        assert node.status == 'unresolved' and 'local action path' in node.note
        assert client.requests == []

    def test_self_referencing_local_actions_terminate(self):
        loop_a = "runs:\n  using: composite\n  steps:\n    - uses: ./b\n    - uses: ./a/\n"
        loop_b = "runs:\n  using: composite\n  steps:\n    - uses: ./a\n"
        context, _ = discover({CI: workflow('./a')}, {}, {'a': loop_a, 'b': loop_b})
        assert set(context.actions) == {'./a', './b', './a/'}

    def test_pin_plan_skips_local_references(self):
        text = workflow('./.github/actions/setup', 'third/party@v1')
        context, _ = discover({CI: text}, self.REMOTE, self.LOCAL)
        plan = build_pin_plan(context.workflows, context.workflow_step_refs, context.actions)
        assert [(entry.action_base, entry.old_ref, entry.new_sha) for entry in plan.entries] == [
            ('third/party', 'v1', SHA)]
        assert plan.skipped == []
        assert 'uses: ./.github/actions/setup\n' in plan.new_contents[CI]

    def test_graph_checks_leave_local_actions_out_without_a_coverage_error(self):
        context, _ = discover({CI: workflow('./.github/actions/setup')}, self.REMOTE, self.LOCAL)
        graph = ActionGraph.from_context(context)
        assert set(graph.actions) == {'third/party@v1', 'deep/dep@v2'}
        assert graph.unrepresented == []

    def test_scanners_are_given_the_real_content_and_reports_stay_in_the_scan_directory(self, tmp_path):
        context, _ = discover({CI: workflow('./.github/actions/setup')}, self.REMOTE, self.LOCAL)
        scanner = RecordingScanner()
        context.scanners = [scanner]
        context.report_manager = ReportManager(str(tmp_path))
        ScannerStage(scanner, 1).run(context, null_callback)

        scanned = {data['ref']: data for data in scanner.actions}
        assert scanned['./.github/actions/setup']['raw_content'] == LOCAL_SETUP
        assert scanned['./.github/actions/inner']['raw_content'] == LOCAL_INNER
        assert context.errors == []
        scan_dir = context.report_manager.scan_dir
        saved = [entry['path'] for entry in context.report_manager.reports]
        assert len(saved) == 5      # the workflow and four actions
        for path in saved:
            relative = str(path)[len(str(scan_dir)):].lstrip('\\/')
            assert str(path).startswith(str(scan_dir))
            assert '/' not in relative and '\\' not in relative and '..' not in relative

    def test_real_zizmor_scans_a_local_action_without_a_coverage_error(self):
        from actchain.scanners.zizmor import ZizmorScanner
        try:
            scanner = ZizmorScanner()
        except ScannerError:
            pytest.skip("zizmor is not installed in this environment")

        class NoReports:
            def save_report(self, *args, **kwargs):
                return None

        context, _ = discover({CI: workflow('./.github/actions/setup')}, self.REMOTE, self.LOCAL)
        context.scanners = [scanner]
        context.report_manager = NoReports()
        ScannerStage(scanner, 1).run(context, null_callback)
        assert [(error.item, error.message) for error in context.errors] == []
        inside_local = [finding for finding in context.findings
                        if finding['location']['path'] == 'action_./.github/actions/setup']
        assert 'unpinned-uses' in {finding['rule_id'] for finding in inside_local}


class TestUnresolvableReferences:
    def test_reference_the_client_cannot_resolve_is_unresolved_with_the_reason(self):
        context, _ = discover({CI: workflow('acme/tool@209eeaa', 'acme/tool@refs/pull/7/head')}, {})
        assert context.actions == {}
        for ref in ('acme/tool@209eeaa', 'acme/tool@refs/pull/7/head'):
            node = nodes(context)[ref]
            assert node.status == 'unresolved'
            assert 'not a tag or branch' in node.note
        plan = build_pin_plan(context.workflows, context.workflow_step_refs, context.actions)
        assert plan.entries == []

    def test_note_is_sanitised_and_bounded(self):
        client = StubClient()
        client.get_action_content = lambda ref: None
        client.failure_reason = lambda ref: 'bad\x1b[31m\nreason' + 'x' * 1000
        context = ScanContext(
            config={'max_depth': 5}, github_client=client, workflow_parser=WorkflowParser(),
            action_resolver=ActionResolver(client),
            workflows=[{'name': 'ci.yml', 'path': CI, 'content': workflow('acme/tool@v1')}])
        DiscoveryStage().run(context, null_callback)
        note = nodes(context)['acme/tool@v1'].note
        assert len(note) <= 200 and '\x1b' not in note and '\n' not in note

    def test_resolver_without_reasons_still_works(self):
        class BareResolver:
            def resolve_action(self, ref):
                return None

        context = ScanContext(
            config={'max_depth': 5}, workflow_parser=WorkflowParser(), action_resolver=BareResolver(),
            workflows=[{'name': 'ci.yml', 'path': CI, 'content': workflow('acme/tool@v1')}])
        DiscoveryStage().run(context, null_callback)
        node = nodes(context)['acme/tool@v1']
        assert node.status == 'unresolved' and node.note == ''

    def test_step_reference_outside_the_grammar_is_a_node_not_silence(self):
        context, _ = discover({CI: workflow('no-slash', 'evil/payload@v1+build')}, {})
        found = nodes(context)
        assert found['no-slash'].status == 'unresolved'
        assert found['evil/payload@v1+build'].status == 'unresolved'


REMOTE_REUSABLE = 'evil-org/pipelines/.github/workflows/release.yml@main'


def calling(*references):
    return ''.join(f"  call{index}:\n    uses: {reference}\n    secrets: inherit\n"
                   for index, reference in enumerate(references))


class TestReusableWorkflows:
    def test_remote_reusable_workflow_is_a_visible_unscanned_node(self):
        context, client = discover({CI: workflow('third/party@v1', jobs=calling(REMOTE_REUSABLE))},
                                   {'third/party@v1': LEAF})
        node = nodes(context)[REMOTE_REUSABLE]
        assert node.status == 'reusable_workflow' and node.depth == 0 and node.note
        assert node in context.action_nodes[CI]
        # Not resolved, not fetched, not an action and not a pinnable step.
        assert client.requests == ['third/party@v1']
        assert set(context.actions) == {'third/party@v1'}
        assert context.workflow_step_refs[CI] == ['third/party@v1']
        assert REMOTE_REUSABLE not in context.action_depths

    def test_scan_with_a_reusable_workflow_is_incomplete_and_the_gate_blocks(self):
        context, _ = discover({CI: workflow(jobs=calling(REMOTE_REUSABLE))}, {})
        summary = coverage_summary(context)
        assert summary['unscanned_references'] == {'reusable_workflow': 1}
        assert summary['complete'] is False
        gate = gate_reasons(context)
        assert gate.passed is False
        assert any('1 reusable workflow reference(s)' in reason for reason in gate.reasons)

    def test_workflow_with_only_a_reusable_job_still_gets_its_node(self):
        text = "on: push\njobs:\n  call:\n    uses: " + REMOTE_REUSABLE + "\n"
        context, _ = discover({CI: text}, {})
        assert [(node.ref, node.status) for node in context.action_nodes[CI]] == [
            (REMOTE_REUSABLE, 'reusable_workflow')]

    def test_each_calling_workflow_gets_its_own_node(self):
        other = '.github/workflows/other.yml'
        context, _ = discover({CI: workflow(jobs=calling(REMOTE_REUSABLE)),
                               other: workflow(jobs=calling(REMOTE_REUSABLE))}, {})
        assert coverage_summary(context)['unscanned_references'] == {'reusable_workflow': 2}

    def test_local_reusable_workflow_among_the_scanned_workflows_needs_no_node(self):
        build = '.github/workflows/build.yml'
        context, _ = discover({CI: workflow(jobs=calling('./.github/workflows/build.yml')),
                               build: workflow()}, {})
        assert context.action_nodes[CI] == []
        assert coverage_summary(context)['unscanned_references'] == {}

    def test_local_reusable_workflow_outside_a_single_workflow_scan_is_a_node(self):
        context, client = discover({CI: workflow(jobs=calling('./.github/workflows/build.yml'))}, {})
        node = nodes(context)['./.github/workflows/build.yml']
        assert node.status == 'reusable_workflow'
        assert 'not among the scanned' in node.note
        assert client.requests == [] and context.actions == {}
        assert any('reusable workflow' in reason for reason in gate_reasons(context).reasons)

    def test_scanned_workflow_path_spelling_is_normalised(self):
        context, _ = discover({'./' + CI: workflow(jobs=calling('./.github/workflows/./ci.yml'))}, {})
        assert context.action_nodes['./' + CI] == []

    @pytest.mark.parametrize('reference', [
        './../outside.yml', 'not a reference', 'owner/repo/.github/workflows/x.yml@v1+build',
        'docker://alpine', 'owner/repo@v1',
    ])
    def test_any_other_job_level_reference_is_counted_too(self, reference):
        context, client = discover({CI: workflow(jobs=calling(f'"{reference}"'))}, {})
        assert [(node.ref, node.status) for node in context.action_nodes[CI]] == [
            (reference, 'reusable_workflow')]
        assert client.requests == []

    def test_hostile_reference_text_is_sanitised_and_bounded_in_the_node(self):
        reference = 'evil/x/.github/workflows/w.yml@' + 'm' * 5000
        text = 'on: push\njobs:\n  call:\n    uses: "' + reference + '"\n  esc:\n    uses: "a/b\\e[31m@v1"\n'
        context, _ = discover({CI: text}, {})
        refs = [node.ref for node in context.action_nodes[CI]]
        assert len(refs) == 2
        assert all(len(ref) <= 300 and '\x1b' not in ref for ref in refs)

    def test_parser_without_job_level_support_is_tolerated(self):
        class StepOnlyParser(WorkflowParser):
            extract_reusable_workflows = None

        client = StubClient()
        context = ScanContext(
            config={'max_depth': 5}, github_client=client, workflow_parser=StepOnlyParser(),
            action_resolver=ActionResolver(client),
            workflows=[{'name': 'ci.yml', 'path': CI, 'content': workflow(jobs=calling(REMOTE_REUSABLE))}])
        DiscoveryStage().run(context, null_callback)
        assert context.action_nodes[CI] == []
