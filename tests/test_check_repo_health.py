# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Renamed, archived and disabled action repositories."""

from actchain.checks import ActionGraph, GraphAction, GraphApi
from actchain.checks.repo_health import RepoHealthCheck
from actchain.constants import RULE_REPO_ARCHIVED, RULE_REPO_DISABLED, RULE_REPO_RENAMED
from actchain.core.refs import parse_action_ref


class FakeRequester:
    """Canned responses by path; a missing path answers 404."""

    def __init__(self, responses):
        self.responses = responses
        self.requests = []

    def requestJsonAndCheck(self, verb, url, parameters=None):
        self.requests.append(url)
        response = self.responses.get(url)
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


HEALTHY = {'archived': False, 'disabled': False}


def meta(full_name, **overrides):
    values = {'full_name': full_name, **HEALTHY}
    values.update(overrides)
    return values


def action(ref, repo_meta=None, depth=0, workflows=('.github/workflows/ci.yml',)):
    return GraphAction(ref=ref, parsed=parse_action_ref(ref), commit_sha='a' * 40, depth=depth,
                       action_type='composite', raw_content='', content={},
                       repo_meta=repo_meta if repo_meta is not None else {},
                       workflows=tuple(workflows) if depth == 0 else ())


def run(actions, responses=None, max_calls=400):
    github = FakeGithub(responses)
    api = GraphApi(github, max_calls=max_calls)
    result = RepoHealthCheck().run(ActionGraph(actions={a.ref: a for a in actions}), api)
    return result, github.requester.requests


def by_rule(result, rule_id):
    return [f for f in result.findings if f['rule_id'] == rule_id]


class TestHealthyRepositories:
    def test_no_findings_no_errors_no_requests(self):
        result, requests = run([action('actions/checkout@v4', meta('actions/checkout'))])
        assert result.findings == []
        assert result.errors == []
        assert requests == []

    def test_empty_graph(self):
        result, requests = run([])
        assert (result.findings, result.errors, requests) == ([], [], [])

    def test_letter_case_difference_is_not_a_rename(self):
        result, requests = run([action('Actions/CheckOut@v4', meta('actions/checkout'))])
        assert result.findings == []
        assert result.errors == []
        assert requests == []


class TestRenamed:
    def test_transfer_with_existing_old_owner_is_medium(self):
        result, requests = run(
            [action('zricethezav/gitleaks-action@v2', meta('gitleaks/gitleaks-action'))],
            {'/users/zricethezav': {'login': 'zricethezav', 'type': 'User'}})
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_REPO_RENAMED
        assert finding['severity'] == 'medium'
        assert 'gitleaks/gitleaks-action' in finding['description']
        assert 'still exists' in finding['description']
        assert 'gitleaks/gitleaks-action' in finding['recommendation']
        assert finding['affected_refs'] == ['zricethezav/gitleaks-action@v2']
        assert finding['current_name'] == 'gitleaks/gitleaks-action'
        assert finding['old_owner_claimable'] is False
        assert finding['location']['path'] == '.github/workflows/ci.yml'
        assert requests == ['/users/zricethezav']
        assert result.errors == []

    def test_unregistered_old_owner_is_high(self):
        result, _ = run([action('gone-owner/tool@v1', meta('new-home/tool'))], {})
        (finding,) = result.findings
        assert finding['severity'] == 'high'
        assert finding['old_owner_claimable'] is True
        assert 'claimed by anyone' in finding['description']
        assert result.errors == []

    def test_rename_within_the_same_owner_needs_no_probe(self):
        result, requests = run([action('Owner/old-name@v1', meta('owner/new-name'))])
        (finding,) = result.findings
        assert finding['severity'] == 'medium'
        assert requests == []
        assert result.errors == []

    def test_failed_probe_keeps_medium_and_records_an_error(self):
        result, _ = run([action('old/tool@v1', meta('new/tool'))],
                        {'/users/old': StatusError(500)})
        (finding,) = result.findings
        assert finding['severity'] == 'medium'
        assert finding['old_owner_claimable'] is False
        ((item, message),) = result.errors
        assert item == 'old/tool'
        assert 'old' in message and '500' in message
        assert 'secret response body' not in message

    def test_unexpected_probe_response_is_an_error_not_a_claim(self):
        result, _ = run([action('old/tool@v1', meta('new/tool'))], {'/users/old': ['odd']})
        assert result.findings[0]['severity'] == 'medium'
        assert len(result.errors) == 1

    def test_exhausted_budget_is_reported_for_every_unprobed_repository(self):
        actions = [action(f'old{i}/tool@v1', meta(f'new{i}/tool')) for i in range(3)]
        result, requests = run(actions, {'/users/old0': {'login': 'old0'}}, max_calls=1)
        assert len(requests) == 1
        assert len(by_rule(result, RULE_REPO_RENAMED)) == 3
        assert all(f['severity'] == 'medium' for f in result.findings)
        assert sorted(item for item, _ in result.errors) == ['old1/tool', 'old2/tool']
        assert all('limit of 1' in message for _, message in result.errors)

    def test_one_probe_per_old_owner(self):
        result, requests = run([
            action('old/a@v1', meta('new/a')),
            action('old/b@v1', meta('new/b')),
        ], {'/users/old': {'login': 'old'}})
        assert len(result.findings) == 2
        assert requests == ['/users/old']

    def test_one_finding_per_repository_anchored_on_the_shallowest_action(self):
        result, requests = run([
            action('old/mono/deep@v1', meta('new/mono'), depth=2),
            action('old/mono/sub@v1', meta('new/mono'), depth=0, workflows=('.github/workflows/b.yml',)),
            action('OLD/Mono@v2', meta('new/mono'), depth=1),
        ], {'/users/old': {'login': 'old'}})
        (finding,) = result.findings
        assert finding['action_ref'] == 'old/mono/sub@v1'
        assert finding['location']['path'] == '.github/workflows/b.yml'
        assert finding['affected_refs'] == ['old/mono/sub@v1', 'OLD/Mono@v2', 'old/mono/deep@v1']
        assert len(requests) == 1


class TestArchivedAndDisabled:
    def test_archived_is_medium(self):
        result, requests = run([action('o/r@v1', meta('o/r', archived=True))])
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_REPO_ARCHIVED
        assert finding['severity'] == 'medium'
        assert finding['affected_refs'] == ['o/r@v1']
        assert requests == []

    def test_disabled_is_high(self):
        result, _ = run([action('o/r@v1', meta('o/r', disabled=True))])
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_REPO_DISABLED
        assert finding['severity'] == 'high'

    def test_all_three_rules_can_fire_for_one_repository(self):
        result, _ = run([action('old/r@v1', meta('new/r', archived=True, disabled=True))])
        assert sorted(f['rule_id'] for f in result.findings) == sorted(
            [RULE_REPO_RENAMED, RULE_REPO_ARCHIVED, RULE_REPO_DISABLED])
        assert by_rule(result, RULE_REPO_RENAMED)[0]['severity'] == 'high'

    def test_subpaths_of_one_repository_do_not_multiply_findings(self):
        actions = [action(f'o/r/sub{i}@v1', meta('o/r', archived=True), depth=i % 3 + 1) for i in range(40)]
        actions.append(action('o/r@v9', meta('o/r', archived=True), depth=0))
        result, _ = run(actions)
        (finding,) = result.findings
        assert finding['action_ref'] == 'o/r@v9'
        assert len(finding['affected_refs']) == 20
        assert 'more' in finding['description']
        assert len(finding['description']) <= 2000

    def test_old_and_new_spelling_are_one_repository(self):
        result, _ = run([
            action('old/r@v1', meta('new/r', archived=True)),
            action('new/r@v1', meta('new/r', archived=True)),
        ], {'/users/old': {'login': 'old'}})
        assert len(by_rule(result, RULE_REPO_ARCHIVED)) == 1
        assert by_rule(result, RULE_REPO_ARCHIVED)[0]['affected_refs'] == ['new/r@v1', 'old/r@v1']
        assert len(by_rule(result, RULE_REPO_RENAMED)) == 1

    def test_flag_from_any_action_of_the_repository_counts(self):
        result, _ = run([
            action('o/r/a@v1', meta('o/r', archived=False)),
            action('o/r/b@v1', meta('o/r', archived=True)),
        ])
        assert len(by_rule(result, RULE_REPO_ARCHIVED)) == 1


class TestMissingAndHostileMetadata:
    def test_empty_metadata_yields_an_error_and_no_finding(self):
        result, requests = run([action('o/r@v1', {})])
        assert result.findings == []
        ((item, message),) = result.errors
        assert item == 'o/r'
        assert 'current name' in message and 'archived' in message and 'disabled' in message
        assert requests == []

    def test_partial_metadata_names_what_is_missing(self):
        result, _ = run([action('o/r@v1', {'full_name': 'o/r', 'archived': True})])
        assert [f['rule_id'] for f in result.findings] == [RULE_REPO_ARCHIVED]
        ((_, message),) = result.errors
        assert 'disabled state' in message
        assert 'archived' not in message and 'current name' not in message

    def test_one_action_with_metadata_covers_its_repository(self):
        result, _ = run([action('o/r/a@v1', {}), action('o/r/b@v1', meta('o/r'))])
        assert result.findings == []
        assert result.errors == []

    def test_wrong_types_are_undetermined_never_findings(self):
        hostile = {'full_name': ['x'], 'archived': 'true', 'disabled': 1}
        result, requests = run([action('o/r@v1', hostile)])
        assert result.findings == []
        assert len(result.errors) == 1
        assert requests == []

    def test_non_dict_metadata_does_not_crash(self):
        result, _ = run([action('o/r@v1', 'not a dict'), action('p/q@v1', ['x'])])
        assert result.findings == []
        assert len(result.errors) == 2

    def test_malformed_canonical_name_is_not_compared_or_echoed(self):
        for name in ('evil\x1b[31m/repo', 'a/b/c', 'x' * 100000, '', 'no-slash', '../../users/x'):
            result, requests = run([action('o/r@v1', meta(name))])
            assert result.findings == [], name
            assert len(result.errors) == 1
            assert requests == []
            assert '\x1b' not in repr(result.errors[0][1])
            assert len(result.errors[0][1]) < 300

    def test_unparsed_action_is_an_error(self):
        broken = GraphAction(ref='bad\x1bref', parsed=None, commit_sha='', depth=0, action_type='x',
                             raw_content='', content=None)
        result = RepoHealthCheck().run(ActionGraph(actions={broken.ref: broken}), GraphApi(FakeGithub()))
        assert result.findings == []
        ((item, _),) = result.errors
        assert '\x1b' not in item

    def test_odd_depth_values_do_not_crash_and_sort_last(self):
        result, _ = run([
            action('o/r/a@v1', meta('o/r', archived=True), depth='deep'),
            action('o/r/b@v1', meta('o/r', archived=True), depth=3),
        ])
        (finding,) = result.findings
        assert finding['action_ref'] == 'o/r/b@v1'

    def test_many_repositories_stay_bounded(self):
        actions = [action(f'old{i}/r@v1', meta(f'new{i}/r', archived=True)) for i in range(250)]
        result, requests = run(actions, max_calls=10)
        assert len(by_rule(result, RULE_REPO_RENAMED)) == 250
        assert len(by_rule(result, RULE_REPO_ARCHIVED)) == 250
        assert len(requests) == 10
        assert len(result.errors) == 240
