# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Round-2 regressions of the advisory check, its version matching and the
paginated API helper.

The reviewdog cases replay the tag list of reviewdog/action-setup and the
advisory GHSA-qmg3-hpqr-gqvc as recorded from the live API.
"""

import pytest

import actchain.checks as checks
from actchain.checks import ActionGraph, ApiError, CheckError, GraphAction, GraphApi
from actchain.checks.advisories import AdvisoryCheck, _package_key
from actchain.checks.versions import (
    Coverage, coverage, is_alias_range, names_alias_release, parse_range, parse_version
)
from actchain.constants import (
    GATE_COVERAGE_GAP_RULE_IDS,
    MALICIOUS_RULE_IDS,
    RULE_ADVISORY_FLOATING_TAG,
    RULE_ADVISORY_VERSION_UNKNOWN,
    RULE_COMPROMISED_ACTION,
    RULE_COMPROMISED_UNVERIFIED,
    RULE_KNOWN_VULNERABLE_ACTION,
)
from actchain.core.refs import parse_action_ref
from actchain.pipeline import stages
from actchain.pipeline.context import ActionNode, ScanContext
from actchain.pipeline.pipeline import ScanPipeline

API_ROOT = 'https://api.github.com'
ADVISORIES = '/advisories'
M = 'c' * 40

# reviewdog/action-setup, GET /repos/reviewdog/action-setup/tags as recorded
# (name, commit the tag peels to), in the order the API returned them.
REVIEWDOG_TAGS = [
    ('v1.5.0', 'd8a7baabd7f3e8544ee4dbde3ee41d0011c3a93f'),
    ('v1.5', 'd8a7baabd7f3e8544ee4dbde3ee41d0011c3a93f'),
    ('v1.4.0', 'd8edfce3dd5e1ec6978745e801f9c50b5ef80252'),
    ('v1.4', 'd8edfce3dd5e1ec6978745e801f9c50b5ef80252'),
    ('v1.3.2', 'e04ffabe3898a0af8d0fb1af00c188831c4b5893'),
    ('v1.3.1', 'bddaa4f8db3717aad1ce0987da12e1cb4bd081c1'),
    ('v1.3.0', '3f401fe1d58fe77e10d665ab713057375e39b887'),
    ('v1.3', 'e04ffabe3898a0af8d0fb1af00c188831c4b5893'),
    ('v1.2.1', '1d18b2938261447f64c39f831d7395e90ef5a40e'),
    ('v1.2.0', '4ada0d03764db369df4069af8fbc514388a3e4fe'),
    ('v1.2', '1d18b2938261447f64c39f831d7395e90ef5a40e'),
    ('v1.1.0', '154bb4214db7d87bdb814a346ec67b3472fe1c5f'),
    ('v1.1', '154bb4214db7d87bdb814a346ec67b3472fe1c5f'),
    ('v1.0.6', '80a06617492b461a66508e2dedf16233f0506804'),
    ('v1.0.5', '8e48baae926e97848f0863ae248f3b08e089c81f'),
    ('v1.0.4', '8dc47785c4a3a899d16d7371637b070e600cd65f'),
    ('v1.0.3', '8f2ec89e6b467ca9175527d2a1641bbd0c05783b'),
    ('v1.0.2', 'd2193ef2d88dfb1a38e02fe1d86bdd04bdd9613a'),
    ('v1.0.1', 'bc9c1f7f6a62d9aa6a05702765c8c4492cc13f87'),
    ('v1.0.0', 'df3bb98462cba736c218a2bc97c5693f01b7b3ea'),
    ('v1.0', '80a06617492b461a66508e2dedf16233f0506804'),
    ('v1', 'd8a7baabd7f3e8544ee4dbde3ee41d0011c3a93f'),
]
REVIEWDOG_SHA = dict(REVIEWDOG_TAGS)
# The fields of the recorded advisory object that the check reads.
REVIEWDOG_ADVISORY = {
    'ghsa_id': 'GHSA-qmg3-hpqr-gqvc',
    'cve_id': 'CVE-2025-30154',
    'html_url': 'https://github.com/advisories/GHSA-qmg3-hpqr-gqvc',
    'summary': 'Multiple Reviewdog actions were compromised during a specific time period',
    'type': 'reviewed',
    'severity': 'high',
    'withdrawn_at': None,
    'vulnerabilities': [{'package': {'ecosystem': 'actions', 'name': 'reviewdog/action-setup'},
                         'vulnerable_version_range': '= 1', 'first_patched_version': None,
                         'vulnerable_functions': []}],
    'cwes': [{'cwe_id': 'CWE-506', 'name': 'Embedded Malicious Code'}],
}


class StatusError(Exception):
    def __init__(self, status):
        super().__init__('body')
        self.status = status


class Requester:
    """Serves ``/advisories`` and tag lists as single pages with real headers."""

    def __init__(self, advisories, tags):
        self.advisories = advisories
        self.tags = {repo.lower(): listing for repo, listing in tags.items()}
        self.requests = []

    def requestJsonAndCheck(self, verb, url, parameters=None):
        self.requests.append((url, dict(parameters or {})))
        headers = {'content-type': 'application/json; charset=utf-8'}
        if url == ADVISORIES:
            return headers, self.advisories
        if url.endswith('/tags') and url[len('/repos/'):-len('/tags')].lower() in self.tags:
            return headers, self.tags[url[len('/repos/'):-len('/tags')].lower()]
        raise StatusError(404)


class Github:
    def __init__(self, requester):
        self.requester = requester


def tag(name, sha):
    return {'name': name, 'commit': {'sha': sha, 'url': f'{API_ROOT}/repos/x/y/commits/{sha}'}}


def advisory(range_text, name='acme/tool', malware=True, ghsa='GHSA-aaaa-bbbb-cccc', ecosystem='actions'):
    return {'ghsa_id': ghsa, 'cve_id': None, 'summary': 'backdoor', 'severity': 'high', 'withdrawn_at': None,
            'cwes': [{'cwe_id': 'CWE-506'}] if malware else [{'cwe_id': 'CWE-78'}],
            'vulnerabilities': [{'package': {'ecosystem': ecosystem, 'name': name},
                                 'vulnerable_version_range': range_text, 'first_patched_version': None}]}


def action(ref, sha):
    return GraphAction(ref=ref, parsed=parse_action_ref(ref), commit_sha=sha, depth=0,
                       action_type='javascript', raw_content='', content={}, repo_meta={}, workflows=())


def run(actions, advisories, tags):
    requester = Requester(advisories, tags)
    graph = ActionGraph(actions={a.ref: a for a in actions})
    return AdvisoryCheck().run(graph, GraphApi(Github(requester)))


def outcome(result):
    return sorted((f['rule_id'], f['severity'], f.get('malicious')) for f in result.findings)


UNVERIFIED = [(RULE_COMPROMISED_UNVERIFIED, 'high', False)]
COMPROMISED = [(RULE_COMPROMISED_ACTION, 'critical', True)]


class TestEqualityOnAPartialVersion:
    """'= 1' names the floating tag v1, not release 1.0.0."""

    @pytest.mark.parametrize('version', ['v1.0.0', '1.0.0', 'v1.0.0.0', 'v1.5.0', 'v2.0.0'])
    def test_full_version_is_outside(self, version):
        assert coverage(parse_version(version), parse_range('= 1')) is Coverage.OUTSIDE

    @pytest.mark.parametrize('version', ['v1', '1'])
    def test_the_named_alias_is_inside(self, version):
        assert coverage(parse_version(version), parse_range('= 1')) is Coverage.INSIDE

    def test_two_component_alias(self):
        assert coverage(parse_version('v1.0'), parse_range('= 1.0')) is Coverage.INSIDE
        assert coverage(parse_version('v1.0.0'), parse_range('= 1.0')) is Coverage.OUTSIDE

    def test_equality_on_a_full_version_still_pads(self):
        assert coverage(parse_version('v0.32.0'), parse_range('= 0.32.0')) is Coverage.INSIDE
        assert coverage(parse_version('v0.32.0.0'), parse_range('= 0.32.0')) is Coverage.INSIDE

    @pytest.mark.parametrize('range_text, expected', [
        ('= 1', True), ('= 1.0', True), ('= 1.0.0', False), ('< 2', False), ('>= 1, < 2', False),
    ])
    def test_is_alias_range(self, range_text, expected):
        assert is_alias_range(parse_range(range_text)) is expected


class TestReviewdogReplay:
    """reviewdog/action-setup against GHSA-qmg3-hpqr-gqvc ("= 1", CWE-506)."""

    def _run(self, ref, sha):
        return run([action(f'reviewdog/action-setup@{ref}', sha)], [REVIEWDOG_ADVISORY],
                   {'reviewdog/action-setup': [tag(name, commit) for name, commit in REVIEWDOG_TAGS]})

    @pytest.mark.parametrize('ref', ['v1', 'v1.5', 'v1.5.0', REVIEWDOG_SHA['v1.5.0'], 'master'])
    def test_every_name_of_the_commit_v1_points_at_gets_the_same_outcome(self, ref):
        # v1, v1.5 and v1.5.0 name one commit today: whether it is the
        # commit of the March 2025 compromise cannot be told from its names.
        result = self._run(ref, REVIEWDOG_SHA['v1'])
        assert result.errors == []
        assert outcome(result) == UNVERIFIED
        [finding] = result.findings
        assert finding['floating_tag'] == 'v1'
        assert finding['release_versions'] == ['v1.5.0']
        assert finding['advisory']['ghsa_id'] == 'GHSA-qmg3-hpqr-gqvc'
        assert ('v1 is listed by the advisory and points at this commit, which also carries release '
                'v1.5.0 outside the affected range') in finding['description']

    @pytest.mark.parametrize('ref', ['v1.0.0', REVIEWDOG_SHA['v1.0.0']])
    def test_release_1_0_0_is_not_the_tag_the_advisory_names(self, ref):
        result = self._run(ref, REVIEWDOG_SHA['v1.0.0'])
        assert result.findings == [] and result.errors == []

    @pytest.mark.parametrize('name', ['v1.0.1', 'v1.0', 'v1.0.6', 'v1.3.0', 'v1.4.0'])
    def test_other_releases_are_clean(self, name):
        for ref in (name, REVIEWDOG_SHA[name]):
            result = self._run(ref, REVIEWDOG_SHA[name])
            assert result.findings == [] and result.errors == []


class TestAttackerPushedTag:
    """One more tag on the commit an advisory covers must not clear it."""

    def test_only_the_named_partial_tag_is_compromised(self):
        for ref in (M, 'main', 'v1'):
            result = run([action(f'acme/tool@{ref}', M)], [advisory('= 1')], {'acme/tool': [tag('v1', M)]})
            assert outcome(result) == COMPROMISED
            assert result.findings[0]['matched_version'] == 'v1'

    @pytest.mark.parametrize('range_text, added', [('= 1', 'v1.99.0'), ('= 1', 'v99.0.0'), ('< 2.0.0', 'v2.0.0')])
    @pytest.mark.parametrize('ref', [M, 'main', 'v1', 'ADDED'])
    def test_added_release_tag_gives_the_blocking_unverified_finding(self, range_text, added, ref):
        ref = added if ref == 'ADDED' else ref
        result = run([action(f'acme/tool@{ref}', M)], [advisory(range_text)],
                     {'acme/tool': [tag('v1', M), tag(added, M)]})
        assert result.errors == []
        assert outcome(result) == UNVERIFIED

    @pytest.mark.parametrize('range_text', ['= 1', '< 2.0.0'])
    def test_same_shape_for_a_non_malware_advisory_is_the_medium_note(self, range_text):
        result = run([action(f'acme/tool@{M}', M)], [advisory(range_text, malware=False)],
                     {'acme/tool': [tag('v1', M), tag('v99.0.0', M)]})
        assert outcome(result) == [(RULE_ADVISORY_FLOATING_TAG, 'medium', None)]

    def test_release_inside_the_range_wins_over_any_decoy(self):
        result = run([action(f'acme/tool@{M}', M)], [advisory('< 2.0.0')],
                     {'acme/tool': [tag('v99.0.0', M), tag('v1', M), tag('v1.2.3', M)]})
        assert outcome(result) == COMPROMISED
        assert result.findings[0]['matched_version'] == 'v1.2.3'

    def test_wording_differs_for_an_ordered_range_and_claims_no_history(self):
        tags = {'acme/tool': [tag('v1', M), tag('v2.0.0', M)]}
        [named] = run([action(f'acme/tool@{M}', M)], [advisory('= 1')], tags).findings
        [ordered] = run([action(f'acme/tool@{M}', M)], [advisory('< 2.0.0')], tags).findings
        assert 'v1 is listed by the advisory and points at this commit' in named['description']
        assert 'listed by the advisory' not in ordered['description']
        assert 'stands only for releases inside the affected range' in ordered['description']
        for finding in (named, ordered):
            assert 'cannot tell whether this commit is' in finding['description']
            assert 'v2.0.0' in finding['description']
            assert 'when the advisory was published' not in finding['description']
            assert 'Read the advisory to confirm' in finding['recommendation']

    def test_rule_sets(self):
        assert RULE_COMPROMISED_UNVERIFIED == 'actchain-compromised-action-unverified'
        assert RULE_COMPROMISED_UNVERIFIED in GATE_COVERAGE_GAP_RULE_IDS
        assert RULE_ADVISORY_VERSION_UNKNOWN in GATE_COVERAGE_GAP_RULE_IDS
        assert RULE_ADVISORY_FLOATING_TAG not in GATE_COVERAGE_GAP_RULE_IDS
        assert RULE_COMPROMISED_UNVERIFIED not in MALICIOUS_RULE_IDS


class _Scanner:
    scanner_name = 'Zizmor Scanner'


def _through_gate(monkeypatch, ref, advisories, tags, threshold):
    """The advisory check through GraphChecksStage and the real policy gate."""
    path = '.github/workflows/ci.yml'
    workflow = f'name: t\non: push\njobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: {ref}\n'

    class Client:
        github = Github(Requester(advisories, tags))

    context = ScanContext(config={'create_pr': True, 'dry_run': True, 'pr_gate_severity': threshold},
                          github_client=Client(), scanners=[_Scanner()],
                          workflows=[{'name': 'ci.yml', 'path': path, 'content': workflow}])
    context.parsed_workflows[path] = {}
    context.workflow_step_refs[path] = [ref]
    context.actions[ref] = {'commit_sha': M, 'raw_content': 'x', 'type': 'composite', 'repo_meta': {}}
    context.action_depths[ref] = 0
    context.action_nodes[path] = [ActionNode(ref=ref, depth=0, status='resolved')]
    context.add_finding({'rule_id': 'unpinned-uses', 'severity': 'high', 'source_scanner': 'Zizmor Scanner',
                         'location': {'path': path, 'line': 7, 'column': 9}})
    monkeypatch.setattr(checks, 'default_checks', lambda: [AdvisoryCheck()])
    ScanPipeline([stages.GraphChecksStage(), stages.PolicyGateStage()]).run(context)
    return context


class TestGate:
    TAGS = {'acme/tool': [tag('v1', M), tag('v1.99.0', M)]}

    @pytest.mark.parametrize('threshold', ['high', 'critical'])
    def test_unverified_compromise_blocks_whatever_the_threshold(self, monkeypatch, threshold):
        context = _through_gate(monkeypatch, 'acme/tool@main', [advisory('= 1')], self.TAGS, threshold)
        assert RULE_COMPROMISED_UNVERIFIED in [f['rule_id'] for f in context.findings]
        assert not context.malicious_findings()
        assert context.gate.passed is False
        assert RULE_COMPROMISED_UNVERIFIED in [f['rule_id'] for f in context.gate.blocking_findings]

    def test_medium_note_of_a_non_malware_advisory_does_not_block(self, monkeypatch):
        context = _through_gate(monkeypatch, 'acme/tool@main', [advisory('= 1', malware=False)],
                                self.TAGS, 'high')
        assert RULE_ADVISORY_FLOATING_TAG in [f['rule_id'] for f in context.findings]
        assert context.gate.passed is True


class TestUnreadableAdvisories:
    """The list is requested for the actions ecosystem only: an advisory in
    it that gives no readable actions package is a coverage error."""

    @pytest.mark.parametrize('ecosystem', ['GitHub Actions', 'github-actions', 'npm', '', None, 7])
    def test_no_package_of_the_actions_ecosystem(self, ecosystem):
        result = run([action('acme/tool@v1.0.0', M)], [advisory('< 2.0.0', ecosystem=ecosystem)],
                     {'acme/tool': [tag('v1.0.0', M)]})
        assert result.findings == []
        assert [item for item, _ in result.errors] == ['GHSA-aaaa-bbbb-cccc']
        assert 'not checked against it' in result.errors[0][1]

    def test_no_package_entries_at_all(self):
        entry = advisory('< 2.0.0')
        entry['vulnerabilities'] = []
        result = run([action('acme/tool@v1.0.0', M)], [entry], {})
        assert [item for item, _ in result.errors] == ['GHSA-aaaa-bbbb-cccc']

    def test_withdrawn_advisory_is_not_an_error(self):
        entry = advisory('< 2.0.0', ecosystem='npm')
        entry['withdrawn_at'] = '2026-01-01T00:00:00Z'
        other = advisory('< 2.0.0', name='x/y', ghsa='GHSA-zzzz-zzzz-zzzz')
        result = run([action('acme/tool@v1.0.0', M)], [entry, other], {})
        assert result.findings == [] and result.errors == []

    def test_another_ecosystem_next_to_a_readable_actions_package_is_no_error(self):
        entry = advisory('< 2.0.0')
        entry['vulnerabilities'].append({'package': {'ecosystem': 'npm', 'name': 'tool'},
                                         'vulnerable_version_range': '< 9', 'first_patched_version': None})
        result = run([action('acme/tool@v1.0.0', M)], [entry], {'acme/tool': [tag('v1.0.0', M)]})
        assert result.errors == []
        assert outcome(result) == COMPROMISED

    @pytest.mark.parametrize('name', ['acme/tool/../other', 'acme/tool/.', 'acme/tool/./sub', 'acme/../tool',
                                      './tool', 'acme/tool/sub/..', 'https://github.com/acme/tool/../x'])
    def test_dot_segments_make_the_package_unreadable(self, name):
        assert _package_key(name) is None
        result = run([action('acme/tool@v1.0.0', M), action('acme/other@v1.0.0', M)],
                     [advisory('< 2.0.0', name=name)],
                     {'acme/tool': [tag('v1.0.0', M)], 'acme/other': [tag('v1.0.0', M)]})
        assert result.findings == []
        assert [item for item, _ in result.errors] == ['GHSA-aaaa-bbbb-cccc']

    @pytest.mark.parametrize('name, key', [('acme/tool', 'acme/tool'), ('Acme/Tool/sub/dir', 'acme/tool/sub/dir'),
                                           ('https://github.com/acme/tool.git', 'acme/tool'),
                                           ('acme/tool/', 'acme/tool'), ('acme/.github', 'acme/.github')])
    def test_ordinary_names_are_still_read(self, name, key):
        assert _package_key(name) == key


class Paged:
    """A list endpoint of ``total`` items whose Link header is scripted.

    ``cursor`` pages by an opaque ``after`` parameter and ignores ``page``
    (as ``/advisories`` does); otherwise by ``page``. ``link`` receives the
    default header value and returns what is sent (None: no header).
    """

    def __init__(self, total, cursor=False, link=None, header_name='link'):
        self.total, self.cursor, self.link, self.header_name = total, cursor, link, header_name
        self.requests = []

    def requestJsonAndCheck(self, verb, url, parameters=None):
        params = dict(parameters or {})
        self.requests.append(params)
        per_page = int(params['per_page'])
        if self.cursor:
            start = int(params.get('after', 0))
            following = f'{API_ROOT}{url}?per_page={per_page}&after={start + per_page}'
        else:
            page = int(params.get('page', 1))
            start = (page - 1) * per_page
            following = f'{API_ROOT}{url}?per_page={per_page}&page={page + 1}'
        headers = {'content-type': 'application/json'}
        if start + per_page < self.total:
            value = f'<{following}>; rel="next"'
            if self.link is not None:
                value = self.link(value)
            if value is not None:
                headers[self.header_name] = value
        return headers, list(range(start, min(start + per_page, self.total)))


def paginate(requester, max_pages=5):
    return GraphApi(Github(requester)).get_paginated('/list', max_pages=max_pages)


class TestLinkHeader:
    @pytest.mark.parametrize('cursor', [False, True])
    @pytest.mark.parametrize('rewrite', [
        lambda v: v,
        lambda v: v.replace('rel="next"', 'rel=next'),
        lambda v: v.replace('rel="next"', 'REL="NEXT"'),
        lambda v: v.replace('rel="next"', "rel='next'"),
        lambda v: v.replace('; rel="next"', ';  rel = "next"'),
        lambda v: v.replace('; rel="next"', ';rel="prev next"'),
        lambda v: v.replace('; rel="next"', '; title="x"; rel="next"; type="y"'),
        lambda v: [v],
        lambda v: '<https://api.github.com/x?' + 'a' * 9000 + '>; rel="first", ' + v,
        lambda v: v.replace('?per_page', '?x=a,b&per_page'),
        lambda v: v.replace('?', '?' + '&'.join(f'p{k}=1' for k in range(25)) + '&'),
        lambda v: v + f', <{API_ROOT}/list?page=3&per_page=100>; rel="last"',
    ], ids=['plain', 'unquoted', 'upper-case', 'single-quoted', 'spaces', 'two-relations', 'other-parameters',
            'list-value', 'long-first-entry', 'comma-in-url', 'many-parameters', 'next-and-last'])
    def test_tolerated_spellings_reach_every_page(self, rewrite, cursor):
        items, complete = paginate(Paged(250, cursor=cursor, link=rewrite))
        assert (items, complete) == (list(range(250)), True)

    def test_header_name_in_any_case(self):
        assert paginate(Paged(250, header_name='Link')) == (list(range(250)), True)

    @pytest.mark.parametrize('rewrite', [
        lambda v: 'https://api.github.com/list?after=x; rel="next"',
        lambda v: '<https://api.github.com/list>; rel="next"',
        lambda v: '<>; rel="next"',
        lambda v: 'rel="next"',
        lambda v: [v, 7],
        lambda v: 7,
        lambda v: v.replace('next', 'last').replace('page=2', 'page=3'),
        lambda v: '<https://api.github.com/list?after=abc>; rel="last"',
    ], ids=['no-brackets', 'no-query', 'empty-target', 'bare-relation', 'mixed-list', 'not-text',
            'only-last-beyond', 'only-last-cursor'])
    def test_announced_page_that_cannot_be_followed_is_an_error(self, rewrite):
        requester = Paged(250, link=rewrite)
        with pytest.raises(ApiError):
            paginate(requester)
        assert len(requester.requests) == 1

    def test_last_relation_naming_the_current_page_ends_the_list(self):
        class LastPage:
            def requestJsonAndCheck(self, verb, url, parameters=None):
                link = (f'<{API_ROOT}/list?page=1&per_page=100>; rel="first", '
                        f'<{API_ROOT}/list?page=1&per_page=100>; rel="last"')
                return {'link': link}, list(range(100))

        assert paginate(LastPage()) == (list(range(100)), True)

    @pytest.mark.parametrize('cursor', [False, True])
    def test_full_page_whose_link_header_was_dropped_is_not_complete(self, cursor):
        # 250 items, but no response carries a Link header.
        requester = Paged(250, cursor=cursor, link=lambda v: None)
        items, complete = paginate(requester)
        assert (len(items), complete) == (100, False)
        assert [(r['per_page'], r['page']) for r in requester.requests] == [(100, 1), (50, 1)]

    @pytest.mark.parametrize('cursor', [False, True])
    @pytest.mark.parametrize('total, requests', [(100, 2), (99, 1), (200, 3), (250, 3)])
    def test_exactly_full_last_page_is_confirmed_with_one_request(self, total, requests, cursor):
        requester = Paged(total, cursor=cursor)
        assert paginate(requester) == (list(range(total)), True)
        assert len(requester.requests) == requests

    def test_confirmation_asks_for_the_first_half_of_the_same_page(self):
        requester = Paged(300)
        assert paginate(requester) == (list(range(300)), True)
        assert [(int(r['per_page']), int(r['page'])) for r in requester.requests] == [
            (100, 1), (100, 2), (100, 3), (50, 5)]

    def test_confirmation_counts_against_the_budget(self):
        api = GraphApi(Github(Paged(100)), max_calls=1)
        with pytest.raises(ApiError, match='limit of 1'):
            api.get_paginated('/list')

    def test_no_headers_at_all_falls_back_to_page_numbers(self):
        class Bare:
            requests = []

            def requestJsonAndCheck(self, verb, url, parameters=None):
                Bare.requests.append(parameters['page'])
                return {}, list(range(100)) if parameters['page'] < 3 else [1]

        items, complete = paginate(Bare())
        assert (len(items), complete, Bare.requests) == (201, True, [1, 2, 3])

    def test_requests_never_leave_the_path(self):
        class Hostile:
            urls = []

            def requestJsonAndCheck(self, verb, url, parameters=None):
                Hostile.urls.append(url)
                if len(Hostile.urls) == 1:
                    return {'link': '<https://evil.example/steal?page=2>; rel="next"'}, [1]
                return {'date': 'now'}, [2]

        paginate(Hostile())
        assert Hostile.urls == ['/list', '/list']


class TestAdvisoryListPagination:
    def _advisories(self, count):
        return [advisory('< 2.0.0', name=f'acme/tool{i}', ghsa=f'GHSA-aaaa-bbbb-{i:04d}') for i in range(count)]

    def _load(self, count, link=None):
        entries = self._advisories(count)

        class Endpoint(Paged):
            def requestJsonAndCheck(self, verb, url, parameters=None):
                headers, numbers = super().requestJsonAndCheck(verb, url, parameters)
                return headers, [entries[i] for i in numbers]

        graph = ActionGraph(actions={'acme/tool249@v1.0.0': action('acme/tool249@v1.0.0', M)})
        requester = Endpoint(count, cursor=True, link=link)
        original = requester.requestJsonAndCheck

        def routed(verb, url, parameters=None):
            if url != ADVISORIES:
                return {'content-type': 'application/json'}, [tag('v1.0.0', M)]
            return original(verb, url, parameters)

        requester.requestJsonAndCheck = routed
        return AdvisoryCheck().run(graph, GraphApi(Github(requester)))

    def test_the_last_advisory_is_found(self):
        assert outcome(self._load(250)) == COMPROMISED

    @pytest.mark.parametrize('link', [
        lambda v: None,
        lambda v: v.replace('next', 'last'),
        lambda v: '<https://api.github.com/advisories>; rel="next"',
    ], ids=['dropped', 'only-last', 'no-query'])
    def test_short_list_is_never_reported_clean(self, link):
        with pytest.raises(CheckError, match='advisory list'):
            self._load(250, link=link)

    def test_unquoted_relation_reaches_the_last_advisory(self):
        assert outcome(self._load(250, link=lambda v: v.replace('rel="next"', 'rel=next'))) == COMPROMISED


G = 'd' * 40
UNKNOWN = [(RULE_ADVISORY_VERSION_UNKNOWN, 'medium', None)]
UNLISTED = {'name': 'v0.0.1', 'commit': {}}   # a tag that cannot be attributed: the list is not complete


class TestStraddlingFloatingTag:
    """A partial tag that the range boundary splits: settled by a release
    tag outside an ordered range, not by another partial tag, and not next
    to an alias range whose floating tag the repository does not have."""

    @pytest.mark.parametrize('form', ['sha', 'floating tag', 'release', 'branch'])
    def test_alias_range_without_its_tag_stays_unverified(self, form):
        ref = {'sha': M, 'floating tag': 'v1.0', 'release': 'v1.0.9', 'branch': 'main'}[form]
        result = run([action(f'acme/tool@{ref}', M)], [advisory('= 1')],
                     {'acme/tool': [tag('v1.0', M), tag('v1.0.9', M)]})
        assert outcome(result) == UNVERIFIED and result.errors == []
        [finding] = result.findings
        assert finding['floating_tag'] == 'v1.0' and finding['release_versions'] == ['v1.0.9']

    @pytest.mark.parametrize('form', ['sha', 'floating tag', 'release', 'branch'])
    @pytest.mark.parametrize('malware', [True, False])
    @pytest.mark.parametrize('range_text, straddling, release', [
        ('<= 45.0.7', 'v45', 'v45.0.8'),
        ('>= 5, < 6.4.0', 'v6', 'v6.4.0'),
        ('>= 4.0.0, < 4.1.3', 'v4', 'v4.3.0'),
    ])
    def test_ordered_range_is_settled_by_a_release_outside_it(self, range_text, straddling, release, malware,
                                                              form):
        # A floating tag on the patched release is the normal case (the
        # tag-push attack on it is a documented limit).
        ref = {'sha': M, 'floating tag': straddling, 'release': release, 'branch': 'main'}[form]
        result = run([action(f'acme/tool@{ref}', M)], [advisory(range_text, malware=malware)],
                     {'acme/tool': [tag(straddling, M), tag(release, M)]})
        assert result.findings == [] and result.errors == []

    def test_wording_claims_only_what_is_known(self):
        result = run([action(f'acme/tool@{M}', M)], [advisory('= 1')],
                     {'acme/tool': [tag('v1.0', M), tag('v1.0.9', M)]})
        description = result.findings[0]['description']
        assert 'of which some are inside the affected range' in description
        assert 'stands only for' not in description

    def test_partial_decoy_does_not_rule_it_out_either(self):
        result = run([action(f'acme/tool@{M}', M)], [advisory('<= 45.0.7')],
                     {'acme/tool': [tag('v45', M), tag('v47', M)]})
        assert outcome(result) == UNKNOWN

    def test_straddling_tag_alone_is_still_version_unknown(self):
        result = run([action(f'acme/tool@{M}', M)], [advisory('<= 45.0.7')], {'acme/tool': [tag('v45', M)]})
        assert outcome(result) == UNKNOWN

    @pytest.mark.parametrize('ref', [M, 'v46', 'v46.0.1'])
    def test_tag_wholly_outside_the_range_stays_clean(self, ref):
        result = run([action(f'acme/tool@{ref}', M)], [advisory('<= 45.0.7')],
                     {'acme/tool': [tag('v46', M), tag('v46.0.1', M), tag('v45', G), tag('v45.0.7', G)]})
        assert result.findings == [] and result.errors == []

    def test_release_inside_the_range_still_wins(self):
        result = run([action(f'acme/tool@{M}', M)], [advisory('<= 45.0.7')],
                     {'acme/tool': [tag('v45', M), tag('v45.0.2', M), tag('v45.1.0', M)]})
        assert outcome(result) == COMPROMISED

    def test_partial_name_next_to_an_alias_whose_tag_exists_elsewhere(self):
        # v1 exists on another commit: "= 1" names that tag, not v1.0.
        result = run([action('acme/tool@v1.0.6', M)], [advisory('= 1')],
                     {'acme/tool': [tag('v1.0', M), tag('v1.0.6', M), tag('v1', G), tag('v1.5.0', G)]})
        assert result.findings == [] and result.errors == []

    def test_reviewdog_v1_0_stays_clean(self):
        tags = {'reviewdog/action-setup': [tag(name, commit) for name, commit in REVIEWDOG_TAGS]}
        for ref in ('v1.0', 'v1.0.6', REVIEWDOG_SHA['v1.0']):
            result = run([action(f'reviewdog/action-setup@{ref}', REVIEWDOG_SHA['v1.0'])],
                         [REVIEWDOG_ADVISORY], tags)
            assert result.findings == [] and result.errors == []


class TestAliasRangeWithoutTheFloatingTag:
    """'= 1' in a repository that has no tag v1 can only mean release 1.0.0."""

    @pytest.mark.parametrize('range_text, version, expected', [
        ('= 1', 'v1.0.0', True), ('= 1', '1.0.0.0', True), ('= 1.2', 'v1.2.0', True),
        ('= 1', 'v1.0.1', False), ('= 1', 'v1', False), ('= 1', 'v1.0', False),
        ('= 1.0.0', 'v1.0.0', False), ('<= 1', 'v1.0.0', False),
    ])
    def test_names_alias_release(self, range_text, version, expected):
        assert names_alias_release(parse_version(version), parse_range(range_text)) is expected

    @pytest.mark.parametrize('range_text, release', [('= 1', 'v1.0.0'), ('= 1.2', 'v1.2.0'), ('= 2', '2.0.0')])
    @pytest.mark.parametrize('by_sha', [False, True])
    def test_release_equal_by_zero_padding_matches(self, range_text, release, by_sha):
        ref = M if by_sha else release
        result = run([action(f'acme/tool@{ref}', M)], [advisory(range_text)],
                     {'acme/tool': [tag(release, M), tag('v3.0.0', G)]})
        assert outcome(result) == COMPROMISED
        assert result.findings[0]['matched_version'] == release

    def test_non_malware_advisory_is_known_vulnerable(self):
        result = run([action('acme/tool@v1.2.0', M)], [advisory('= 1.2', malware=False)],
                     {'acme/tool': [tag('v1.2.0', M)]})
        assert outcome(result) == [(RULE_KNOWN_VULNERABLE_ACTION, 'high', None)]

    @pytest.mark.parametrize('alias', ['v1', '1', 'V1'])
    def test_floating_tag_on_another_commit_keeps_the_release_clean(self, alias):
        result = run([action('acme/tool@v1.0.0', M)], [advisory('= 1')],
                     {'acme/tool': [tag('v1.0.0', M), tag(alias, G), tag('v1.5.0', G)]})
        assert result.findings == [] and result.errors == []

    def test_floating_tag_on_the_same_commit_stays_unverified(self):
        result = run([action('acme/tool@v1.0.0', M)], [advisory('= 1')],
                     {'acme/tool': [tag('v1.0.0', M), tag('v1', M)]})
        assert outcome(result) == UNVERIFIED

    def test_other_releases_are_not_matched(self):
        result = run([action('acme/tool@v1.0.1', M)], [advisory('= 1')], {'acme/tool': [tag('v1.0.1', M)]})
        assert result.findings == [] and result.errors == []

    @pytest.mark.parametrize('ref', ['v1.0.0', M])
    def test_incomplete_tag_list_fails_closed(self, ref):
        result = run([action(f'acme/tool@{ref}', M)], [advisory('= 1')],
                     {'acme/tool': [tag('v1.0.0', M), UNLISTED]})
        assert outcome(result) == UNKNOWN
        assert RULE_ADVISORY_VERSION_UNKNOWN in GATE_COVERAGE_GAP_RULE_IDS

    def test_incomplete_tag_list_that_shows_the_floating_tag_is_enough(self):
        result = run([action('acme/tool@v1.0.0', M)], [advisory('= 1')],
                     {'acme/tool': [tag('v1.0.0', M), tag('v1', G), UNLISTED]})
        assert result.findings == [] and result.errors == []

    def test_unresolved_commit_fails_closed(self):
        result = run([action('acme/tool@v1.0.0', '')], [advisory('= 1')], {})
        assert outcome(result) == UNKNOWN


def test_known_vulnerable_rule_is_unchanged_for_a_release_inside_the_range():
    result = run([action('acme/tool@v1.2.3', M)], [advisory('< 2.0.0', malware=False)],
                 {'acme/tool': [tag('v1.2.3', M)]})
    assert outcome(result) == [(RULE_KNOWN_VULNERABLE_ACTION, 'high', None)]
