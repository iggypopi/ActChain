# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Known-vulnerable and compromised action versions (advisory graph check)."""

from urllib.parse import urlencode

import pytest

from actchain.checks import ActionGraph, CheckError, GraphAction, GraphApi
from actchain.checks.advisories import AdvisoryCheck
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

SHA_A = 'a' * 40
SHA_B = 'b' * 40
SHA_C = 'c' * 40
SHA_D = 'd' * 40

API_ROOT = 'https://api.github.com'
ADVISORIES = '/advisories'


class StatusError(Exception):
    def __init__(self, status):
        super().__init__(f'secret response body, status {status}')
        self.status = status


class FakeRequester:
    """
    Stands in for PyGithub's requester and pages the way the real endpoints do.

    Every response carries headers (lower-cased names, as PyGithub returns
    them). A list is served ``per_page`` items at a time and a further page
    is announced only through the ``Link`` header: ``/advisories`` pages by
    an opaque ``after`` cursor and ignores ``page``; every other list pages
    by ``page`` and, as the real endpoint does, name the previous page on
    every page after the first. A single page that holds everything carries
    no ``Link`` header at all.

    A callable response gets the request parameters and may return
    ``(headers, data)`` to script the paging itself.
    """

    def __init__(self, responses):
        self.responses = responses
        self.requests = []

    def requestJsonAndCheck(self, verb, url, parameters=None):
        parameters = dict(parameters or {})
        self.requests.append((verb, url, parameters))
        response = self.responses.get(url)
        if callable(response):
            response = response(parameters)
        if isinstance(response, Exception):
            raise response
        if response is None:
            raise StatusError(404)
        if isinstance(response, tuple):
            return response
        if isinstance(response, list):
            return self._page(url, parameters, response)
        return self._headers(), response

    @staticmethod
    def _headers():
        return {'content-type': 'application/json; charset=utf-8', 'x-ratelimit-remaining': '4999'}

    def _page(self, url, parameters, listing):
        per_page = int(parameters.get('per_page', 30))
        if url == ADVISORIES:
            after = parameters.get('after')
            start = int(after[len('cursor-'):]) if after else 0
            following = {key: value for key, value in parameters.items() if key != 'page'}
            following['after'] = f'cursor-{start + per_page}'
        else:
            page = int(parameters.get('page', 1))
            start = (page - 1) * per_page
            following = dict(parameters, page=page + 1)
        headers = self._headers()
        if start + per_page < len(listing):
            headers['link'] = (f'<{API_ROOT}{url}?{urlencode(following)}>; rel="next", '
                               f'<{API_ROOT}{url}?per_page={per_page}>; rel="first"')
        elif url != ADVISORIES and start:
            previous = dict(parameters, page=int(parameters.get('page', 1)) - 1)
            headers['link'] = (f'<{API_ROOT}{url}?{urlencode(previous)}>; rel="prev", '
                               f'<{API_ROOT}{url}?per_page={per_page}&page=1>; rel="first"')
        return headers, listing[start:start + per_page]


class FakeGithub:
    def __init__(self, responses):
        self.requester = FakeRequester(responses)


def advisory(ghsa='GHSA-aaaa-bbbb-cccc', name='acme/tool', range_text='< 2.0.0', patched='2.0.0',
             severity='high', cwes=('CWE-78',), cve='CVE-2025-12345', summary='Command injection in tool',
             withdrawn=None, vulnerabilities=None):
    if vulnerabilities is None:
        vulnerabilities = [vuln(name, range_text, patched)]
    return {
        'ghsa_id': ghsa,
        'cve_id': cve,
        'html_url': f'https://github.com/advisories/{ghsa}',
        'summary': summary,
        'severity': severity,
        'withdrawn_at': withdrawn,
        'cwes': [{'cwe_id': cwe, 'name': 'x'} for cwe in cwes],
        'vulnerabilities': vulnerabilities,
    }


def vuln(name, range_text, patched='2.0.0', ecosystem='actions'):
    return {'package': {'ecosystem': ecosystem, 'name': name},
            'vulnerable_version_range': range_text, 'first_patched_version': patched}


def filler(count, start=0):
    """Advisories for repositories no test action comes from."""
    return [advisory(ghsa=f'GHSA-ffff-ffff-{i:04d}', name=f'filler/repo{i}') for i in range(start, start + count)]


def tag(name, sha):
    """One entry of the tag list. ``commit.sha`` is the commit the tag peels
    to (also for annotated tags), which is what the endpoint reports."""
    return {'name': name, 'commit': {'sha': sha, 'url': f'{API_ROOT}/repos/x/y/commits/{sha}'},
            'zipball_url': f'{API_ROOT}/repos/x/y/zipball/refs/tags/{name}', 'node_id': 'REF_x'}


def action(ref, sha=SHA_A, depth=0, repo_meta=None, workflows=()):
    return GraphAction(ref=ref, parsed=parse_action_ref(ref), commit_sha=sha, depth=depth,
                       action_type='javascript', raw_content='', content={},
                       repo_meta=repo_meta or {}, workflows=workflows)


def run(actions, advisories, tags=None, max_calls=400, extra_responses=None):
    """Run the check; ``tags`` maps "owner/repo" to a tag list (or an Exception)."""
    responses = {ADVISORIES: advisories}
    for repo, listing in (tags or {}).items():
        responses[f'/repos/{repo}/tags'] = listing
    responses.update(extra_responses or {})
    github = FakeGithub(responses)
    api = GraphApi(github, max_calls=max_calls)
    graph = ActionGraph(actions={a.ref: a for a in actions})
    result = AdvisoryCheck().run(graph, api)
    return result, github.requester.requests


def rules(result):
    return sorted(f['rule_id'] for f in result.findings)


def paths(requests):
    return [request[1] for request in requests]


class TestAdvisoryFetch:
    def test_fetched_once_with_the_ecosystem_filter(self):
        result, requests = run([action('acme/tool@v1.0.0'), action('other/thing@v1.0.0')],
                               [advisory()], {'acme/tool': []})
        advisory_requests = [r for r in requests if r[1] == ADVISORIES]
        assert len(advisory_requests) == 1
        assert advisory_requests[0][2] == {'ecosystem': 'actions', 'type': 'reviewed',
                                           'per_page': 100, 'page': 1}
        assert len(result.findings) == 1

    def test_no_request_at_all_for_an_empty_graph(self):
        result, requests = run([], StatusError(500))
        assert requests == []
        assert result.findings == [] and result.errors == []

    def test_fetch_failure_stops_the_check(self):
        with pytest.raises(CheckError) as excinfo:
            run([action('acme/tool@v1.0.0')], StatusError(503))
        assert 'advisory list' in str(excinfo.value)
        assert 'secret response body' not in str(excinfo.value)

    def test_exhausted_budget_stops_the_check(self):
        with pytest.raises(CheckError, match='limit of 0'):
            run([action('acme/tool@v1.0.0')], [advisory()], max_calls=0)

    def test_more_than_one_page_is_followed_by_cursor(self):
        # The advisory that matters is the 251st: reachable only through the
        # cursors, since the endpoint ignores page numbers.
        result, requests = run([action('acme/tool@v1.0.0')], filler(250) + [advisory()], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        advisory_requests = [r[2] for r in requests if r[1] == ADVISORIES]
        assert [r.get('after') for r in advisory_requests] == [None, 'cursor-100', 'cursor-200']
        assert all(r['ecosystem'] == 'actions' and r['type'] == 'reviewed' for r in advisory_requests)

    def test_exactly_one_full_page_is_complete(self):
        result, requests = run([action('acme/tool@v1.0.0')], filler(99) + [advisory()], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        # A full page without a Link header is ambiguous, so the first half
        # of it is requested once more to see that the endpoint does
        # announce further pages.
        advisory_requests = [r[2] for r in requests if r[1] == ADVISORIES]
        assert [(r['per_page'], r['page']) for r in advisory_requests] == [(100, 1), (50, 1)]

    def test_truncated_list_stops_the_check(self):
        with pytest.raises(CheckError, match='not fetched in full'):
            run([action('acme/tool@v9.0.0')], filler(501))

    def test_pagination_that_fails_midway_stops_the_check(self):
        def pages(params):
            if 'after' in params:
                raise StatusError(502)
            link = f'<{API_ROOT}{ADVISORIES}?ecosystem=actions&type=reviewed&per_page=100&after=abc>; rel="next"'
            return {'link': link}, filler(100)

        with pytest.raises(CheckError, match='could not fetch the GitHub advisory list') as excinfo:
            run([action('acme/tool@v1.0.0')], pages)
        assert 'secret response body' not in str(excinfo.value)

    def test_pagination_that_never_ends_stops_the_check(self):
        def pages(params):
            link = f'<{API_ROOT}{ADVISORIES}?ecosystem=actions&type=reviewed&per_page=100&after=abc>; rel="next"'
            return {'link': link}, filler(100)

        with pytest.raises(CheckError, match='not fetched in full'):
            run([action('acme/tool@v1.0.0')], pages)

    def test_empty_list_is_not_believed(self):
        with pytest.raises(CheckError, match='empty'):
            run([action('acme/tool@v1.0.0')], [])

    @pytest.mark.parametrize('response', [
        {'message': 'Not Found'},
        ['not an advisory'],
        [None],
        [{'ghsa_id': 'GHSA-aaaa-bbbb-cccc'}],
        [{'ghsa_id': 'GHSA-aaaa-bbbb-cccc', 'vulnerabilities': 'none'}],
        [{'vulnerabilities': []}],
        [{'ghsa_id': 'GHSA-\x1b[31m', 'vulnerabilities': []}],
        [{'ghsa_id': 42, 'vulnerabilities': []}],
    ])
    def test_unexpected_shape_stops_the_check(self, response):
        with pytest.raises(CheckError) as excinfo:
            run([action('acme/tool@v1.0.0')], response)
        assert '\x1b' not in str(excinfo.value)


class TestMatching:
    def test_vulnerable_full_version_as_written(self):
        result, _ = run([action('acme/tool@v1.4.2', workflows=('.github/workflows/ci.yml',))],
                        [advisory()], {'acme/tool': [tag('v1.4.2', SHA_A)]})
        assert result.errors == []
        [finding] = result.findings
        assert finding['rule_id'] == RULE_KNOWN_VULNERABLE_ACTION
        assert finding['severity'] == 'high'
        assert 'malicious' not in finding
        assert finding['matched_version'] == 'v1.4.2'
        assert finding['advisory'] == {
            'ghsa_id': 'GHSA-aaaa-bbbb-cccc',
            'cve_id': 'CVE-2025-12345',
            'url': 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc',
            'severity': 'high',
            'vulnerable_version_range': '< 2.0.0',
            'first_patched_version': '2.0.0',
        }
        assert finding['location'] == {'path': '.github/workflows/ci.yml', 'line': 0, 'column': 0}
        assert finding['action_ref'] == 'acme/tool@v1.4.2'
        assert 'GHSA-aaaa-bbbb-cccc' in finding['description']
        assert 'CVE-2025-12345' in finding['description']
        assert 'Command injection in tool' in finding['description']
        assert '2.0.0' in finding['recommendation']
        assert 'pin' in finding['recommendation']

    def test_patched_version_is_clean(self):
        result, _ = run([action('acme/tool@v2.0.0')], [advisory()], {'acme/tool': [tag('v2.0.0', SHA_A)]})
        assert result.findings == [] and result.errors == []

    def test_sha_pin_is_resolved_through_the_tag_on_that_commit(self):
        tags = [tag('v2.1.0', SHA_B), tag('v1.9.0', SHA_A), tag('v1.8.0', SHA_C)]
        result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory()], {'acme/tool': tags})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_KNOWN_VULNERABLE_ACTION
        assert finding['matched_version'] == 'v1.9.0'

    def test_sha_pin_on_a_patched_release_is_clean(self):
        tags = [tag('v2.1.0', SHA_B), tag('v1.9.0', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_B}', sha=SHA_B)], [advisory()], {'acme/tool': tags})
        assert result.findings == [] and result.errors == []

    def test_tag_commit_sha_is_compared_case_insensitively(self):
        result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory()],
                        {'acme/tool': [tag('v1.9.0', SHA_A.upper())]})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_any_tag_sharing_the_commit_counts(self):
        # Several releases can point at one commit (tj-actions/changed-files v45.0.5 - v45.0.9).
        tags = [tag('v45.0.9', SHA_A), tag('v45.0.8', SHA_A), tag('v45.0.7', SHA_A)]
        result, _ = run([action('acme/tool@v45.0.9')],
                        [advisory(range_text='<= 45.0.7', patched='46.0.1')], {'acme/tool': tags})
        [finding] = result.findings
        assert finding['matched_version'] == 'v45.0.7'

    def test_vulnerable_release_tag_is_not_hidden_by_a_higher_one_on_the_commit(self):
        tags = [tag('v99.0.0', SHA_A), tag('v1.2.3', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory(cwes=('CWE-506',))], {'acme/tool': tags})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_COMPROMISED_ACTION
        assert finding['matched_version'] == 'v1.2.3'

    def test_floating_tag_is_resolved_through_the_release_on_its_commit(self):
        tags = [tag('v1', SHA_A), tag('v1.9.0', SHA_A)]
        result, _ = run([action('acme/tool@v1')], [advisory()], {'acme/tool': tags})
        [finding] = result.findings
        assert finding['matched_version'] == 'v1.9.0'

    def test_floating_tag_on_a_patched_release_is_clean(self):
        tags = [tag('v4', SHA_A), tag('v4.3.0', SHA_A), tag('v4.1.2', SHA_B)]
        result, _ = run([action('acme/tool@v4')],
                        [advisory(range_text='>= 4.0.0, < 4.1.3', patched='4.1.3')], {'acme/tool': tags})
        assert result.findings == [] and result.errors == []

    def test_floating_tag_without_a_release_is_unknown_not_a_guess(self):
        tags = [tag('v4', SHA_A), tag('v4.1.2', SHA_B)]
        result, _ = run([action('acme/tool@v4')],
                        [advisory(range_text='>= 4.0.0, < 4.1.3', patched='4.1.3')], {'acme/tool': tags})
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN]

    def test_one_finding_per_advisory(self):
        advisories = [
            advisory(ghsa='GHSA-aaaa-aaaa-aaaa', range_text='< 2.0.0', severity='low'),
            advisory(ghsa='GHSA-bbbb-bbbb-bbbb', range_text='>= 1.0.0, <= 1.5.0', severity='critical'),
            advisory(ghsa='GHSA-cccc-cccc-cccc', range_text='< 1.0.0'),
        ]
        result, _ = run([action('acme/tool@v1.4.2')], advisories, {'acme/tool': []})
        found = {f['advisory']['ghsa_id']: f['severity'] for f in result.findings}
        assert found == {'GHSA-aaaa-aaaa-aaaa': 'low', 'GHSA-bbbb-bbbb-bbbb': 'critical'}

    def test_several_ranges_in_one_advisory_give_one_finding_for_the_matching_range(self):
        entry = advisory(vulnerabilities=[
            vuln('acme/tool', '>= 3.26.11, <= 3.28.2', '3.28.3'),
            vuln('acme/tool', '>= 2.26.11, < 3.0.0', None),
        ])
        result, _ = run([action('acme/tool@v2.27.0')], [entry], {'acme/tool': []})
        [finding] = result.findings
        assert finding['advisory']['vulnerable_version_range'] == '>= 2.26.11, < 3.0.0'
        assert finding['advisory']['first_patched_version'] is None

    def test_same_action_at_any_depth(self):
        result, _ = run([action('acme/tool@v1.0.0', depth=3)], [advisory()], {'acme/tool': []})
        [finding] = result.findings
        assert finding['location']['path'] == 'action_acme/tool@v1.0.0'

    def test_each_action_reference_is_evaluated_on_its_own(self):
        tags = [tag('v1.0.0', SHA_A), tag('v2.0.0', SHA_B)]
        result, requests = run(
            [action('acme/tool@v1.0.0'), action('acme/tool@v2.0.0', sha=SHA_B), action(f'acme/tool@{SHA_A}')],
            [advisory()], {'acme/tool': tags})
        assert sorted(f['action_ref'] for f in result.findings) == [f'acme/tool@{SHA_A}', 'acme/tool@v1.0.0']
        assert paths(requests).count('/repos/acme/tool/tags') == 1


class TestPartialReleaseNames:
    """Repositories whose releases are named v28, v6.5 or 88: the name
    denotes every release under it, which often settles a range."""

    COMPROMISED = advisory(ghsa='GHSA-mrrh-fwg8-r2c3', range_text='<= 45.0.7', patched='46.0.1',
                           cwes=('CWE-506',))

    @pytest.mark.parametrize('ref', ['v28', SHA_A, 'main'])
    def test_every_release_it_can_denote_is_affected(self, ref):
        tags = [tag('v47.0.0', SHA_B), tag('v28', SHA_A)]
        result, _ = run([action(f'acme/tool@{ref}')], [self.COMPROMISED], {'acme/tool': tags})
        assert result.errors == []
        [finding] = result.findings
        assert finding['rule_id'] == RULE_COMPROMISED_ACTION
        assert finding['malicious'] is True
        assert finding['matched_version'] == 'v28'

    @pytest.mark.parametrize('ref, range_text', [
        ('v5', '< 6'),
        ('88', '>= 87, < 90'),
        ('v13.1', '< 17'),
        ('v6.5', '>= 5, < 6.6.0'),
        ('v0.4', '< 0.5'),
        ('v2', '>= 2'),
        ('v2', '> 1.9.9'),
    ])
    def test_written_partial_release_inside_an_ordered_range(self, ref, range_text):
        entry = advisory(range_text=range_text)
        for sha in (SHA_A, ''):
            result, _ = run([action(f'acme/tool@{ref}', sha=sha)], [entry], {'acme/tool': [tag(ref, SHA_A)]})
            [finding] = result.findings
            assert finding['rule_id'] == RULE_KNOWN_VULNERABLE_ACTION
            assert finding['matched_version'] == ref

    @pytest.mark.parametrize('ref', ['v47', SHA_A, 'main'])
    def test_no_release_it_can_denote_is_affected(self, ref):
        tags = [tag('v47', SHA_A), tag('v28', SHA_B)]
        result, _ = run([action(f'acme/tool@{ref}')], [self.COMPROMISED], {'acme/tool': tags})
        assert result.findings == [] and result.errors == []

    @pytest.mark.parametrize('ref', ['v45', SHA_A, 'main'])
    def test_range_boundary_among_its_releases_is_unknown(self, ref):
        tags = [tag('v45', SHA_A), tag('v28', SHA_B)]
        result, _ = run([action(f'acme/tool@{ref}')], [self.COMPROMISED], {'acme/tool': tags})
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN]

    def test_boundary_case_is_settled_by_a_full_tag_on_the_commit(self):
        tags = [tag('v45', SHA_A), tag('v45.0.9', SHA_A)]
        result, _ = run([action('acme/tool@v45')], [self.COMPROMISED], {'acme/tool': tags})
        assert result.findings == [] and result.errors == []
        tags = [tag('v45', SHA_A), tag('v45.0.7', SHA_A)]
        result, _ = run([action('acme/tool@v45')], [self.COMPROMISED], {'acme/tool': tags})
        assert rules(result) == [RULE_COMPROMISED_ACTION]

    def test_each_advisory_is_settled_on_its_own(self):
        advisories = [advisory(ghsa='GHSA-aaaa-aaaa-aaaa', range_text='< 41'),
                      advisory(ghsa='GHSA-bbbb-bbbb-bbbb', range_text='>= 50.0.0, < 51.0.0'),
                      advisory(ghsa='GHSA-cccc-cccc-cccc', range_text='< 28.0.5')]
        result, _ = run([action('acme/tool@v28')], advisories, {'acme/tool': [tag('v28', SHA_A)]})
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN, RULE_KNOWN_VULNERABLE_ACTION]
        [known] = [f for f in result.findings if f['rule_id'] == RULE_KNOWN_VULNERABLE_ACTION]
        assert known['advisory']['ghsa_id'] == 'GHSA-aaaa-aaaa-aaaa'

    def test_partial_name_as_written_is_not_believed_with_an_unresolved_commit(self):
        result, _ = run([action('acme/tool@v47', sha='')], [self.COMPROMISED])
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN]


class TestPackageNames:
    def test_owner_and_repo_match_case_insensitively(self):
        result, _ = run([action('ACME/Tool@v1.0.0')], [advisory(name='Acme/TOOL')], {'ACME/Tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_repository_advisory_covers_actions_in_subpaths(self):
        result, _ = run([action('acme/tool/init@v1.0.0')], [advisory()], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_subpath_advisory_covers_only_that_subpath(self):
        result, requests = run(
            [action('acme/tool/slim@v1.0.0'), action('acme/tool/slim/deep@v1.0.0'),
             action('acme/tool@v1.0.0'), action('acme/tool/other@v1.0.0')],
            [advisory(name='acme/tool/slim')], {'acme/tool': []})
        assert sorted(f['action_ref'] for f in result.findings) == [
            'acme/tool/slim/deep@v1.0.0', 'acme/tool/slim@v1.0.0']

    def test_advisory_listed_for_repository_and_subpath_is_reported_once(self):
        entry = advisory(vulnerabilities=[vuln('acme/tool', '< 2.0.0'), vuln('acme/tool/slim', '< 2.0.0')])
        result, _ = run([action('acme/tool/slim@v1.0.0')], [entry], {'acme/tool': []})
        assert len(result.findings) == 1

    def test_renamed_repository_matches_by_canonical_name(self):
        result, requests = run(
            [action('old-owner/old-name@v1.0.0', repo_meta={'full_name': 'Acme/Tool'})],
            [advisory()], {'old-owner/old-name': [tag('v1.0.0', SHA_A)]})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        # Tags are listed under the name as written so the request is shared with other checks.
        assert '/repos/old-owner/old-name/tags' in paths(requests)

    def test_advisory_under_the_old_name_still_matches_after_a_rename(self):
        result, _ = run([action('acme/tool@v1.0.0', repo_meta={'full_name': 'new-owner/new-name'})],
                        [advisory()], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    @pytest.mark.parametrize('full_name', [None, 42, '', 'not a repo', 'a/b/c', 'a/b@v1', '../../etc', ['a/b']])
    def test_odd_canonical_name_is_ignored(self, full_name):
        result, _ = run([action('acme/tool@v2.0.0', repo_meta={'full_name': full_name})],
                        [advisory()], {'acme/tool': []})
        assert result.findings == [] and result.errors == []

    def test_url_style_package_name_is_understood(self):
        entry = advisory(name='https://github.com/pytorch/pytorch/.github/actions/filter-test-configs',
                         range_text='< 2.0.1', patched=None)
        result, _ = run([action('pytorch/pytorch/.github/actions/filter-test-configs@v2.0.0'),
                         action('pytorch/pytorch/.github/actions/other@v2.0.0')],
                        [entry], {'pytorch/pytorch': []})
        assert [f['action_ref'] for f in result.findings] == [
            'pytorch/pytorch/.github/actions/filter-test-configs@v2.0.0']

    @pytest.mark.parametrize('name', [
        'acme/tool/', ' acme/tool ', 'acme/tool.git', 'acme/tool.git ', 'github.com/acme/tool',
        'http://github.com/acme/tool', 'https://github.com/acme/tool/', 'HTTPS://GITHUB.COM/Acme/Tool.git',
    ])
    def test_usual_ways_of_writing_a_repository_are_understood(self, name):
        result, _ = run([action('acme/tool@v1.0.0')], [advisory(name=name)], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        assert result.errors == []

    @pytest.mark.parametrize('ecosystem', ['Actions', 'ACTIONS', ' actions '])
    def test_ecosystem_is_matched_whatever_its_case(self, ecosystem):
        entry = advisory(vulnerabilities=[vuln('acme/tool', '< 2.0.0', ecosystem=ecosystem)])
        result, _ = run([action('acme/tool@v1.0.0')], [entry], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    @pytest.mark.parametrize('name', [
        None, 42, '', 'tool', 'acme', 'acme/tool@v1', 'acme/tool v1', 'http://evil.example/acme/tool',
        'docker://acme/tool', './acme/tool', '${{ x }}/tool', 'acme/tool\x1b[31m', ['acme/tool'],
        'https://github.com/acme/tool/tree/main/sub', 'https://github.com/acme/tool/blob/main/action.yml',
        'acme/..', 'https://github.com/acme',
    ])
    def test_package_name_that_cannot_be_interpreted_is_an_error(self, name):
        result, requests = run([action('acme/tool@v1.0.0')],
                               [advisory(name=name, cwes=('CWE-506',)),
                                advisory(ghsa='GHSA-zzzz-zzzz-zzzz', name='other/thing')])
        assert result.findings == []
        [(item, message)] = result.errors
        assert item == 'GHSA-aaaa-bbbb-cccc'
        assert 'GHSA-aaaa-bbbb-cccc' in message
        assert 'could not be interpreted' in message
        assert '\x1b' not in message and 'evil.example' not in message
        assert all(r[1] == ADVISORIES for r in requests)

    def test_unreadable_package_next_to_a_readable_one_reports_both(self):
        entry = advisory(vulnerabilities=[vuln('acme/tool@v1', '< 9.0.0'), vuln('acme/tool', '< 2.0.0')])
        result, _ = run([action('acme/tool@v1.0.0')], [entry], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        assert [item for item, _ in result.errors] == ['GHSA-aaaa-bbbb-cccc']

    def test_errors_for_unreadable_packages_are_bounded(self):
        advisories = [advisory(ghsa=f'GHSA-aaaa-bbbb-{i:04d}', name='not a name') for i in range(60)]
        result, _ = run([action('acme/tool@v1.0.0')], advisories)
        assert len(result.errors) == 21
        assert '40 more advisories' in result.errors[-1][1]

    def test_unreadable_package_of_a_withdrawn_advisory_is_ignored(self):
        result, _ = run([action('acme/tool@v1.0.0')],
                        [advisory(name='not a name', withdrawn='2026-01-01T00:00:00Z'),
                         advisory(ghsa='GHSA-zzzz-zzzz-zzzz', name='x/y')])
        assert result.findings == [] and result.errors == []

    def test_other_ecosystems_are_ignored(self):
        entry = advisory(vulnerabilities=[vuln('acme/tool', '< 9.0.0', ecosystem='npm'),
                                          vuln('acme/tool', '< 9.0.0', ecosystem='pip'),
                                          vuln('not a name', '< 9.0.0', ecosystem='go'),
                                          vuln('acme/tool', '< 1.0.0', ecosystem='actions')])
        result, _ = run([action('acme/tool@v1.5.0')], [entry], {'acme/tool': []})
        assert result.findings == [] and result.errors == []

    def test_withdrawn_advisory_is_ignored(self):
        result, requests = run(
            [action('acme/tool@v1.0.0')],
            [advisory(withdrawn='2026-01-01T00:00:00Z'), advisory(ghsa='GHSA-zzzz-zzzz-zzzz', name='x/y')])
        assert result.findings == [] and result.errors == []
        # No live advisory for the repository: its tags are not listed.
        assert all(r[1] == ADVISORIES for r in requests)

    def test_no_tag_lookup_for_repositories_without_advisories(self):
        actions = [action(f'clean/repo{i}@main', sha=SHA_B) for i in range(50)]
        result, requests = run(actions, [advisory()])
        assert result.findings == [] and result.errors == []
        assert len(requests) == 1

    @pytest.mark.parametrize('entry', [None, 'x', 42, {}, {'package': None}, {'package': 'acme/tool'},
                                       {'package': {'name': 'acme/tool'}},
                                       {'package': {'name': 'acme/tool', 'ecosystem': None}}])
    def test_malformed_vulnerability_entries_are_an_error_and_hide_nothing(self, entry):
        result, _ = run([action('acme/tool@v1.0.0')],
                        [advisory(vulnerabilities=[entry, vuln('acme/tool', '< 2.0.0')])], {'acme/tool': []})
        assert len(result.findings) == 1
        [(item, message)] = result.errors
        assert item == 'GHSA-aaaa-bbbb-cccc'
        assert 'could not be interpreted' in message


class TestFormerRepositoryNames:
    """An advisory keeps the repository name it was filed under; the
    workflow may use the name the repository has today."""

    OLD = '/repos/some-natalie/ghas-to-csv'
    ENTRY = advisory(ghsa='GHSA-634p-93h9-92vh', name='some-natalie/ghas-to-csv', range_text='< 1',
                     patched='1', severity='medium')

    def _run(self, ref='advanced-security/ghas-to-csv@v0.4.0', lookup=None, repo_meta=None, **kwargs):
        if lookup is None:
            lookup = {'id': 1, 'name': 'ghas-to-csv', 'full_name': 'advanced-security/ghas-to-csv'}
        if repo_meta is None:
            repo_meta = {'full_name': 'advanced-security/ghas-to-csv'}
        return run([action(ref, repo_meta=repo_meta)], [self.ENTRY, advisory()],
                   {'advanced-security/ghas-to-csv': [tag('v0.4.0', SHA_A)]},
                   extra_responses={self.OLD: lookup}, **kwargs)

    @pytest.mark.parametrize('ref', ['advanced-security/ghas-to-csv@v0.4.0',
                                     f'advanced-security/ghas-to-csv@{SHA_A}',
                                     'Advanced-Security/GHAS-to-CSV@v0.4.0'])
    def test_advisory_under_the_old_name_covers_the_current_name(self, ref):
        tags_repo = ref.split('@')[0]
        result, requests = run([action(ref, repo_meta={'full_name': 'advanced-security/ghas-to-csv'})],
                               [self.ENTRY, advisory()], {tags_repo: [tag('v0.4.0', SHA_A)]},
                               extra_responses={self.OLD: {'full_name': 'advanced-security/ghas-to-csv'}})
        assert result.errors == []
        [finding] = result.findings
        assert finding['rule_id'] == RULE_KNOWN_VULNERABLE_ACTION
        assert finding['advisory']['ghsa_id'] == 'GHSA-634p-93h9-92vh'
        assert paths(requests).count(self.OLD) == 1

    def test_canonical_name_is_compared_case_insensitively(self):
        result, _ = self._run(lookup={'full_name': 'Advanced-Security/GHAS-To-CSV'})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_matches_without_repository_metadata_through_the_name_as_written(self):
        result, _ = self._run(repo_meta={})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_subpath_advisory_under_the_old_name(self):
        entry = advisory(name='old-owner/tool/slim')
        result, _ = run([action('acme/tool/slim@v1.0.0'), action('acme/tool/other@v1.0.0')], [entry],
                        {'acme/tool': []}, extra_responses={'/repos/old-owner/tool': {'full_name': 'acme/tool'}})
        assert [f['action_ref'] for f in result.findings] == ['acme/tool/slim@v1.0.0']

    def test_looked_up_once_however_many_actions_share_the_name(self):
        actions = [action(f'advanced-security/ghas-to-csv/sub{i}@v0.4.0') for i in range(20)]
        result, requests = run(actions, [self.ENTRY], {'advanced-security/ghas-to-csv': []},
                               extra_responses={self.OLD: {'full_name': 'advanced-security/ghas-to-csv'}})
        assert len(result.findings) == 20
        assert paths(requests).count(self.OLD) == 1

    def test_unrelated_repository_with_the_same_name_does_not_match(self):
        result, requests = self._run(lookup={'full_name': 'some-natalie/ghas-to-csv'})
        assert result.findings == [] and result.errors == []
        assert self.OLD in paths(requests)

    def test_name_that_no_longer_resolves_does_not_match(self):
        result, _ = run([action('advanced-security/ghas-to-csv@v0.4.0')], [self.ENTRY],
                        {'advanced-security/ghas-to-csv': []})
        assert result.findings == [] and result.errors == []

    def test_failed_lookup_is_an_error_not_a_clean_result(self):
        result, _ = self._run(lookup=StatusError(500))
        assert result.findings == []
        [(item, message)] = result.errors
        assert item == 'advanced-security/ghas-to-csv@v0.4.0'
        assert 'some-natalie/ghas-to-csv' in message
        assert 'earlier name' in message
        assert '500' in message
        assert 'secret response body' not in message

    @pytest.mark.parametrize('lookup', [[], 'moved', {'message': 'x'}, {'full_name': None}, {'full_name': 42},
                                        {'full_name': 'a/b/c'}, {'full_name': 'a/b\x1b[31m'}])
    def test_odd_lookup_response_is_an_error(self, lookup):
        result, _ = self._run(lookup=lookup)
        assert result.findings == []
        [(item, message)] = result.errors
        assert 'unexpected response' in message
        assert '\x1b' not in message

    def test_exhausted_budget_is_an_error_for_the_action(self):
        result, requests = self._run(max_calls=1)
        assert result.findings == []
        assert [item for item, _ in result.errors] == ['advanced-security/ghas-to-csv@v0.4.0']
        assert 'limit of 1' in result.errors[0][1]
        assert len(requests) == 1

    def test_lookups_are_capped_and_the_rest_is_an_error(self):
        advisories = [advisory(ghsa=f'GHSA-aaaa-bbbb-{i:04d}', name=f'owner{i:02d}/tool') for i in range(40)]
        lookups = {f'/repos/owner{i:02d}/tool': {'full_name': f'owner{i:02d}/tool'} for i in range(40)}
        result, requests = run([action('acme/tool@v1.0.0'), action('acme/tool/sub@v1.0.0')], advisories,
                               extra_responses=lookups)
        assert len([path for path in paths(requests) if path != ADVISORIES]) == 30
        assert result.findings == []
        assert sorted(item for item, _ in result.errors) == ['acme/tool/sub@v1.0.0', 'acme/tool@v1.0.0']
        message = result.errors[0][1]
        assert 'limit of 30' in message
        assert 'owner30/tool, owner31/tool, owner32/tool and 7 more' in message

    def test_no_lookup_when_the_owner_and_name_already_match(self):
        result, requests = run([action('acme/tool@v2.0.0'), action('other/thing@v1.0.0')],
                               [advisory(), advisory(ghsa='GHSA-zzzz-zzzz-zzzz', name='elsewhere/unrelated')],
                               {'acme/tool': []})
        assert result.findings == [] and result.errors == []
        assert paths(requests) == [ADVISORIES, '/repos/acme/tool/tags']


class TestCompromised:
    REVIEWDOG = advisory(ghsa='GHSA-qmg3-hpqr-gqvc', name='reviewdog/action-setup', range_text='= 1',
                         patched=None, cwes=('CWE-506',))
    REVIEWDOG_TAGS = {'reviewdog/action-setup': [tag('v1.5.0', SHA_A), tag('v1.5', SHA_A), tag('v1', SHA_A)]}

    def test_malicious_code_advisory_is_critical_and_flagged(self):
        entry = advisory(ghsa='GHSA-mrrh-fwg8-r2c3', cve='CVE-2025-30066', name='tj-actions/changed-files',
                         range_text='<= 45.0.7', patched='46.0.1', severity='high', cwes=('CWE-506',))
        result, _ = run([action('tj-actions/changed-files@v45.0.7')], [entry],
                        {'tj-actions/changed-files': [tag('v45.0.7', SHA_A)]})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_COMPROMISED_ACTION
        assert finding['severity'] == 'critical'
        assert finding['malicious'] is True
        assert finding['advisory']['severity'] == 'high'
        assert finding['advisory']['first_patched_version'] == '46.0.1'
        assert 'lists this version' in finding['description']
        assert 'compromised' in finding['description']
        assert 'was not analysed' in finding['description']
        assert '46.0.1' in finding['recommendation']
        assert 'rotate' in finding['recommendation']

    def test_cwe_506_among_other_cwes_counts(self):
        result, _ = run([action('acme/tool@v1.0.0')], [advisory(cwes=('CWE-78', 'CWE-506'))], {'acme/tool': []})
        assert rules(result) == [RULE_COMPROMISED_ACTION]

    def test_patched_release_of_a_once_compromised_action_is_clean(self):
        entry = advisory(range_text='<= 45.0.7', patched='46.0.1', cwes=('CWE-506',))
        result, _ = run([action('acme/tool@v46.0.1')], [entry], {'acme/tool': [tag('v46.0.1', SHA_A)]})
        assert result.findings == [] and result.errors == []

    def test_floating_tag_named_by_an_equality_advisory(self):
        # The reviewdog/action-setup advisory: range "= 1", no patched
        # version. The commit carries no other version tag than v1.
        result, _ = run([action('reviewdog/action-setup@v1')], [self.REVIEWDOG],
                        {'reviewdog/action-setup': [tag('v1', SHA_A)]})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_COMPROMISED_ACTION
        assert finding['matched_version'] == 'v1'
        assert finding['advisory']['first_patched_version'] is None
        assert 'no patched version' in finding['recommendation']
        assert 'remove' in finding['recommendation']

    def test_sha_pin_carrying_only_the_floating_tag_is_flagged(self):
        entry = advisory(range_text='= 1', patched=None, cwes=('CWE-506',))
        result, _ = run([action(f'acme/tool@{SHA_A}')], [entry], {'acme/tool': [tag('v1', SHA_A)]})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_COMPROMISED_ACTION
        assert finding['matched_version'] == 'v1'


class TestFloatingTag:
    """A partial (floating) tag an advisory covers shares the commit with a
    release the advisory does not cover: ActChain cannot tell whether the
    commit is the one the advisory describes."""

    def _assert_note(self, result, alias='v1', releases=('v1.5.0',), ghsa='GHSA-qmg3-hpqr-gqvc',
                     malware=True, alias_range=True):
        assert result.errors == []
        [finding] = result.findings
        if malware:
            assert finding['rule_id'] == RULE_COMPROMISED_UNVERIFIED
            assert finding['severity'] == 'high'
            assert finding['malicious'] is False
            assert 'reports embedded malicious code (CWE-506)' in finding['description']
            assert 'missing coverage' in finding['description']
        else:
            assert finding['rule_id'] == RULE_ADVISORY_FLOATING_TAG
            assert finding['severity'] == 'medium'
            assert 'malicious' not in finding
            assert 'CWE-506' not in finding['description']
        assert finding['floating_tag'] == alias
        assert finding['release_versions'] == list(releases)
        assert finding['advisory']['ghsa_id'] == ghsa
        assert ghsa in finding['description']
        if alias_range:
            assert (f'cannot tell whether this commit is the one the advisory describes: {alias} is '
                    f'listed by the advisory and points at this commit, which also carries release '
                    f'{", ".join(releases)} outside the affected range') in finding['description']
        else:
            assert 'cannot tell whether this commit is one of the releases' in finding['description']
            assert f'the tag {alias} points at this commit' in finding['description']
            assert f'also carries release {", ".join(releases)} outside that range' in finding['description']
            assert 'listed by the advisory' not in finding['description']
        # Nothing is asserted about what the tag pointed at in the past.
        assert 'when the advisory was published' not in finding['description']
        assert 'Read the advisory to confirm' in finding['recommendation']
        assert f'not by the floating tag {alias}' in finding['recommendation']
        return finding

    @pytest.mark.parametrize('ref', ['v1', 'v1.5.0', 'v1.5', SHA_A, 'main'])
    def test_same_commit_same_outcome_however_it_is_referenced(self, ref):
        result, _ = run([action(f'reviewdog/action-setup@{ref}')], [TestCompromised.REVIEWDOG],
                        TestCompromised.REVIEWDOG_TAGS)
        finding = self._assert_note(result)
        assert finding['action_ref'] == f'reviewdog/action-setup@{ref}'

    def test_only_the_malware_variant_stands_for_missing_coverage(self):
        assert RULE_ADVISORY_FLOATING_TAG not in MALICIOUS_RULE_IDS
        assert RULE_ADVISORY_FLOATING_TAG not in GATE_COVERAGE_GAP_RULE_IDS
        assert RULE_COMPROMISED_UNVERIFIED not in MALICIOUS_RULE_IDS
        assert RULE_COMPROMISED_UNVERIFIED in GATE_COVERAGE_GAP_RULE_IDS

    @pytest.mark.parametrize('ref', [SHA_A, 'main', 'v1', 'v99.0.0'])
    def test_unrelated_full_tag_next_to_the_listed_alias_is_not_silent(self, ref):
        entry = advisory(range_text='= 1', patched=None, cwes=('CWE-506',))
        tags = [tag('v1', SHA_A), tag('v99.0.0', SHA_A)]
        result, _ = run([action(f'acme/tool@{ref}')], [entry], {'acme/tool': tags})
        self._assert_note(result, releases=('v99.0.0',), ghsa='GHSA-aaaa-bbbb-cccc')

    @pytest.mark.parametrize('ref', [SHA_A, 'main', 'v1', 'v99.0.0'])
    def test_alias_inside_an_ordered_range_next_to_an_unrelated_full_tag(self, ref):
        tags = [tag('v99.0.0', SHA_A), tag('v1', SHA_A), tag('v1.4', SHA_A)]
        result, _ = run([action(f'acme/tool@{ref}')], [advisory(cwes=('CWE-506',))], {'acme/tool': tags})
        self._assert_note(result, releases=('v99.0.0',), ghsa='GHSA-aaaa-bbbb-cccc', alias_range=False)

    @pytest.mark.parametrize('range_text, alias_range', [('= 1', True), ('< 2.0.0', False)])
    def test_advisory_without_malware_gets_the_non_blocking_note(self, range_text, alias_range):
        tags = [tag('v1', SHA_A), tag('v99.0.0', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory(range_text=range_text, patched=None)],
                        {'acme/tool': tags})
        self._assert_note(result, releases=('v99.0.0',), ghsa='GHSA-aaaa-bbbb-cccc', malware=False,
                          alias_range=alias_range)

    def test_one_note_per_action_and_advisory(self):
        advisories = [advisory(ghsa='GHSA-aaaa-aaaa-aaaa', range_text='= 1', patched=None),
                      advisory(ghsa='GHSA-bbbb-bbbb-bbbb', range_text='< 2')]
        tags = [tag('v99.0.0', SHA_A), tag('v1', SHA_A), tag('1', SHA_A), tag('v1.4', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_A}'), action('acme/tool@main')], advisories,
                        {'acme/tool': tags})
        assert result.errors == []
        assert set(rules(result)) == {RULE_ADVISORY_FLOATING_TAG}
        assert len(result.findings) == 4
        assert sorted((f['action_ref'], f['advisory']['ghsa_id']) for f in result.findings) == sorted(
            (ref, ghsa) for ref in (f'acme/tool@{SHA_A}', 'acme/tool@main')
            for ghsa in ('GHSA-aaaa-aaaa-aaaa', 'GHSA-bbbb-bbbb-bbbb'))

    def test_alias_of_a_release_inside_the_range_is_the_ordinary_finding(self):
        tags = [tag('v1', SHA_A), tag('v1.5.0', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory()], {'acme/tool': tags})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_alias_the_range_only_partly_covers_is_no_note(self):
        tags = [tag('v4', SHA_A), tag('v4.3.0', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_A}')],
                        [advisory(range_text='>= 4.0.0, < 4.1.3', patched='4.1.3')], {'acme/tool': tags})
        assert result.findings == [] and result.errors == []

    def test_note_does_not_stand_in_for_an_incomplete_tag_list(self):
        entry = advisory(range_text='= 1', patched=None, cwes=('CWE-506',))
        tags = [tag('v1', SHA_A), tag('v99.0.0', SHA_A), {'name': 'v0.0.1', 'commit': None}]
        result, _ = run([action(f'acme/tool@{SHA_A}')], [entry], {'acme/tool': tags})
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN, RULE_COMPROMISED_UNVERIFIED]


class TestVersionUnknown:
    ADVISORIES = [advisory(ghsa='GHSA-aaaa-aaaa-aaaa'), advisory(ghsa='GHSA-bbbb-bbbb-bbbb', range_text='< 1.0.0')]

    def _assert_unknown(self, result, count=2):
        assert result.errors == []
        [finding] = result.findings
        assert finding['rule_id'] == RULE_ADVISORY_VERSION_UNKNOWN
        assert finding['severity'] == 'medium'
        assert 'malicious' not in finding
        assert finding['advisory_count'] == count
        assert f'{count} security advisor' in finding['description']
        return finding

    def test_rule_counts_as_missing_coverage_for_the_gate(self):
        assert RULE_ADVISORY_VERSION_UNKNOWN in GATE_COVERAGE_GAP_RULE_IDS

    def test_branch_reference(self):
        result, _ = run([action('acme/tool@main')], self.ADVISORIES, {'acme/tool': [tag('v1.0.0', SHA_B)]})
        finding = self._assert_unknown(result)
        assert SHA_A in finding['description']

    def test_untagged_commit(self):
        result, _ = run([action(f'acme/tool@{SHA_A}')], self.ADVISORIES, {'acme/tool': [tag('v1.0.0', SHA_B)]})
        self._assert_unknown(result)

    def test_only_partial_tags_the_ranges_split(self):
        advisories = [advisory(ghsa='GHSA-aaaa-aaaa-aaaa', range_text='< 1.4.2'),
                      advisory(ghsa='GHSA-bbbb-bbbb-bbbb', range_text='< 1.0.0')]
        tags = [tag('v1', SHA_A), tag('v1.4', SHA_A), tag('v1.0.0', SHA_B)]
        result, _ = run([action('acme/tool@v1')], advisories, {'acme/tool': tags})
        self._assert_unknown(result)

    def test_only_suffixed_or_prefixed_tags_on_the_commit(self):
        tags = [tag('v1.0.0-rc1', SHA_A), tag('v1.0.0-node20', SHA_A), tag('tool/v1.0.0', SHA_A),
                tag('tool-v1.0.0', SHA_A), tag('latest', SHA_A)]
        result, _ = run([action('acme/tool@v1.0.0-rc1')], self.ADVISORIES, {'acme/tool': tags})
        self._assert_unknown(result)

    def test_unresolved_commit_is_unknown_without_a_tag_lookup(self):
        result, requests = run([action('acme/tool@main', sha='')], self.ADVISORIES)
        finding = self._assert_unknown(result)
        assert 'could not be resolved' in finding['description']
        assert all(r[1] == ADVISORIES for r in requests)

    def test_unresolved_commit_with_a_vulnerable_version_as_written_is_reported(self):
        result, _ = run([action('acme/tool@v1.2.3', sha='')], self.ADVISORIES)
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_unresolved_commit_with_a_patched_version_as_written_is_clean(self):
        result, _ = run([action('acme/tool@v2.0.0', sha='')], self.ADVISORIES)
        assert result.findings == [] and result.errors == []

    def test_text_says_how_many_advisories_report_a_compromised_release(self):
        advisories = self.ADVISORIES + [advisory(ghsa='GHSA-cccc-cccc-cccc', cwes=('CWE-506',))]
        result, _ = run([action('acme/tool@main')], advisories, {'acme/tool': []})
        finding = self._assert_unknown(result, count=3)
        assert finding['compromised_advisory_count'] == 1
        assert ('3 security advisories for acme/tool, 1 of which reports a release compromised with '
                'embedded malicious code (CWE-506)') in finding['description']

    def test_text_says_when_no_advisory_reports_a_compromised_release(self):
        result, _ = run([action('acme/tool@main')], self.ADVISORIES, {'acme/tool': []})
        finding = self._assert_unknown(result)
        assert finding['compromised_advisory_count'] == 0
        assert 'none of which reports a compromised release (CWE-506)' in finding['description']

    def test_singular_wording(self):
        result, _ = run([action('acme/tool@main')], [advisory()], {'acme/tool': []})
        finding = self._assert_unknown(result, count=1)
        assert '1 security advisory for' in finding['description']

    def test_not_emitted_when_an_advisory_matched(self):
        entry = advisory(range_text='= 1', patched=None)
        result, _ = run([action('acme/tool@v1')], [entry], {'acme/tool': [tag('v1', SHA_A)]})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]

    def test_emitted_next_to_a_match_when_another_advisory_stays_open(self):
        advisories = [advisory(ghsa='GHSA-aaaa-aaaa-aaaa', range_text='= 1', patched=None, severity='low'),
                      advisory(ghsa='GHSA-bbbb-bbbb-bbbb', range_text='< 1.4.2', severity='critical')]
        result, _ = run([action('acme/tool@v1')], advisories, {'acme/tool': [tag('v1', SHA_A)]})
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN, RULE_KNOWN_VULNERABLE_ACTION]

    def test_never_clean_when_the_version_is_undetermined(self):
        refs = ['main', 'release/1.x', 'v1.0.0-beta', SHA_A, SHA_A[:7]]
        advisories = self.ADVISORIES + [advisory(ghsa='GHSA-cccc-cccc-cccc', range_text='< 1.4.2')]
        refs += ['v1', 'v1.4']
        result, _ = run([action(f'acme/tool@{ref}') for ref in refs], advisories, {'acme/tool': []})
        assert result.errors == []
        unknown = [f['action_ref'] for f in result.findings if f['rule_id'] == RULE_ADVISORY_VERSION_UNKNOWN]
        assert sorted(unknown) == sorted(f'acme/tool@{ref}' for ref in refs)


class TestLargeTagLists:
    """The shared tag listing stops after three pages; repositories with
    advisories are listed further before anything is concluded."""

    ADVISORIES = TestVersionUnknown.ADVISORIES
    TAGS = '/repos/acme/tool/tags'

    @staticmethod
    def _other_tags(count):
        return [tag(f'v99.{i}.0', SHA_B) for i in range(count)]

    def test_release_tag_beyond_the_shared_pages_is_found(self):
        # 379 tags, as tj-actions/changed-files has; the release is the 350th.
        tags = self._other_tags(349) + [tag('v1.2.3', SHA_A)] + self._other_tags(29)
        result, requests = run([action(f'acme/tool@{SHA_A}')], [advisory(cwes=('CWE-506',))], {'acme/tool': tags})
        assert result.errors == []
        [finding] = result.findings
        assert finding['rule_id'] == RULE_COMPROMISED_ACTION
        assert finding['matched_version'] == 'v1.2.3'
        tag_requests = [r[2] for r in requests if r[1] == self.TAGS]
        # Three shared pages, then only the one that was missing.
        assert [int(r['page']) for r in tag_requests] == [1, 2, 3, 4]
        assert tag_requests[0] == {'per_page': 100, 'page': 1}

    def test_out_of_range_tag_in_view_does_not_hide_a_release_tag_beyond_it(self):
        tags = [tag('v99.999.0', SHA_A)] + self._other_tags(299) + [tag('v1.2.3', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory(cwes=('CWE-506',))], {'acme/tool': tags})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_COMPROMISED_ACTION
        assert finding['matched_version'] == 'v1.2.3'

    def test_complete_after_further_pages_is_clean(self):
        tags = self._other_tags(450) + [tag('v2.0.0', SHA_A)]
        result, _ = run([action(f'acme/tool@{SHA_A}')], self.ADVISORIES, {'acme/tool': tags})
        assert result.findings == [] and result.errors == []

    @pytest.mark.parametrize('ref', [SHA_A, 'main', 'v99'])
    def test_list_that_stays_incomplete_is_never_clean(self, ref):
        # v99.999.0 is in view and outside every range; 1001 tags are more
        # than are ever listed, so another tag may name the commit too.
        tags = [tag('v99.999.0', SHA_A), tag('v99', SHA_A)] + self._other_tags(999)
        result, requests = run([action(f'acme/tool@{ref}')], self.ADVISORIES, {'acme/tool': tags})
        assert result.errors == []
        [finding] = result.findings
        assert finding['rule_id'] == RULE_ADVISORY_VERSION_UNKNOWN
        assert 'not complete' in finding['description']
        assert [int(r[2]['page']) for r in requests if r[1] == self.TAGS] == list(range(1, 11))

    def test_incomplete_list_without_any_tag_on_the_commit(self):
        result, _ = run([action(f'acme/tool@{SHA_A}')], self.ADVISORIES, {'acme/tool': self._other_tags(1200)})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_ADVISORY_VERSION_UNKNOWN
        assert 'not complete' in finding['description']

    def test_incomplete_list_still_resolves_a_listed_tag(self):
        tags = self._other_tags(99) + [tag('v1.2.3', SHA_A)] + self._other_tags(1100)
        result, _ = run([action(f'acme/tool@{SHA_A}')], self.ADVISORIES, {'acme/tool': tags})
        # The listed tag matches one advisory; a tag that was not listed
        # could still put the commit inside the other.
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN, RULE_KNOWN_VULNERABLE_ACTION]
        [known] = [f for f in result.findings if f['rule_id'] == RULE_KNOWN_VULNERABLE_ACTION]
        assert known['matched_version'] == 'v1.2.3'

    def test_full_version_as_written_is_believed_with_an_incomplete_list(self):
        result, _ = run([action('acme/tool@v2.0.0')], self.ADVISORIES,
                        {'acme/tool': [tag('v2.0.0', SHA_A)] + self._other_tags(1200)})
        assert result.findings == [] and result.errors == []

    def test_exactly_three_full_pages_need_no_further_request(self):
        tags = self._other_tags(299) + [tag('v2.0.0', SHA_A)]
        result, requests = run([action(f'acme/tool@{SHA_A}')], self.ADVISORIES, {'acme/tool': tags})
        assert result.findings == [] and result.errors == []
        assert paths(requests).count(self.TAGS) == 3

    def test_further_page_that_fails_is_an_error_not_a_clean_result(self):
        listing = [tag('v99.999.0', SHA_A)] + self._other_tags(400)

        def pages(params):
            if int(params.get('page', 1)) > 3:
                raise StatusError(502)
            return FakeRequester({})._page(self.TAGS, params, listing)

        result, _ = run([action(f'acme/tool@{SHA_A}'), action('acme/tool@v1.0.0')], self.ADVISORIES,
                        {'acme/tool': pages})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        assert sorted(item for item, _ in result.errors) == [f'acme/tool@{SHA_A}', 'acme/tool@v1.0.0']
        assert all('could not list every tag' in message and '502' in message for _, message in result.errors)

    def test_budget_that_runs_out_on_a_further_page_is_an_error(self):
        result, requests = run([action(f'acme/tool@{SHA_A}')], self.ADVISORIES,
                               {'acme/tool': [tag('v99.999.0', SHA_A)] + self._other_tags(400)}, max_calls=4)
        assert result.findings == []
        [(item, message)] = result.errors
        assert 'limit of 4' in message
        assert len(requests) == 4

    def test_listed_once_per_repository(self):
        actions = [action(f'acme/tool/sub{i}@{SHA_A}') for i in range(30)]
        result, requests = run(actions, self.ADVISORIES, {'acme/tool': self._other_tags(1200)})
        assert len(result.findings) == 30
        assert paths(requests).count(self.TAGS) == 10


class TestErrors:
    def test_tag_listing_failure_is_an_error_not_a_finding(self):
        result, _ = run([action('acme/tool@main')], [advisory()], {'acme/tool': StatusError(500)})
        assert result.findings == []
        [(item, message)] = result.errors
        assert item == 'acme/tool@main'
        assert 'could not list tags' in message
        assert '500' in message
        assert 'secret response body' not in message

    def test_missing_repository_is_an_error(self):
        result, _ = run([action('acme/tool@main')], [advisory()])
        assert result.findings == []
        assert len(result.errors) == 1

    def test_tag_listing_failure_keeps_a_match_on_the_version_as_written(self):
        result, _ = run([action('acme/tool@v1.0.0')], [advisory()], {'acme/tool': StatusError(502)})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        assert [item for item, _ in result.errors] == ['acme/tool@v1.0.0']

    def test_non_list_tag_response_is_an_error(self):
        result, _ = run([action('acme/tool@main')], [advisory()], {'acme/tool': {'message': 'Moved'}})
        assert result.findings == []
        assert len(result.errors) == 1

    def test_failing_repository_is_tried_once_and_every_action_gets_an_error(self):
        actions = [action(f'acme/tool/sub{i}@main') for i in range(20)]
        result, requests = run(actions, [advisory()], {'acme/tool': StatusError(500)})
        assert result.findings == []
        assert sorted(item for item, _ in result.errors) == sorted(a.ref for a in actions)
        assert paths(requests).count('/repos/acme/tool/tags') == 1

    def test_exhausted_budget_records_every_remaining_action(self):
        advisories = [advisory(ghsa=f'GHSA-aaaa-bbbb-00{i:02d}', name=f'acme/tool{i}') for i in range(5)]
        actions = [action(f'acme/tool{i}@{SHA_A}') for i in range(5)]
        tags = {f'acme/tool{i}': [tag('v1.0.0', SHA_A)] for i in range(5)}
        # One request for the advisories, two for tag lists, then the budget is gone.
        result, requests = run(actions, advisories, tags, max_calls=3)
        assert sorted(f['action_ref'] for f in result.findings) == [a.ref for a in actions[:2]]
        assert sorted(item for item, _ in result.errors) == [a.ref for a in actions[2:]]
        assert all('limit of 3' in message for _, message in result.errors)
        assert len(requests) == 3

    def test_unparseable_range_is_an_error_for_the_pair(self):
        entry = advisory(range_text='= 0.40.0-preview.2')
        result, _ = run([action('acme/tool@v1.0.0'), action('other/thing@v1.0.0')], [entry],
                        {'acme/tool': [tag('v1.0.0', SHA_A)]})
        assert result.findings == []
        [(item, message)] = result.errors
        assert item == 'acme/tool@v1.0.0'
        assert 'GHSA-aaaa-bbbb-cccc' in message
        assert 'could not be parsed' in message

    @pytest.mark.parametrize('range_text', [None, 42, '', 'everything', ['< 1'], '< 1.0.0 || > 2.0.0'])
    def test_odd_range_values_fail_closed(self, range_text):
        result, _ = run([action('acme/tool@v1.0.0')], [advisory(range_text=range_text)], {'acme/tool': []})
        assert result.findings == []
        assert len(result.errors) == 1

    def test_unparseable_range_does_not_hide_a_match_on_another_range(self):
        entry = advisory(vulnerabilities=[vuln('acme/tool', 'nonsense'), vuln('acme/tool', '< 2.0.0')])
        result, _ = run([action('acme/tool@v1.0.0')], [entry], {'acme/tool': []})
        assert rules(result) == [RULE_KNOWN_VULNERABLE_ACTION]
        assert result.errors == []

    def test_unparseable_range_with_no_other_match_is_an_error_even_when_another_range_parses(self):
        entry = advisory(vulnerabilities=[vuln('acme/tool', 'nonsense'), vuln('acme/tool', '< 0.5.0')])
        result, _ = run([action('acme/tool@v1.0.0')], [entry], {'acme/tool': []})
        assert result.findings == []
        assert len(result.errors) == 1

    @pytest.mark.parametrize('ref', ['main', 'v1'])
    def test_unparseable_range_and_undetermined_version_report_both(self, ref):
        result, _ = run([action(f'acme/tool@{ref}')], [advisory(range_text='nonsense')], {'acme/tool': []})
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN]
        assert len(result.errors) == 1

    @pytest.mark.parametrize('bad_tag', [
        None, 'v1.0.0', 42, {}, {'name': 'v1.0.0'}, {'name': 'v1.0.0', 'commit': None},
        {'name': 'v1.0.0', 'commit': {'sha': None}}, {'name': 'v1.0.0', 'commit': {'sha': 'abc'}},
        {'name': 'v1.0.0', 'commit': {'sha': 'z' * 40}}, {'name': 'v1.0.0', 'commit': 'a' * 40},
    ])
    def test_malformed_tag_entries_never_make_an_action_clean(self, bad_tag):
        for listing in ([bad_tag], [bad_tag, tag('v9.0.0', SHA_A)]):
            result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory()], {'acme/tool': listing})
            [finding] = result.findings
            assert finding['rule_id'] == RULE_ADVISORY_VERSION_UNKNOWN
            assert 'not complete' in finding['description']

    @pytest.mark.parametrize('name', [None, 42, ['v1.0.0'], {'v': 1}, 'v1.0.0\x1b[31m', 'v' + '9' * 5000])
    def test_odd_tag_names_are_not_versions(self, name):
        result, _ = run([action(f'acme/tool@{SHA_A}')], [advisory()],
                        {'acme/tool': [{'name': name, 'commit': {'sha': SHA_A}}]})
        assert rules(result) == [RULE_ADVISORY_VERSION_UNKNOWN]


class TestHostileText:
    def test_advisory_text_is_sanitized_and_bounded(self):
        entry = advisory(
            summary='Bad\x1b[31m thing\r\nFAKE LOG LINE ' + 'A' * 5000,
            cve='CVE-2025-1\x1b[0m',
            severity='catastrophic\x1b',
            patched='9.9.9\x1b[31m\n' + 'B' * 500,
        )
        entry['html_url'] = 'https://evil.example/phish\x1b'
        result, _ = run([action('acme/tool@v1.0.0')], [entry], {'acme/tool': []})
        [finding] = result.findings
        assert finding['severity'] == 'medium'
        assert finding['advisory']['severity'] == 'medium'
        assert finding['advisory']['cve_id'] is None
        assert finding['advisory']['url'] == 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc'
        assert len(finding['advisory']['first_patched_version']) <= 80
        assert len(finding['description']) <= 2000
        assert 'A' * 201 not in finding['description']
        assert 'evil.example' not in repr(finding)
        flat = repr(finding)
        assert '\\x1b' not in flat
        for value in (finding['title'], finding['description'], finding['recommendation']):
            assert '\x1b' not in value and '\n' not in value and '\r' not in value

    def test_floating_tag_note_is_sanitized_and_bounded(self):
        entry = advisory(range_text='= 1', patched=None, summary='Bad\x1b[31m\r\nLINE ' + 'A' * 5000)
        entry['html_url'] = 'https://evil.example/phish'
        tags = [tag('v1', SHA_A)] + [tag(f'v9.{i}.0', SHA_A) for i in range(200)]
        result, _ = run([action(f'acme/tool@{SHA_A}')], [entry], {'acme/tool': tags})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_ADVISORY_FLOATING_TAG
        assert finding['release_versions'] == ['v9.0.0', 'v9.1.0', 'v9.2.0']
        assert len(finding['description']) <= 2000
        assert 'evil.example' not in repr(finding) and '\\x1b' not in repr(finding)
        for value in (finding['title'], finding['description'], finding['recommendation']):
            assert '\x1b' not in value and '\n' not in value and '\r' not in value

    @pytest.mark.parametrize('severity', [None, '', 'moderate', 'HIGH', 7, ['high'], 'unknown'])
    def test_unknown_severity_becomes_medium(self, severity):
        result, _ = run([action('acme/tool@v1.0.0')], [advisory(severity=severity)], {'acme/tool': []})
        assert result.findings[0]['severity'] == 'medium'

    @pytest.mark.parametrize('severity', ['low', 'medium', 'high', 'critical'])
    def test_advisory_severity_is_kept(self, severity):
        result, _ = run([action('acme/tool@v1.0.0')], [advisory(severity=severity)], {'acme/tool': []})
        assert result.findings[0]['severity'] == severity

    @pytest.mark.parametrize('field, value', [
        ('summary', None), ('summary', 42), ('cve_id', None), ('cve_id', {'id': 1}), ('cwes', None),
        ('cwes', 'CWE-506'), ('cwes', [None, 'CWE-506', {'name': 'x'}]), ('html_url', None), ('html_url', 7),
    ])
    def test_odd_optional_fields_do_not_break_the_check(self, field, value):
        entry = advisory()
        entry[field] = value
        result, _ = run([action('acme/tool@v1.0.0')], [entry], {'acme/tool': []})
        [finding] = result.findings
        assert finding['rule_id'] == RULE_KNOWN_VULNERABLE_ACTION
        assert finding['advisory']['url'] == 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc'

    @pytest.mark.parametrize('patched, expected', [
        (None, None), ('', None), ('  ', None), (42, None), ([], None),
        ({'identifier': '2.0.0'}, '2.0.0'), ({'identifier': None}, None), (' 2.0.0 ', '2.0.0'),
    ])
    def test_first_patched_version_shapes(self, patched, expected):
        result, _ = run([action('acme/tool@v1.0.0')], [advisory(patched=patched)], {'acme/tool': []})
        [finding] = result.findings
        assert finding['advisory']['first_patched_version'] == expected
        if expected is None:
            assert 'remove' in finding['recommendation']

    def test_work_is_bounded_for_a_large_graph(self):
        advisories = [advisory(ghsa=f'GHSA-aaaa-bbbb-{i:04d}', range_text=f'< {i}.0.0') for i in range(1, 100)]
        tags = [tag(f'v{i}.0.0', SHA_A) for i in range(250)]
        actions = [action(f'acme/tool/sub{i}@{SHA_A}') for i in range(300)]
        result, requests = run(actions, advisories, {'acme/tool': tags})
        assert len(requests) == 1 + 3
        assert len(result.findings) == 300 * 99
        assert result.errors == []
