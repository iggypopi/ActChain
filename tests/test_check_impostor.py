# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Impostor-commit check: does a pinned SHA belong to the repository it names?"""

import re

import pytest

import actchain.checks.impostor as impostor
from actchain.checks import ActionGraph, GraphAction, GraphApi
from actchain.checks.impostor import MAX_REQUESTS_PER_COMMIT, ImpostorCommitCheck, _branch_rank
from actchain.constants import RULE_COMMIT_UNVERIFIED, RULE_IMPOSTOR_COMMIT
from actchain.core.refs import parse_action_ref

REPO = 'acme/tool'


def S(number):
    """A deterministic 40-hex SHA for commit ``number``."""
    return format(number, '040x')


class StatusError(Exception):
    def __init__(self, status):
        super().__init__(f'secret response body, status {status}')
        self.status = status


class FakeRepo:
    """A git object network (repository plus forks) with the repository's own refs."""

    def __init__(self):
        self.parents = {}        # sha -> list of parent shas (every commit of the network)
        self.tags = []           # (name, commit sha), in listing order
        self.branches = []       # (name, commit sha)
        self.tag_objects = {}    # annotated tag object sha -> commit sha

    def commit(self, number, *parent_numbers):
        self.parents[S(number)] = [S(p) for p in parent_numbers]
        return S(number)

    def chain(self, first, count, parent=None):
        """Create ``count`` commits numbered from ``first``, each on top of the previous."""
        for number in range(first, first + count):
            self.commit(number, *([parent] if parent is not None else []))
            parent = number
        return S(first + count - 1)

    def tag(self, name, number):
        self.tags.append((name, S(number)))

    def branch(self, name, number):
        self.branches.append((name, S(number)))

    def ancestors(self, sha):
        """Commits reachable from ``sha`` (inclusive), nearest first."""
        seen, order, queue = {sha}, [sha], [sha]
        while queue:
            for parent in self.parents[queue.pop(0)]:
                if parent not in seen:
                    seen.add(parent)
                    order.append(parent)
                    queue.append(parent)
        return order

    def resolve(self, name):
        if name in self.parents:
            return name
        if name.startswith('refs/heads/'):
            candidates = [(f'refs/heads/{n}', sha) for n, sha in self.branches]
        elif name.startswith('refs/tags/'):
            candidates = [(f'refs/tags/{n}', sha) for n, sha in self.tags]
        else:
            # A bare name is looked up among tags before branches, as git does.
            candidates = self.tags + self.branches
        for ref_name, sha in candidates:
            if ref_name == name:
                return sha
        return None


class FakeRequester:
    """Answers the REST paths the check uses from FakeRepo objects."""

    _ROUTE = re.compile(r'^/repos/(?P<repo>[^/]+/[^/]+)/(?P<rest>.+)$')

    def __init__(self, repos, failures=None):
        self.repos = repos
        self.failures = failures or {}   # path substring -> exception or response
        self.requests = []

    def requestJsonAndCheck(self, verb, url, parameters=None):
        params = dict(parameters or {})
        self.requests.append((url, params))
        for fragment, outcome in self.failures.items():
            if fragment in url:
                if isinstance(outcome, Exception):
                    raise outcome
                return {}, outcome
        match = self._ROUTE.match(url)
        repo = self.repos.get(match.group('repo')) if match else None
        if repo is None:
            raise StatusError(404)
        return {}, self._answer(repo, match.group('rest'), params)

    @staticmethod
    def _page(items, params):
        size, page = params.get('per_page', 30), params.get('page', 1)
        return items[(page - 1) * size:page * size]

    def _answer(self, repo, rest, params):
        if rest == 'tags':
            return self._page([{'name': n, 'commit': {'sha': s}} for n, s in repo.tags], params)
        if rest == 'branches':
            return self._page([{'name': n, 'commit': {'sha': s}} for n, s in repo.branches], params)
        if rest == 'commits':
            start = repo.resolve(params['sha'])
            if start is None:
                raise StatusError(404)
            return self._page([{'sha': s} for s in repo.ancestors(start)], params)
        if rest.startswith('git/commits/'):
            sha = rest.rsplit('/', 1)[1]
            if sha not in repo.parents:
                raise StatusError(404)
            return {'sha': sha}
        if rest.startswith('git/tags/'):
            sha = rest.rsplit('/', 1)[1]
            if sha not in repo.tag_objects:
                raise StatusError(404)
            return {'sha': sha, 'object': {'type': 'commit', 'sha': repo.tag_objects[sha]}}
        if rest.startswith('compare/'):
            base_name, _, head_name = rest[len('compare/'):].partition('...')
            base, head = repo.resolve(base_name), repo.resolve(head_name)
            if base is None or head is None:
                raise StatusError(404)
            in_base, in_head = repo.ancestors(base), repo.ancestors(head)
            common = set(in_base) & set(in_head)
            if not common:
                raise StatusError(404)  # "No common ancestor between ..."
            ahead = [s for s in in_head if s not in common]
            behind = [s for s in in_base if s not in common]
            status = ('identical' if base == head else 'diverged' if ahead and behind
                      else 'ahead' if ahead else 'behind')
            return {'status': status, 'ahead_by': len(ahead), 'behind_by': len(behind),
                    'total_commits': len(ahead), 'merge_base_commit': {'sha': max(common)},
                    'commits': [{'sha': s} for s in reversed(ahead)][:250]}
        raise StatusError(404)


class FakeGithub:
    def __init__(self, repos, failures=None):
        self.requester = FakeRequester(repos, failures)


def action(ref, default_branch='main', workflows=('.github/workflows/ci.yml',), depth=0):
    meta = {'default_branch': default_branch} if default_branch is not None else {}
    return GraphAction(ref=ref, parsed=parse_action_ref(ref), commit_sha='', depth=depth,
                       action_type='javascript', raw_content='', content={}, repo_meta=meta,
                       workflows=workflows)


def run_check(repos, refs, failures=None, max_calls=400, check=None, **action_kwargs):
    """Run the check over ``refs``; returns (result, api, list of requested paths)."""
    if isinstance(repos, FakeRepo):
        repos = {REPO: repos}
    github = FakeGithub(repos, failures)
    api = GraphApi(github, max_calls=max_calls)
    graph = ActionGraph(actions={ref: action(ref, **action_kwargs) for ref in refs})
    result = (check or ImpostorCommitCheck()).run(graph, api)
    return result, api, [url for url, _ in github.requester.requests]


def simple_repo():
    """main: 1..10, tags v1 (3) and v2 (8); a fork commit 900 on top of 10."""
    repo = FakeRepo()
    repo.chain(1, 10)
    repo.branch('main', 10)
    repo.tag('v2', 8)
    repo.tag('v1', 3)
    repo.commit(900, 10)
    return repo


class TestVerified:
    def test_tag_tip_costs_one_request(self):
        result, api, urls = run_check(simple_repo(), [f'{REPO}@{S(8)}'])
        assert result.findings == [] and result.errors == []
        assert urls == [f'/repos/{REPO}/tags']
        assert api.calls == 1

    def test_tag_listing_is_requested_exactly_as_the_shared_contract_says(self):
        github = FakeGithub({REPO: simple_repo()})
        api = GraphApi(github)
        # Another check listed the tags first: this one must hit the cache.
        api.get_paginated(f'/repos/{REPO}/tags', max_pages=3)
        graph = ActionGraph(actions={f'{REPO}@{S(8)}': action(f'{REPO}@{S(8)}')})
        ImpostorCommitCheck().run(graph, api)
        assert api.calls == 1
        assert github.requester.requests == [(f'/repos/{REPO}/tags', {'per_page': 100, 'page': 1})]

    def test_commit_on_default_branch_costs_two_requests(self):
        result, api, urls = run_check(simple_repo(), [f'{REPO}@{S(5)}'])
        assert result.findings == [] and result.errors == []
        assert urls == [f'/repos/{REPO}/tags', f'/repos/{REPO}/compare/refs/heads/main...{S(5)}']

    def test_tag_named_like_the_default_branch_does_not_stand_in_for_it(self):
        # A bare "main" would be compared as the TAG; the branch would then be
        # ruled out unseen and a commit that is on it reported as an impostor.
        repo = simple_repo()
        repo.tag('main', 2)
        result, _, urls = run_check(repo, [f'{REPO}@{S(9)}'])
        assert result.findings == [] and result.errors == []
        assert f'/repos/{REPO}/compare/main...{S(9)}' not in urls

    def test_default_branch_tip(self):
        result, _, _ = run_check(simple_repo(), [f'{REPO}@{S(10)}'])
        assert result.findings == [] and result.errors == []

    def test_release_branch_is_tried_before_unlikely_branches(self):
        repo = simple_repo()
        for number in range(100, 120):
            repo.commit(number, 10)
            repo.branch(f'dependabot/npm/pkg-{number}', number)
        repo.chain(200, 3, parent=5)            # release line 200..202 off main
        repo.branch('releases/v1', 202)
        result, api, urls = run_check(repo, [f'{REPO}@{S(201)}'])
        assert result.findings == [] and result.errors == []
        # tags, default branch, branch listing, the release branch.
        assert api.calls == 4
        assert urls[-1] == f'/repos/{REPO}/compare/{S(202)}...{S(201)}'

    def test_commit_reachable_only_through_an_old_tag(self):
        repo = simple_repo()
        repo.chain(300, 3, parent=2)            # 300..302, no branch
        repo.tag('v0.9', 302)
        result, api, _ = run_check(repo, [f'{REPO}@{S(301)}'])
        assert result.findings == [] and result.errors == []
        assert api.calls <= 6

    def test_commit_on_history_unrelated_to_the_default_branch(self):
        # Release commits built on an orphan line: comparing with main is a 404.
        repo = simple_repo()
        repo.chain(400, 3)
        repo.tag('v0.1', 402)
        result, _, urls = run_check(repo, [f'{REPO}@{S(401)}'])
        assert result.findings == [] and result.errors == []
        assert f'/repos/{REPO}/git/commits/{S(401)}' in urls

    def test_default_branch_unknown(self):
        result, _, urls = run_check(simple_repo(), [f'{REPO}@{S(5)}'], default_branch=None)
        assert result.findings == [] and result.errors == []
        assert urls[1] == f'/repos/{REPO}/branches'

    def test_annotated_tag_object_sha_is_resolved_to_its_commit(self):
        repo = simple_repo()
        repo.tag_objects[S(7000)] = S(8)
        result, api, _ = run_check(repo, [f'{REPO}@{S(7000)}'])
        assert result.findings == [] and result.errors == []
        assert api.calls <= 5

    @pytest.mark.parametrize('spelling', [str.upper, str.lower, str.title])
    def test_letter_case_of_the_sha_does_not_change_the_search(self, spelling):
        # GitHub resolves a SHA in any letter case, so the pin is the same pin.
        legit, fork_only = format(0xabc, '040x'), format(0xdef, '040x')
        repo = FakeRepo()
        repo.chain(1, 3)
        repo.commit(0xabc, 3)
        repo.branch('main', 0xabc)
        repo.commit(0xdef, 3)
        result, api, urls = run_check(repo, [f'{REPO}@{spelling(legit)}', f'{REPO}@{spelling(fork_only)}'])
        assert result.errors == []
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_IMPOSTOR_COMMIT
        assert finding['commit_sha'] == fork_only
        assert finding['action_ref'] == f'{REPO}@{spelling(fork_only)}'
        assert api.calls > 0
        assert not any(c.isupper() for url in urls for c in url.rsplit('/', 1)[-1])

    def test_upper_and_lower_case_spellings_are_one_search(self):
        sha = format(0xdef, '040x')
        repo = simple_repo()
        repo.commit(0xdef, 10)
        single = run_check(repo, [f'{REPO}@{sha}'])[1].calls
        result, api, _ = run_check(repo, [f'{REPO}@{sha}', f'{REPO}@{sha.upper()}'])
        assert api.calls == single
        assert [f['rule_id'] for f in result.findings] == [RULE_IMPOSTOR_COMMIT] * 2

    def test_mutable_refs_are_out_of_scope_and_cost_nothing(self):
        result, api, _ = run_check(simple_repo(), [f'{REPO}@v1', f'{REPO}@main', f'{REPO}@{S(8)[:12]}'])
        assert result.findings == [] and result.errors == []
        assert api.calls == 0


class TestImpostor:
    def test_fork_only_commit_is_a_critical_finding(self):
        ref = f'{REPO}@{S(900)}'
        result, _, _ = run_check(simple_repo(), [ref])
        assert result.errors == []
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_IMPOSTOR_COMMIT
        assert finding['severity'] == 'critical'
        # Strong evidence, not proof of malice: the gate blocks on severity.
        assert 'malicious' not in finding
        assert finding['location'] == {'path': '.github/workflows/ci.yml', 'line': 0, 'column': 0}
        assert finding['action_ref'] == ref
        assert finding['commit_sha'] == S(900)
        assert finding['refs_checked'] == finding['refs_total'] == 3
        assert 'fork' in finding['description']
        assert f'Pin a commit that belongs to {REPO}' in finding['recommendation']

    def test_nested_action_is_checked_too(self):
        ref = f'{REPO}@{S(900)}'
        result, _, _ = run_check(simple_repo(), [ref], workflows=(), depth=2)
        assert result.findings[0]['rule_id'] == RULE_IMPOSTOR_COMMIT
        assert result.findings[0]['location']['path'] == f'action_{ref}'

    def test_many_tags_are_ruled_out_by_ancestry_within_the_limit(self):
        # 120 tags cannot be compared one by one inside the limit; all of them
        # are ancestors of main, which does not contain the commit.
        repo = FakeRepo()
        repo.chain(1, 240)
        repo.branch('main', 240)
        for number in range(2, 242, 2):
            repo.tag(f'v{number}', number)
        repo.commit(900, 200)
        result, api, _ = run_check(repo, [f'{REPO}@{S(900)}'])
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_IMPOSTOR_COMMIT
        assert finding['refs_total'] == 120
        assert api.calls <= MAX_REQUESTS_PER_COMMIT

    def test_fork_commit_based_on_old_history(self):
        # Forked far behind main: tags after the fork point are ancestors of
        # main, tags before it are ancestors of the commit.
        repo = FakeRepo()
        repo.chain(1, 400)
        repo.branch('main', 400)
        for number in range(5, 400, 5):
            repo.tag(f'v{number}', number)
        repo.chain(900, 3, parent=20)
        result, api, _ = run_check(repo, [f'{REPO}@{S(902)}'])
        assert [f['rule_id'] for f in result.findings] == [RULE_IMPOSTOR_COMMIT]
        assert api.calls <= MAX_REQUESTS_PER_COMMIT

    def test_fork_commit_with_unrelated_history(self):
        repo = simple_repo()
        repo.chain(950, 2)                      # orphan commits pushed to a fork
        result, _, _ = run_check(repo, [f'{REPO}@{S(951)}'])
        assert result.errors == []
        assert [f['rule_id'] for f in result.findings] == [RULE_IMPOSTOR_COMMIT]

    def test_tag_object_pointing_at_a_fork_commit(self):
        repo = simple_repo()
        repo.tag_objects[S(7000)] = S(900)
        result, _, _ = run_check(repo, [f'{REPO}@{S(7000)}'])
        assert [f['rule_id'] for f in result.findings] == [RULE_IMPOSTOR_COMMIT]

    def test_ancestor_of_the_commit_is_not_mistaken_for_a_container(self):
        # v-old is an ancestor of the fork commit ("ahead"), not a home for it.
        repo = FakeRepo()
        repo.chain(1, 3)
        repo.branch('main', 3)
        repo.tag('v-old', 1)
        repo.commit(900, 1)
        result, _, _ = run_check(repo, [f'{REPO}@{S(900)}'], default_branch=None)
        assert [f['rule_id'] for f in result.findings] == [RULE_IMPOSTOR_COMMIT]

    def test_same_commit_through_several_references_is_searched_once(self):
        refs = [f'{REPO}@{S(900)}', f'{REPO}/sub/dir@{S(900)}', f'ACME/Tool@{S(900)}']
        single = run_check(simple_repo(), refs[:1])[1].calls
        github = FakeGithub({REPO: simple_repo(), 'ACME/Tool': simple_repo()})
        api = GraphApi(github)
        graph = ActionGraph(actions={ref: action(ref) for ref in refs})
        result = ImpostorCommitCheck().run(graph, api)
        assert api.calls == single
        assert sorted(f['action_ref'] for f in result.findings) == sorted(refs)
        assert {f['rule_id'] for f in result.findings} == {RULE_IMPOSTOR_COMMIT}


def wide_repo(branches=80):
    """main plus many independent branches: each needs its own comparison."""
    repo = simple_repo()
    for number in range(1000, 1000 + branches):
        repo.commit(number, 10)
        repo.branch(f'feature/{number}', number)
    return repo


class TestUnverified:
    def test_limit_reached_is_medium_and_never_an_impostor(self):
        result, api, _ = run_check(wide_repo(), [f'{REPO}@{S(900)}'])
        assert result.errors == []
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_COMMIT_UNVERIFIED
        assert finding['severity'] == 'medium'
        assert 'malicious' not in finding
        assert api.calls == MAX_REQUESTS_PER_COMMIT
        assert finding['refs_total'] == 83
        assert 0 < finding['refs_checked'] < 83
        assert f"{finding['refs_checked']} of 83" in finding['description']
        assert f'limit of {MAX_REQUESTS_PER_COMMIT} API requests' in finding['description']

    def test_commit_on_an_unlikely_branch_is_still_found_when_reached(self):
        repo = wide_repo(branches=10)
        repo.commit(2000, 1009)
        repo.branch('zzz-last', 2000)
        result, _, _ = run_check(repo, [f'{REPO}@{S(1009)}'])
        assert result.findings == [] and result.errors == []

    def test_limit_is_configurable_and_respected(self):
        check = ImpostorCommitCheck(max_requests_per_commit=5)
        result, api, _ = run_check(wide_repo(), [f'{REPO}@{S(900)}'], check=check)
        assert [f['rule_id'] for f in result.findings] == [RULE_COMMIT_UNVERIFIED]
        assert api.calls == 5

    def test_each_commit_gets_its_own_limit(self):
        repo = wide_repo()
        repo.commit(901, 10)
        check = ImpostorCommitCheck(max_requests_per_commit=6)
        result, api, _ = run_check(repo, [f'{REPO}@{S(900)}', f'{REPO}@{S(901)}'], check=check)
        assert [f['rule_id'] for f in result.findings] == [RULE_COMMIT_UNVERIFIED] * 2
        assert api.calls <= 12

    def test_incomplete_listing_cannot_prove_an_impostor(self, monkeypatch):
        monkeypatch.setattr(impostor, '_MAX_BRANCH_PAGES', 1)
        repo = simple_repo()
        for number in range(150):
            repo.branch(f'alias-{number}', 9)    # 151 branches, two distinct tips
        result, _, _ = run_check(repo, [f'{REPO}@{S(900)}'])
        (finding,) = result.findings
        assert finding['rule_id'] == RULE_COMMIT_UNVERIFIED
        assert finding['refs_checked'] == finding['refs_total']
        assert 'more than is listed' in finding['description']

    def test_more_tags_than_the_shared_pages_are_still_listed(self):
        repo = FakeRepo()
        repo.chain(1, 450)
        repo.branch('main', 450)
        for number in range(450, 100, -1):
            repo.tag(f'v{number}', number)       # 350 tags: four pages
        repo.chain(500, 2, parent=1)
        repo.tag('v-last', 501)                  # on the fourth page, not on main
        result, _, urls = run_check(repo, [f'{REPO}@{S(501)}'])
        assert result.findings == [] and result.errors == []
        assert urls.count(f'/repos/{REPO}/tags') == 4


class TestFailClosed:
    def test_unknown_sha_is_an_error_not_a_finding(self):
        ref = f'{REPO}@{S(123456)}'
        result, _, _ = run_check(simple_repo(), [ref])
        assert result.findings == []
        ((item, message),) = result.errors
        assert item == ref
        assert 'not a commit GitHub can find' in message

    def test_api_failure_for_one_repository_does_not_hide_the_others(self):
        repos = {REPO: simple_repo(), 'other/repo': simple_repo()}
        failures = {f'/repos/{REPO}/tags': StatusError(500)}
        refs = [f'{REPO}@{S(900)}', f'other/repo@{S(900)}']
        result, _, _ = run_check(repos, refs, failures=failures)
        assert [item for item, _ in result.errors] == [refs[0]]
        assert 'secret response body' not in result.errors[0][1]
        assert [f['action_ref'] for f in result.findings] == [refs[1]]

    def test_failure_in_the_middle_of_a_search_is_an_error(self):
        failures = {f'/repos/{REPO}/branches': StatusError(502)}
        result, _, _ = run_check(simple_repo(), [f'{REPO}@{S(900)}'], failures=failures)
        assert result.findings == []
        assert len(result.errors) == 1

    def test_missing_repository_is_an_error(self):
        result, _, _ = run_check({}, [f'{REPO}@{S(900)}'])
        assert result.findings == []
        assert len(result.errors) == 1

    def test_scan_budget_exhaustion_reports_every_unchecked_action(self):
        repos = {f'org/repo{i}': simple_repo() for i in range(4)}
        refs = [f'org/repo{i}@{S(900)}' for i in range(4)]
        result, api, _ = run_check(repos, refs, max_calls=6)
        assert api.calls == 6
        # The first search completes; the rest must not look clean.
        assert [f['action_ref'] for f in result.findings] == refs[:1]
        assert [item for item, _ in result.errors] == refs[1:]
        assert all('limit of 6 GitHub API requests' in message for _, message in result.errors)

    @pytest.mark.parametrize('listing', ['tags', 'branches'])
    @pytest.mark.parametrize('entry', [
        'not-a-dict', {'name': 'v1'}, {'name': 'v1', 'commit': {'sha': 'short'}},
        {'name': 7, 'commit': {'sha': S(3)}}, {'name': 'v1', 'commit': {'sha': None}},
    ])
    def test_malformed_ref_listing_is_an_error(self, listing, entry):
        failures = {f'/repos/{REPO}/{listing}': [entry]}
        result, _, _ = run_check(simple_repo(), [f'{REPO}@{S(900)}'], failures=failures)
        assert result.findings == []
        assert 'unexpected response shape' in result.errors[0][1]

    @pytest.mark.parametrize('response', [{'status': 'surprise'}, {}, ['behind'], 'behind'])
    def test_unexpected_comparison_response_is_an_error(self, response):
        failures = {f'/repos/{REPO}/compare/': response}
        result, _, _ = run_check(simple_repo(), [f'{REPO}@{S(900)}'], failures=failures)
        assert result.findings == []
        assert 'unexpected response shape' in result.errors[0][1]

    def test_garbage_in_history_listing_never_rules_a_ref_out(self):
        # A useless history listing costs coverage of nothing: every ref is
        # then compared directly, and the commit is found on the last tag.
        repo = FakeRepo()
        repo.chain(1, 3)
        repo.branch('main', 3)
        for number in range(100, 140):
            repo.commit(number, 1)
            repo.tag(f'side-{number}', number)
        failures = {f'/repos/{REPO}/commits': [None, 7, {'sha': 5}, {}]}
        check = ImpostorCommitCheck(max_requests_per_commit=60)
        result, _, _ = run_check(repo, [f'{REPO}@{S(139)}'], failures=failures, check=check)
        assert result.findings == [] and result.errors == []

    @pytest.mark.parametrize('name', [
        'main...' + S(8), '../../other/repo', 'ma in', 'main\x1b[31m', 'a' * 300, '/main', 'x?y=1', '',
        None, 7,
    ])
    def test_hostile_default_branch_name_never_reaches_a_request_path(self, name):
        result, _, urls = run_check(simple_repo(), [f'{REPO}@{S(900)}'], default_branch=name)
        assert [f['rule_id'] for f in result.findings] == [RULE_IMPOSTOR_COMMIT]
        compare = re.compile(rf'^/repos/{REPO}/compare/[0-9a-f]{{40}}\.\.\.{S(900)}$')
        assert all(compare.match(url) for url in urls if '/compare/' in url)
        assert all('\x1b' not in url and '..' not in url.replace('...', '') for url in urls)

    def test_dot_dot_repository_name_is_rejected_without_a_request(self):
        # parse_action_ref no longer produces such a reference, so the parsed
        # form is built by hand: the check must hold on its own.
        from actchain.core.refs import ActionRef

        ref = f'acme/..@{S(900)}'
        assert parse_action_ref(ref) is None
        odd = GraphAction(ref=ref, parsed=ActionRef(owner='acme', repo='..', subpath='', ref=S(900), raw=ref),
                          commit_sha='', depth=0, action_type='javascript', raw_content='', content={},
                          repo_meta={'default_branch': 'main'}, workflows=('.github/workflows/ci.yml',))
        api = GraphApi(FakeGithub({}, None), max_calls=400)
        result = ImpostorCommitCheck().run(ActionGraph(actions={ref: odd}), api)
        assert api.calls == 0
        assert result.findings == []
        assert len(result.errors) == 1

    def test_no_actions(self):
        result, api, _ = run_check(simple_repo(), [])
        assert result.findings == [] and result.errors == []
        assert api.calls == 0


class TestBranchOrder:
    def test_ranking(self):
        names = ['dependabot/npm/x', 'feature/a', 'v3', 'releases/v2', 'main', 'release-1.x', 'trunk',
                 'renovate/y', '2.x', 'stable']
        ordered = sorted(names, key=lambda name: (_branch_rank(name, 'trunk'), names.index(name)))
        assert ordered == ['main', 'trunk', 'v3', 'releases/v2', 'release-1.x', '2.x', 'stable',
                           'feature/a', 'dependabot/npm/x', 'renovate/y']

    def test_check_is_registered_under_its_name(self):
        assert ImpostorCommitCheck.name == 'impostor-commit'
        assert 20 <= MAX_REQUESTS_PER_COMMIT <= 30
