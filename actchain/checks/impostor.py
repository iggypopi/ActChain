# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
SHA pins that do not belong to the repository they name.

GitHub stores a repository and all of its forks in one object network, so a
commit that exists only in a fork can be fetched under the parent
repository's name: ``uses: trusted/action@<sha of a commit pushed to a
fork>`` looks like a pin to ``trusted/action`` and runs the fork's code.

A pinned commit "belongs" to the repository when it is reachable from at
least one of its branches or tags. This check searches for such a ref with a
bounded number of API requests and reports one of three outcomes:

* verified   - a branch or tag contains the commit: no finding.
* impostor   - every branch and tag was listed and each one was shown not to
  contain the commit: critical finding.
* unverified - the search stopped before either could be established: medium
  finding. It is never reported as silence and never as an impostor.

Two facts about git history let most refs be ruled out without a request of
their own (a repository with 60 tags cannot be compared tag by tag inside
the budget):

* a ref whose tip is a proper ancestor of the pinned commit cannot contain it;
* if a branch does not contain the commit, no ancestor of that branch does.

Both are applied only to commits the API actually listed, so a truncated
listing can leave refs unchecked but can never rule one out wrongly.
"""

import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set, Tuple

from ..constants import RULE_COMMIT_UNVERIFIED, RULE_IMPOSTOR_COMMIT
from ..core.refs import is_full_sha, normalize_full_sha
from ..utils.security_utils import SecurityUtils
from .api import ApiBudgetExceeded, ApiError, GraphApi
from .base import CheckResult, GraphCheck, make_finding
from .graph import ActionGraph, GraphAction

# Requests one pinned commit may cost. Measured against real repositories, a
# legitimate pin needs 1 (tag tip), 2 (default branch) or 3-9 (release
# branch, old tag) requests. Proving an impostor costs about one request per
# ref that ancestry cannot rule out: 10-30 for a repository with a few dozen
# refs, and more than this limit when many branches diverge from each other
# (the commit is then reported as unverified, never as clean). 30 keeps 13
# worst-case searches inside the shared per-scan budget of 400.
MAX_REQUESTS_PER_COMMIT = 30

# The first three tag pages are shared (and cached) with the other checks.
_SHARED_TAG_PAGES = 3
_MAX_TAG_PAGES = 10
_MAX_BRANCH_PAGES = 5
_PAGE_SIZE = 100

# History pages (100 commits each) listed per source to rule refs out by
# ancestry, and the number of refs a page must rule out to justify the next.
_HISTORY_PAGES = 5
_MIN_PAGE_YIELD = 2
# Release-like branches compared before any history is listed.
_EARLY_BRANCH_COMPARES = 6
# GitHub returns at most 250 commits in one comparison.
_MAX_COMPARE_COMMITS = 250

_VERIFIED = 'verified'
_IMPOSTOR = 'impostor'
_UNVERIFIED = 'unverified'

_CONTAINED_STATUSES = frozenset({'behind', 'identical'})
_KNOWN_STATUSES = frozenset({'behind', 'identical', 'ahead', 'diverged'})

# A branch name that is safe to place in a request path as written.
_PLAIN_BRANCH_RE = re.compile(r'^[A-Za-z0-9._/-]{1,255}$')
_VERSION_BRANCH_RE = re.compile(r'^v?[0-9]')
_RELEASE_PREFIXES = ('release', 'rel/', 'rel-', 'stable', 'maint', 'support', 'hotfix', 'lts')
_BOT_PREFIXES = ('dependabot/', 'renovate/', 'copilot/', 'snyk-', 'greenkeeper/', 'gh-pages')

_RANK_DEFAULT = 0
_RANK_RELEASE_BRANCH = 1
_RANK_TAG = 2
_RANK_BRANCH = 3
_RANK_BOT_BRANCH = 4


class _SearchExhausted(Exception):
    """The per-commit request limit was reached."""


class _TagObject(Exception):
    """The pinned SHA names an annotated tag object; carries the commit it points at."""

    def __init__(self, commit_sha: str):
        super().__init__(commit_sha)
        self.commit_sha = commit_sha


@dataclass
class _Verdict:
    """Outcome of the search for one repository/commit pair."""

    outcome: str
    refs_checked: int = 0
    refs_total: int = 0
    reason: str = ''


def _branch_rank(name: str, default_branch: str) -> int:
    """Order in which branches are tried: likely homes of a release first."""
    lowered = name.lower()
    if name == default_branch or lowered in ('main', 'master'):
        return _RANK_DEFAULT
    if lowered.startswith(_RELEASE_PREFIXES) or _VERSION_BRANCH_RE.match(lowered):
        return _RANK_RELEASE_BRANCH
    if lowered.startswith(_BOT_PREFIXES):
        return _RANK_BOT_BRANCH
    return _RANK_BRANCH


def _ref_tips(items: List[Any], path: str) -> List[Tuple[str, str]]:
    """
    Extract (name, tip commit SHA) pairs from a tag or branch listing.

    Raises:
        ApiError: If an entry does not have the documented shape. A ref that
            cannot be read cannot be ruled out, so the listing is rejected
            as a whole instead of being used with a hole in it.
    """
    tips = []
    for item in items:
        commit = item.get('commit') if isinstance(item, dict) else None
        name = item.get('name') if isinstance(item, dict) else None
        sha = commit.get('sha') if isinstance(commit, dict) else None
        if not isinstance(name, str) or not isinstance(sha, str) or not is_full_sha(sha):
            raise ApiError(f"unexpected response shape from {path}")
        tips.append((name, sha))
    return tips


class _CommitSearch:
    """Bounded search for a branch or tag of one repository containing one commit."""

    def __init__(self, api: GraphApi, owner: str, repo: str, sha: str,
                 default_branch: str, limit: int):
        self._api = api
        self._base = f"/repos/{owner}/{repo}"
        self._sha = sha
        self._default_branch = default_branch if _usable_branch_name(default_branch) else ''
        # Fully qualified: a bare name is ambiguous when the repository also
        # has a tag of that name, and the branch is ruled out on the strength
        # of this one comparison.
        self._default_ref = f"refs/heads/{self._default_branch}" if self._default_branch else ''
        self._limit = limit
        self._calls_at_start = api.calls
        self._peeled = False
        self._last_fork_is_recent = False
        self._reset()

    def _reset(self) -> None:
        # Tip SHAs of every listed ref, and (rank, listing position) of the
        # ones not yet ruled out.
        self._seen: Set[str] = set()
        self._open: Dict[str, Tuple[int, int]] = {}
        self._position = 0
        self._listings_complete = False
        # Set once the pinned object is known to be a commit in the network.
        self._commit_exists = False
        # A ref (name or SHA) known not to contain the commit.
        self._anchor = ''
        # True when the anchor's recent history already covers the commit's
        # own ancestors, so listing those separately would rule out nothing.
        self._forked_near_anchor_tip = False
        self._default_ruled_out = False

    # -- request plumbing ---------------------------------------------------

    def _charge(self) -> None:
        """
        Raises:
            _SearchExhausted: If this search has used its request limit.
        """
        if self._spent() >= self._limit:
            raise _SearchExhausted()

    def _spent(self) -> int:
        return self._api.calls - self._calls_at_start

    def _get(self, path: str, allow_404: bool = False) -> Any:
        self._charge()
        return self._api.get_json(path, allow_404=allow_404)

    def _list(self, path: str, first_page: int, max_pages: int) -> Tuple[List[Any], bool]:
        """List an endpoint up to ``max_pages``, one budget check per page."""
        items: List[Any] = []
        complete = False
        for pages in range(first_page, max_pages + 1):
            self._charge()
            # Pages already fetched are served from the GraphApi cache, so
            # each iteration costs at most one request.
            items, complete = self._api.get_paginated(path, max_pages=pages)
            if complete:
                break
        return items, complete

    # -- search -------------------------------------------------------------

    def run(self) -> _Verdict:
        """
        Search for a ref containing the commit.

        Raises:
            ApiBudgetExceeded: If the per-scan request budget ran out.
            ApiError: If a request failed or the commit does not exist.
        """
        try:
            try:
                found = self._search()
            except _TagObject as tag:
                # Tags are listed by the commit they point at, so the search
                # is repeated for that commit (within the same request limit).
                self._sha = tag.commit_sha
                self._peeled = True
                self._reset()
                found = self._search()
        except _SearchExhausted:
            return self._verdict(
                _UNVERIFIED, f"the limit of {self._limit} API requests per pinned commit was reached")
        if found:
            return self._verdict(_VERIFIED)
        if self._open:
            # Unreachable while _search compares every open ref, kept so an
            # early return there can never be mistaken for an impostor.
            return self._verdict(_UNVERIFIED, "not every branch and tag was checked")
        if not self._listings_complete:
            return self._verdict(
                _UNVERIFIED,
                f"the repository has more than {_MAX_TAG_PAGES * _PAGE_SIZE} tags or "
                f"{_MAX_BRANCH_PAGES * _PAGE_SIZE} branches, which is more than is listed")
        return self._verdict(_IMPOSTOR)

    def _verdict(self, outcome: str, reason: str = '') -> _Verdict:
        return _Verdict(outcome=outcome, refs_checked=len(self._seen) - len(self._open),
                        refs_total=len(self._seen), reason=reason)

    def _search(self) -> bool:
        tags_path = f"{self._base}/tags"
        # This exact call is shared with the other checks that list tags.
        tag_items, tags_complete = self._api.get_paginated(tags_path, max_pages=_SHARED_TAG_PAGES)
        if self._add_refs(_ref_tips(tag_items, tags_path), is_tag=True):
            return True

        if self._default_ref:
            contained = self._compare(self._default_ref)
            if contained:
                return True
            # None (no shared history) rules the branch out as well, but
            # its history then says nothing about the commit's ancestors.
            self._default_ruled_out = True
            if contained is not None:
                self._set_anchor(self._default_ref)

        branches_path = f"{self._base}/branches"
        branch_items, branches_complete = self._list(branches_path, 1, _MAX_BRANCH_PAGES)
        if self._add_refs(_ref_tips(branch_items, branches_path), is_tag=False):
            return True

        if not tags_complete:
            more_tags, tags_complete = self._list(tags_path, _SHARED_TAG_PAGES + 1, _MAX_TAG_PAGES)
            if self._add_refs(_ref_tips(more_tags[_SHARED_TAG_PAGES * _PAGE_SIZE:], tags_path),
                              is_tag=True):
                return True
        self._listings_complete = tags_complete and branches_complete

        early = [tip for tip in self._ordered() if self._open[tip][0] <= _RANK_RELEASE_BRANCH]
        if self._compare_tips(early[:_EARLY_BRANCH_COMPARES]):
            return True

        self._rule_out_by_history()
        return self._compare_tips(self._ordered())

    def _add_refs(self, tips: List[Tuple[str, str]], is_tag: bool) -> bool:
        """Record listed refs as open; True if one of them points at the commit."""
        for name, tip in tips:
            if tip == self._sha:
                return True
            if not is_tag and name == self._default_branch and self._default_ruled_out:
                # Already compared by name; a tag at the same commit is ruled
                # out with it.
                self._seen.add(tip)
                self._open.pop(tip, None)
                continue
            rank = _RANK_TAG if is_tag else _branch_rank(name, self._default_branch)
            self._position += 1
            if tip not in self._seen:
                self._seen.add(tip)
                self._open[tip] = (rank, self._position)
            elif tip in self._open and rank < self._open[tip][0]:
                self._open[tip] = (rank, self._open[tip][1])
        return False

    def _ordered(self) -> List[str]:
        return sorted(self._open, key=lambda tip: self._open[tip])

    def _compare_tips(self, tips: List[str]) -> bool:
        for tip in tips:
            if tip not in self._open:
                continue  # ruled out by an earlier comparison in this loop
            if self._compare(tip):
                return True
            self._open.pop(tip, None)
            if not self._anchor:
                self._set_anchor(tip)
        return False

    def _set_anchor(self, ref: str) -> None:
        self._anchor = ref
        self._forked_near_anchor_tip = self._last_fork_is_recent

    def _compare(self, base: str) -> Optional[bool]:
        """
        Ask whether ``base`` (a branch name or tip SHA) contains the commit.

        Returns:
            True or False, or None when ``base`` could not be compared (it
            shares no history with the commit, or no longer exists) - which
            also means it does not contain the commit.

        Raises:
            ApiError: If the pinned SHA is not a commit of the network.
            _TagObject: If it is an annotated tag object.
        """
        data = self._get(f"{self._base}/compare/{base}...{self._sha}", allow_404=True)
        if data is None:
            # 404 covers "no such commit" and "no common ancestor" alike.
            self._require_commit()
            self._last_fork_is_recent = False
            return None
        status = data.get('status') if isinstance(data, dict) else None
        if status not in _KNOWN_STATUSES:
            raise ApiError(f"unexpected response shape from {self._base}/compare")
        if status in _CONTAINED_STATUSES:
            return True
        self._rule_out_ancestors(data)
        # The commit's ancestors are the ones listed here plus those of the
        # merge base; when the listing is whole and the base has moved on by
        # less than a page, the base's history shows the same commits.
        commits = data.get('commits')
        behind, total = data.get('behind_by'), data.get('total_commits')
        self._last_fork_is_recent = (
            isinstance(commits, list) and isinstance(total, int) and total == len(commits)
            and isinstance(behind, int) and not isinstance(behind, bool) and 0 <= behind < _PAGE_SIZE)
        return False

    def _rule_out_ancestors(self, comparison: Dict[str, Any]) -> None:
        """Drop open refs the comparison shows to be proper ancestors of the commit."""
        ancestors = []
        merge_base = comparison.get('merge_base_commit')
        if isinstance(merge_base, dict):
            ancestors.append(merge_base.get('sha'))
        commits = comparison.get('commits')
        if isinstance(commits, list):
            ancestors.extend(c.get('sha') for c in commits[:_MAX_COMPARE_COMMITS] if isinstance(c, dict))
        for sha in ancestors:
            if isinstance(sha, str) and sha != self._sha:
                self._open.pop(sha, None)

    def _require_commit(self) -> None:
        """
        Raises:
            ApiError: If the pinned SHA does not name a commit.
            _TagObject: If it names an annotated tag object that points at a commit.
        """
        if self._commit_exists:
            return
        if self._get(f"{self._base}/git/commits/{self._sha}", allow_404=True) is None:
            if not self._peeled:
                tag = self._get(f"{self._base}/git/tags/{self._sha}", allow_404=True)
                target = tag.get('object') if isinstance(tag, dict) else None
                if (isinstance(target, dict) and target.get('type') == 'commit'
                        and is_full_sha(str(target.get('sha')))):
                    raise _TagObject(target['sha'])
            raise ApiError(f"{self._sha} is not a commit GitHub can find for this repository", 404)
        self._commit_exists = True

    def _rule_out_by_history(self) -> None:
        """List recent history to rule out many refs with few requests."""
        if self._anchor:
            # Everything reachable from a ref that lacks the commit lacks it too.
            self._rule_out_listed(self._anchor)
        if not self._anchor or not self._forked_near_anchor_tip:
            # Every ancestor of the commit other than itself lacks it.
            self._rule_out_listed(self._sha)

    def _rule_out_listed(self, start: str) -> None:
        path = f"{self._base}/commits"
        for pages in range(1, _HISTORY_PAGES + 1):
            # When the open refs fit in what is left of the limit, comparing
            # each one settles the question for certain; history is listed
            # only when that is out of reach.
            if len(self._open) <= self._limit - self._spent():
                return
            self._charge()
            items, complete = self._api.get_paginated(path, {'sha': start}, max_pages=pages)
            open_before = len(self._open)
            for item in items[(pages - 1) * _PAGE_SIZE:]:
                sha = item.get('sha') if isinstance(item, dict) else None
                if isinstance(sha, str) and sha != self._sha:
                    self._open.pop(sha, None)
            # A page that rules out fewer refs than this costs more than
            # comparing those refs directly.
            if complete or open_before - len(self._open) < _MIN_PAGE_YIELD:
                return


def _usable_branch_name(name: Any) -> bool:
    return (isinstance(name, str) and bool(_PLAIN_BRANCH_RE.match(name))
            and '..' not in name and not name.startswith('/') and not name.endswith('/'))


class ImpostorCommitCheck(GraphCheck):
    """SHA pins that do not belong to the repository they name."""

    name = 'impostor-commit'

    def __init__(self, max_requests_per_commit: int = MAX_REQUESTS_PER_COMMIT):
        """
        Args:
            max_requests_per_commit: API requests one pinned commit may cost
                before it is reported as unverified.
        """
        self._limit = max_requests_per_commit

    def run(self, graph: ActionGraph, api: GraphApi) -> CheckResult:
        """
        Verify every SHA-pinned action against the repository it names.

        Args:
            graph: The resolved action graph.
            api: Budgeted GitHub API access.

        Returns:
            Findings for impostor and unverified commits; errors for actions
            that could not be evaluated.
        """
        result = CheckResult()

        # The same commit of the same repository is searched once, however
        # many subpaths or spellings reference it.
        groups: Dict[Tuple[str, str], List[GraphAction]] = {}
        for action in graph.actions.values():
            # GitHub resolves a SHA in any letter case, so an upper-case pin
            # is the same pin and must not escape the check by its spelling.
            sha = normalize_full_sha(action.parsed.ref)
            if sha:
                key = (action.parsed.repo_full_name.lower(), sha)
                groups.setdefault(key, []).append(action)

        budget_message = ''
        for (_, sha), actions in groups.items():
            if budget_message:
                self._record_error(result, actions, budget_message)
                continue
            try:
                verdict = self._search(api, actions, sha)
            except ApiBudgetExceeded as e:
                budget_message = f"commit ownership was not checked: {e}"
                self._record_error(result, actions, budget_message)
                continue
            except ApiError as e:
                self._record_error(result, actions, f"could not check that the commit belongs to "
                                                    f"the repository: {e}")
                continue
            for action in actions:
                finding = self._finding(action, sha, verdict)
                if finding is not None:
                    result.findings.append(finding)
        return result

    def _search(self, api: GraphApi, actions: List[GraphAction], sha: str) -> _Verdict:
        parsed = actions[0].parsed
        if parsed.repo in ('.', '..'):
            raise ApiError("the repository name is not a valid GitHub repository name")
        default_branch = ''
        for action in actions:
            candidate = action.repo_meta.get('default_branch')
            if isinstance(candidate, str) and candidate:
                default_branch = candidate
                break
        return _CommitSearch(api, parsed.owner, parsed.repo, sha, default_branch, self._limit).run()

    @staticmethod
    def _record_error(result: CheckResult, actions: List[GraphAction], message: str) -> None:
        text = SecurityUtils.strip_control_chars(message, keep_newlines=False)[:500]
        for action in actions:
            item = SecurityUtils.strip_control_chars(action.ref, keep_newlines=False)[:300]
            result.errors.append((item, text))

    @staticmethod
    def _finding(action: GraphAction, sha: str, verdict: _Verdict) -> Optional[Dict[str, Any]]:
        if verdict.outcome == _VERIFIED:
            return None
        repo = action.parsed.repo_full_name
        extra = {'commit_sha': sha, 'repository': repo,
                 'refs_checked': verdict.refs_checked, 'refs_total': verdict.refs_total}
        if verdict.outcome == _IMPOSTOR:
            return make_finding(
                RULE_IMPOSTOR_COMMIT,
                f"Pinned commit does not belong to {repo}",
                'critical',
                f"{action.ref} pins commit {sha}, which is not reachable from any branch or tag of "
                f"{repo} (all {verdict.refs_total} distinct branch and tag commits were checked). "
                f"GitHub serves commits that exist only in a fork under the parent repository's "
                f"name, so this reference looks like a pin to {repo} but runs code its maintainers "
                f"never published there. This is how impostor-commit attacks are delivered; it can "
                f"also be a deliberate pin to an unmerged change in a fork, or to a commit whose "
                f"branch was deleted.",
                f"Pin a commit that belongs to {repo}, such as the commit of a release tag. If the "
                f"fork's code is really intended, review it and reference the fork by its own "
                f"owner/name so the workflow says where the code comes from.",
                action, **extra)
        return make_finding(
            RULE_COMMIT_UNVERIFIED,
            f"Could not verify that the pinned commit belongs to {repo}",
            'medium',
            f"{action.ref} pins commit {sha}. ActChain did not find it on a branch or tag of {repo}, "
            f"but could not rule every one of them out: {verdict.refs_checked} of "
            f"{verdict.refs_total} listed distinct branch and tag commits were checked before the "
            f"search stopped because {verdict.reason}. The commit may belong to the repository, or "
            f"it may exist only in a fork (GitHub serves fork commits under the parent "
            f"repository's name).",
            f"Confirm on github.com that the commit page for {sha} names a branch or tag of {repo} "
            f"(a fork-only commit shows a warning that it does not belong to any branch of the "
            f"repository), or pin the commit of a release tag instead.",
            action, **extra)
