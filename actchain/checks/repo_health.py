# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Renamed, archived and disabled action repositories.

Works from the repository facts recorded at discovery, so the only requests
it makes are one ``/users/{owner}`` probe per distinct former owner of a
renamed repository.
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from ..constants import RULE_REPO_ARCHIVED, RULE_REPO_DISABLED, RULE_REPO_RENAMED
from ..core.refs import ActionRef
from ..utils.security_utils import SecurityUtils
from .api import ApiError, GraphApi
from .base import CheckResult, GraphCheck, make_finding
from .graph import ActionGraph, GraphAction

# Refs quoted in the description / stored on the finding, per finding.
_MAX_REFS_IN_TEXT = 5
_MAX_AFFECTED_REFS = 20
_MAX_REF_CHARS = 200
# Sorts actions with an unusable depth after every real one.
_UNKNOWN_DEPTH = 1 << 30

# Same shape as the owner/repo part of the action reference grammar. A
# canonical name that does not match is treated as unavailable, not compared.
_FULL_NAME_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})?/[A-Za-z0-9._-]{1,100}$')


def _clean(value: Any, limit: int = _MAX_REF_CHARS) -> str:
    return SecurityUtils.strip_control_chars(str(value)[:limit * 2], keep_newlines=False)[:limit]


def _depth(action: GraphAction) -> int:
    depth = action.depth
    if isinstance(depth, int) and not isinstance(depth, bool) and depth >= 0:
        return depth
    return _UNKNOWN_DEPTH


@dataclass
class _Repo:
    """What the actions referencing one repository name say about it."""

    written: str                              # owner/repo as written (first spelling seen)
    actions: List[GraphAction] = field(default_factory=list)
    canonical: Optional[str] = None           # full_name reported by GitHub
    archived: Optional[bool] = None           # None = not determined
    disabled: Optional[bool] = None

    def absorb(self, action: GraphAction) -> None:
        self.actions.append(action)
        meta = action.repo_meta if isinstance(action.repo_meta, dict) else {}

        full_name = meta.get('full_name')
        if self.canonical is None and isinstance(full_name, str) and _FULL_NAME_RE.match(full_name):
            self.canonical = full_name
        # A repository flagged by any of its actions is flagged.
        for key in ('archived', 'disabled'):
            value = meta.get(key)
            if isinstance(value, bool):
                setattr(self, key, value or bool(getattr(self, key)))

    @property
    def renamed(self) -> bool:
        return self.canonical is not None and self.canonical.lower() != self.written.lower()

    @property
    def identity(self) -> str:
        """Key under which two spellings of the same repository coincide."""
        return (self.canonical or self.written).lower()

    def undetermined(self) -> List[str]:
        missing = []
        if self.canonical is None:
            missing.append('current name')
        if self.archived is None:
            missing.append('archived state')
        if self.disabled is None:
            missing.append('disabled state')
        return missing


def _anchor_and_refs(actions: List[GraphAction]) -> Tuple[GraphAction, List[str], str]:
    """Shallowest action, bounded affected refs, and their rendering for text."""
    ordered = sorted(actions, key=lambda a: (_depth(a), str(a.ref)))
    refs: List[str] = []
    for action in ordered:
        shown = _clean(action.ref)
        if shown not in refs:
            refs.append(shown)
    text = ', '.join(refs[:_MAX_REFS_IN_TEXT])
    if len(refs) > _MAX_REFS_IN_TEXT:
        text += f' and {len(refs) - _MAX_REFS_IN_TEXT} more'
    return ordered[0], refs[:_MAX_AFFECTED_REFS], text


class RepoHealthCheck(GraphCheck):
    """Renamed, archived and disabled action repositories."""

    name = 'repo-health'

    def run(self, graph: ActionGraph, api: GraphApi) -> CheckResult:
        """
        Report action repositories that were renamed, archived or disabled.

        Args:
            graph: The resolved action graph.
            api: Budgeted GitHub API access (used only to probe whether the
                former owner of a renamed repository still exists).

        Returns:
            One finding per distinct repository per rule; an error for every
            repository whose state could not be determined.
        """
        result = CheckResult()
        repos = self._group(graph, result)

        for key in sorted(repos):
            repo = repos[key]
            missing = repo.undetermined()
            if missing:
                result.errors.append((
                    _clean(repo.written),
                    f"repository metadata unavailable ({', '.join(missing)}); not checked"))
            if repo.renamed:
                self._report_rename(repo, api, result)

        self._report_flag(repos, 'archived', result)
        self._report_flag(repos, 'disabled', result)
        return result

    @staticmethod
    def _group(graph: ActionGraph, result: CheckResult) -> Dict[str, _Repo]:
        repos: Dict[str, _Repo] = {}
        for ref in graph.actions:
            action = graph.actions[ref]
            parsed = getattr(action, 'parsed', None)
            if not isinstance(parsed, ActionRef):
                result.errors.append((_clean(ref), 'action reference could not be interpreted'))
                continue
            written = parsed.repo_full_name
            repos.setdefault(written.lower(), _Repo(written=written)).absorb(action)
        return repos

    @staticmethod
    def _report_rename(repo: _Repo, api: GraphApi, result: CheckResult) -> None:
        anchor, refs, refs_text = _anchor_and_refs(repo.actions)
        old_owner = repo.written.split('/', 1)[0]
        new_owner = (repo.canonical or '').split('/', 1)[0]
        owner_changed = old_owner.lower() != new_owner.lower()

        severity = 'medium'
        claimable = False
        if owner_changed:
            # old_owner passed the action reference grammar, so it is safe in a path.
            try:
                account = api.get_json(f"/users/{old_owner}", allow_404=True)
            except ApiError as e:  # includes ApiBudgetExceeded; cached probes still answer
                result.errors.append((
                    _clean(repo.written),
                    f"could not check whether the former owner '{old_owner}' still exists: {_clean(e, 300)}"))
            else:
                if account is None:
                    severity = 'high'
                    claimable = True
                elif not isinstance(account, dict):
                    result.errors.append((
                        _clean(repo.written),
                        f"unexpected response while checking the former owner '{old_owner}'"))

        description = (
            f"'{repo.written}' is no longer the name of this repository: GitHub redirects it to "
            f"'{repo.canonical}'. The reference only works through that redirect, and whoever "
            f"controls the old name can publish their own code under it (repojacking). ")
        if claimable:
            description += (
                f"The former owner account '{old_owner}' does not exist any more, so the old "
                f"namespace is unregistered and can be claimed by anyone. ")
        elif owner_changed:
            description += (
                f"The former owner account '{old_owner}' still exists and could recreate a "
                f"repository under the old name. ")
        else:
            description += "The owner did not change, so only that owner can reuse the old name. "
        description += f"Used as: {refs_text}."

        result.findings.append(make_finding(
            RULE_REPO_RENAMED,
            f"Action repository was renamed or transferred: {repo.written}",
            severity,
            description,
            f"Reference the repository by its current name, '{repo.canonical}'.",
            anchor,
            affected_refs=refs,
            repository=repo.written,
            current_name=repo.canonical,
            old_owner_claimable=claimable,
        ))

    @staticmethod
    def _report_flag(repos: Dict[str, _Repo], flag: str, result: CheckResult) -> None:
        # Old and new spellings of a renamed repository are one repository.
        flagged: Dict[str, List[_Repo]] = {}
        for key in sorted(repos):
            if getattr(repos[key], flag) is True:
                flagged.setdefault(repos[key].identity, []).append(repos[key])

        for identity in sorted(flagged):
            group = flagged[identity]
            name = group[0].canonical or group[0].written
            actions = [action for repo in group for action in repo.actions]
            anchor, refs, refs_text = _anchor_and_refs(actions)
            if flag == 'archived':
                finding = make_finding(
                    RULE_REPO_ARCHIVED,
                    f"Action repository is archived: {name}",
                    'medium',
                    f"'{name}' is archived: it is read-only and will not receive security fixes. "
                    f"Pinning the current commit is still safe today, but any vulnerability found "
                    f"later will stay unpatched. Used as: {refs_text}.",
                    "Plan a move to a maintained alternative or vendor the action.",
                    anchor, affected_refs=refs, repository=name)
            else:
                finding = make_finding(
                    RULE_REPO_DISABLED,
                    f"Action repository is disabled: {name}",
                    'high',
                    f"'{name}' has been disabled by GitHub, which usually follows a terms of "
                    f"service or abuse action; its content may become unavailable at any time and "
                    f"should not be trusted without review. Used as: {refs_text}.",
                    "Stop using this action, or review why the repository was disabled before "
                    "relying on it.",
                    anchor, affected_refs=refs, repository=name)
            result.findings.append(finding)
