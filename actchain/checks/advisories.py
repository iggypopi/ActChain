# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Known-vulnerable and compromised action versions (GitHub Advisory Database).

The reviewed advisories of the "actions" ecosystem are fetched once per scan
and matched locally against every action in the graph, at any depth.

Advisories speak in version ranges while workflows reference tags, branches
and commits, so the version in use is derived from the tags that point at
the commit that was scanned (plus the reference as written, which names that
commit too). The verdict therefore belongs to the commit: a tag, a release
and a SHA that name the same commit get the same outcome. When the names of
the commit cannot settle whether an advisory applies, the action is reported
as "version unknown" or "compromised, unverified" rather than passing as
clean.

Known limits (documented, not detected):

* A commit whose only version tags lie outside an advisory's range is
  reported clean. Whoever can push tags to the repository can therefore
  remove the vulnerable tag from a commit and leave only an unaffected one;
  advisories identify releases by name, so nothing ties them to the commit.
  The same holds for a floating tag that the range boundary splits ("v45"
  against "<= 45.0.7"): a release tag outside the range on the same commit
  settles it as clean, because that is how every patched release looks.
* A repository that was renamed is matched to advisories filed under its
  earlier name only while the repository-name part is unchanged and the
  earlier name still redirects (see ``_former_names``).
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple

from ..constants import (
    RULE_ADVISORY_FLOATING_TAG,
    RULE_ADVISORY_VERSION_UNKNOWN,
    RULE_COMPROMISED_ACTION,
    RULE_COMPROMISED_UNVERIFIED,
    RULE_KNOWN_VULNERABLE_ACTION,
)
from ..core.refs import is_full_sha, parse_action_ref
from ..utils.security_utils import SecurityUtils
from .api import ApiError, GraphApi
from .base import CheckError, CheckResult, GraphCheck, make_finding
from .graph import ActionGraph, GraphAction
from .versions import (
    Coverage, RangeError, Version, VersionRange, coverage, is_alias_range, names_alias_release, parse_range,
    parse_version
)

_ADVISORY_PARAMS = {'ecosystem': 'actions', 'type': 'reviewed'}
_ADVISORY_MAX_PAGES = 5
# Shared with the other check that lists tags: the request must stay
# byte-identical (path, no params, three pages) to be served from the cache.
_TAG_MAX_PAGES = 3
# Repositories with advisories are listed further when three pages were not
# all of their tags; the pages already fetched come from the cache.
_TAG_EXTENDED_MAX_PAGES = 10
# Advisories keep the repository name they were filed under. Repositories
# that share only the name part with an action in the graph are resolved to
# see whether they are that action's repository under an earlier name; the
# scanned content chooses those names, so the lookups are capped.
_MAX_FORMER_NAME_LOOKUPS = 30
_MAX_PACKAGE_ERRORS = 20

_ECOSYSTEM = 'actions'
_MALICIOUS_CWE = 'CWE-506'
_SEVERITIES = ('low', 'medium', 'high', 'critical')
_GHSA_RE = re.compile(r'GHSA(?:-[0-9a-z]{4}){3}')
_CVE_RE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,10}')
_ADVISORY_URL_PREFIX = 'https://github.com/advisories/'
_PACKAGE_URL_PREFIXES = ('https://github.com/', 'http://github.com/', 'github.com/')
# First path segment after owner/repo in a repository URL that addresses a
# ref, so what follows is not a path inside the repository.
_URL_VIEW_SEGMENTS = ('tree', 'blob')
_GIT_SUFFIX = '.git'

_MAX_SUMMARY = 200
_MAX_SHORT = 80
_MAX_ITEM = 300
_MAX_SHOWN = 3


def _clean(text: Any, limit: int) -> str:
    return SecurityUtils.strip_control_chars(str(text), keep_newlines=False)[:limit]


@dataclass(frozen=True)
class _Range:
    """One vulnerable range of an advisory for one package name."""

    raw: str                          # sanitized range text
    parsed: Optional[VersionRange]    # None when the range could not be parsed
    first_patched: Optional[str]


@dataclass
class _Advisory:
    """A live advisory, reduced to what findings need (all text sanitized)."""

    ghsa_id: str
    cve_id: Optional[str]
    url: str
    summary: str
    severity: str
    malicious: bool
    # Lower-cased package name -> ranges listed for that package.
    ranges: Dict[str, List[_Range]] = field(default_factory=dict)
    # Affected-package entries that could not be read: whatever they cover
    # is missing from ``ranges``.
    unreadable_packages: int = 0


@dataclass(frozen=True)
class _Tags:
    """Version tags of one repository, grouped by the commit they point at."""

    by_commit: Dict[str, Tuple[Version, ...]]
    # Every tag of the repository was listed and attributed to a commit.
    complete: bool
    # Why the listing is missing or shorter than it could have been.
    error: Optional[str] = None


def _repo_key(name: Any) -> Optional[str]:
    """Lower-cased owner/repo of a bare repository name, else None."""
    parsed = parse_action_ref(name) if isinstance(name, str) else None
    if parsed is None or parsed.subpath or parsed.ref or parsed.repo in ('.', '..'):
        return None
    return parsed.repo_full_name.lower()


def _package_key(name: Any) -> Optional[str]:
    """
    Normalize an advisory package name to lower-cased owner/repo[/subpath].

    Package names are typed by advisory curators, so the usual ways of
    writing a repository (a github.com URL, a trailing slash or ".git",
    surrounding whitespace) are accepted. Returns None for anything else.
    """
    if not isinstance(name, str):
        return None
    name = name.strip()
    from_url = False
    for prefix in _PACKAGE_URL_PREFIXES:
        if name.lower().startswith(prefix):
            name, from_url = name[len(prefix):], True
            break
    name = name.rstrip('/')
    if name.lower().endswith(_GIT_SUFFIX):
        name = name[:-len(_GIT_SUFFIX)]
    # No action can be referenced through a "." or ".." path segment, so a
    # name that has one would be indexed under a key nothing ever matches.
    if any(segment in ('', '.', '..') for segment in name.split('/')):
        return None
    parsed = parse_action_ref(name)
    if parsed is None or parsed.ref:
        return None
    if from_url and parsed.subpath.split('/')[0] in _URL_VIEW_SEGMENTS:
        return None
    return parsed.base.lower()


def _first_patched(value: Any) -> Optional[str]:
    if isinstance(value, dict):
        value = value.get('identifier')
    if not isinstance(value, str) or not value.strip():
        return None
    return _clean(value.strip(), _MAX_SHORT)


def _parse_advisory(raw: Any) -> Optional[_Advisory]:
    """
    Reduce one API advisory object to an :class:`_Advisory`.

    Returns:
        None for a withdrawn advisory. Otherwise the advisory, whose
        ``ranges`` may be empty (no package of the actions ecosystem could
        be read - the caller reports that, because the list is requested
        for that ecosystem only) and whose ``unreadable_packages`` counts
        the entries that could not be read.

    Raises:
        CheckError: If the object does not have the documented shape.
    """
    if not isinstance(raw, dict):
        raise CheckError('unexpected advisory shape in the GitHub advisory list')
    ghsa_id = raw.get('ghsa_id')
    vulnerabilities = raw.get('vulnerabilities')
    if not isinstance(ghsa_id, str) or not _GHSA_RE.fullmatch(ghsa_id) or not isinstance(vulnerabilities, list):
        raise CheckError('unexpected advisory shape in the GitHub advisory list')
    if raw.get('withdrawn_at'):
        return None

    cve_id = raw.get('cve_id')
    severity = raw.get('severity')
    cwes = raw.get('cwes')
    cwe_ids = [cwe.get('cwe_id') for cwe in cwes if isinstance(cwe, dict)] if isinstance(cwes, list) else []

    advisory = _Advisory(
        ghsa_id=ghsa_id,
        cve_id=cve_id if isinstance(cve_id, str) and _CVE_RE.fullmatch(cve_id) else None,
        # Built from the validated id; the URL in the response is not used.
        url=_ADVISORY_URL_PREFIX + ghsa_id,
        summary=_clean(raw.get('summary') or '', _MAX_SUMMARY),
        severity=severity if severity in _SEVERITIES else 'medium',
        malicious=_MALICIOUS_CWE in cwe_ids,
    )

    for vulnerability in vulnerabilities:
        package = vulnerability.get('package') if isinstance(vulnerability, dict) else None
        ecosystem = package.get('ecosystem') if isinstance(package, dict) else None
        if not isinstance(ecosystem, str):
            # It may be an actions package: unreadable is not "another ecosystem".
            advisory.unreadable_packages += 1
            continue
        if ecosystem.strip().lower() != _ECOSYSTEM:
            continue
        key = _package_key(package.get('name'))
        if key is None:
            advisory.unreadable_packages += 1
            continue
        range_text = vulnerability.get('vulnerable_version_range')
        try:
            parsed: Optional[VersionRange] = parse_range(range_text)
        except RangeError:
            parsed = None
        advisory.ranges.setdefault(key, []).append(_Range(
            raw=_clean(range_text, _MAX_SHORT),
            parsed=parsed,
            first_patched=_first_patched(vulnerability.get('first_patched_version')),
        ))

    return advisory


def _action_repo_names(action: GraphAction) -> List[str]:
    """Lower-cased owner/repo names of the action's repository: as written,
    then the canonical name GitHub reported for it when that differs."""
    names = [action.parsed.repo_full_name.lower()]
    canonical = _repo_key(action.repo_meta.get('full_name'))
    if canonical is not None and canonical not in names:
        names.append(canonical)
    return names


def _action_package_keys(action: GraphAction, former_names: Dict[str, List[str]]) -> List[str]:
    """
    Advisory package names that cover ``action``, most specific first.

    An advisory may name the repository or a subpath inside it, and the
    repository may have been renamed since the reference or the advisory
    was written, so the name as written, the canonical name and every
    earlier name found for the repository are tried, each with every
    leading part of the subpath.
    """
    repos = _action_repo_names(action)
    for name in former_names.get(repos[0], ()):
        if name not in repos:
            repos.append(name)

    segments = [part for part in action.parsed.subpath.split('/') if part]
    keys: List[str] = []
    for repo in repos:
        for depth in range(len(segments), -1, -1):
            key = '/'.join([repo] + segments[:depth]).lower()
            if key not in keys:
                keys.append(key)
    return keys


def _first(versions: List[Version], ranges: List[_Range], wanted: Coverage) -> Optional[Tuple[Version, _Range]]:
    """First (version, range) pair, range by range, with the wanted coverage."""
    for entry in ranges:
        if entry.parsed is None:
            continue
        for version in versions:
            if coverage(version, entry.parsed) is wanted:
                return version, entry
    return None


def _alias_tag_exists(entry: _Range, tags: Optional[_Tags]) -> bool:
    """True when the repository is known to have the floating tag that an
    alias range ("= 1") names (v1 or 1). A tag that was listed exists, also
    when the list is not complete."""
    if tags is None or entry.parsed is None or not is_alias_range(entry.parsed):
        return False
    wanted = entry.parsed.clauses[0].version.components
    return any(version.components == wanted for versions in tags.by_commit.values() for version in versions)


def _plural(count: int, singular: str, plural: str) -> str:
    return singular if count == 1 else plural


def _advisory_extra(advisory: _Advisory, entry: _Range) -> Dict[str, Any]:
    return {
        'ghsa_id': advisory.ghsa_id,
        'cve_id': advisory.cve_id,
        'url': advisory.url,
        'severity': advisory.severity,
        'vulnerable_version_range': entry.raw,
        'first_patched_version': entry.first_patched,
    }


class AdvisoryCheck(GraphCheck):
    """Known-vulnerable and compromised action versions (GitHub Advisory Database)."""

    name = 'advisories'

    def run(self, graph: ActionGraph, api: GraphApi) -> CheckResult:
        """
        Match every action in the graph against the published advisories.

        Args:
            graph: The resolved action graph.
            api: Budgeted GitHub API access.

        Returns:
            One finding per (action, advisory) that covers the version in
            use; one "compromised, unverified" (malware advisory) or
            "floating tag" (any other advisory) finding per (action,
            advisory) that covers only a partial tag sharing the commit with
            a release outside the range (a malware advisory with a range
            such as "= 1" also when the partial tag may be the one it
            lists); one
            "version unknown" finding per action whose repository has advisories that
            could not be settled; and an error per action or advisory that
            could not be evaluated.

        Raises:
            CheckError: If the advisory list could not be fetched in full or
                does not look like an advisory list.
        """
        result = CheckResult()
        if not graph.actions:
            return result

        index = self._load_advisories(api, result)
        former_names = self._former_names(graph, index, api, result)
        tag_cache: Dict[Tuple[str, str], _Tags] = {}

        for action in graph.actions.values():
            advisories = self._advisories_for(action, index, former_names)
            if advisories:
                self._evaluate(action, advisories, api, tag_cache, result)
        return result

    @staticmethod
    def _load_advisories(api: GraphApi, result: CheckResult) -> Dict[str, List[_Advisory]]:
        """Fetch all live advisories and index them by package name."""
        try:
            items, complete = api.get_paginated('/advisories', dict(_ADVISORY_PARAMS),
                                                max_pages=_ADVISORY_MAX_PAGES)
        except ApiError as e:
            raise CheckError(f'could not fetch the GitHub advisory list: {e}') from e
        if not complete:
            raise CheckError(
                f'the GitHub advisory list was not fetched in full: it has more than {len(items)} '
                'entries or its pagination did not end')
        # The ecosystem has had advisories since 2020: an empty answer means
        # the endpoint did not give us the database, not that there is none.
        if not items:
            raise CheckError('the GitHub advisory list came back empty')

        index: Dict[str, List[_Advisory]] = {}
        unreadable: List[str] = []
        for raw in items:
            advisory = _parse_advisory(raw)
            if advisory is None:
                continue
            # The list is requested for the actions ecosystem only, so an
            # advisory in it that yields no actions package at all (another
            # spelling of the ecosystem, no package entries) was not
            # understood: it covers something, and nothing was checked
            # against it.
            if (advisory.unreadable_packages or not advisory.ranges) and advisory.ghsa_id not in unreadable:
                unreadable.append(advisory.ghsa_id)
            for key in advisory.ranges:
                index.setdefault(key, []).append(advisory)

        for ghsa_id in unreadable[:_MAX_PACKAGE_ERRORS]:
            result.errors.append((
                ghsa_id,
                f'advisory {ghsa_id} lists an affected package that could not be interpreted, or no '
                'package of the actions ecosystem at all, so the actions it covers were not checked '
                'against it'))
        if len(unreadable) > _MAX_PACKAGE_ERRORS:
            result.errors.append((
                'advisory list',
                f'{len(unreadable) - _MAX_PACKAGE_ERRORS} more advisories list an affected package '
                'that could not be interpreted, or no package of the actions ecosystem at all'))
        return index

    @staticmethod
    def _former_names(graph: ActionGraph, index: Dict[str, List[_Advisory]], api: GraphApi,
                      result: CheckResult) -> Dict[str, List[str]]:
        """
        Advisory repositories that are earlier names of repositories in the graph.

        An advisory keeps the name its repository had when it was filed. A
        repository that moved to another owner afterwards is found by
        resolving the advisory repositories that share the repository-name
        part with an action in the graph and comparing the name GitHub
        reports for them today.

        Remaining limit: only advisory repositories that share the
        repository-name part with an action are looked up, and a name that
        answers 404 is taken as "not an earlier name". An advisory filed
        under a name whose repository part changed as well (old/tool ->
        new/tool-ng), or whose earlier name no longer redirects (the old
        owner account was deleted or the name was reused), is therefore not
        matched and nothing is reported. Closing that would take one lookup
        per distinct advisory repository on every scan (48 today), which is
        deliberately not spent; the repo-renamed check still reports the
        rename of the action's own repository.

        Returns:
            Lower-cased action repository (as written) -> lower-cased
            advisory repositories that resolve to it. An advisory repository
            that could not be resolved is recorded as an error for every
            action it might have covered.
        """
        known: Dict[str, Set[str]] = {}
        for action in graph.actions.values():
            names = _action_repo_names(action)
            known.setdefault(names[0], set()).update(names)
        by_repo_part: Dict[str, List[str]] = {}
        for written, names in known.items():
            for part in sorted({name.split('/')[1] for name in names}):
                by_repo_part.setdefault(part, []).append(written)

        former: Dict[str, List[str]] = {}
        unresolved: Dict[str, List[Tuple[str, str]]] = {}
        lookups = 0
        for advisory_repo in sorted({'/'.join(key.split('/')[:2]) for key in index}):
            candidates = [written for written in by_repo_part.get(advisory_repo.split('/')[1], ())
                          if advisory_repo not in known[written]]
            if not candidates:
                continue
            if lookups >= _MAX_FORMER_NAME_LOOKUPS:
                problem = f'the limit of {_MAX_FORMER_NAME_LOOKUPS} such lookups per scan was reached'
            else:
                lookups += 1
                try:
                    data = api.get_json(f'/repos/{advisory_repo}', allow_404=True)
                except ApiError as e:
                    problem = str(e)
                else:
                    if data is None:
                        # No repository answers to the name any more, so it
                        # is not the earlier name of one that exists.
                        continue
                    canonical = _repo_key(data.get('full_name')) if isinstance(data, dict) else None
                    if canonical is not None:
                        for written in candidates:
                            if canonical in known[written]:
                                former.setdefault(written, []).append(advisory_repo)
                        continue
                    problem = 'unexpected response shape for the repository'
            for written in candidates:
                unresolved.setdefault(written, []).append((advisory_repo, problem))

        for action in graph.actions.values():
            problems = unresolved.get(action.parsed.repo_full_name.lower())
            if not problems:
                continue
            shown = ', '.join(repo for repo, _ in problems[:_MAX_SHOWN])
            more = f' and {len(problems) - _MAX_SHOWN} more' if len(problems) > _MAX_SHOWN else ''
            result.errors.append((
                _clean(action.ref, _MAX_ITEM),
                f'advisories are filed for {shown}{more}, which may be an earlier name of the '
                f'repository of this action; that could not be checked: {problems[0][1]}'))
        return former

    @staticmethod
    def _advisories_for(action: GraphAction, index: Dict[str, List[_Advisory]],
                        former_names: Dict[str, List[str]]) -> List[Tuple[_Advisory, List[_Range]]]:
        """Live advisories that name the action's package, with their ranges for it."""
        found: Dict[str, Tuple[_Advisory, List[_Range]]] = {}
        for key in _action_package_keys(action, former_names):
            for advisory in index.get(key, ()):
                ranges = found.setdefault(advisory.ghsa_id, (advisory, []))[1]
                for item in advisory.ranges[key]:
                    if item not in ranges:
                        ranges.append(item)
        return list(found.values())

    @staticmethod
    def _load_tags(action: GraphAction, api: GraphApi, cache: Dict[Tuple[str, str], _Tags]) -> _Tags:
        """
        Version tags of the action's repository.

        Failures are remembered per repository so a repository that cannot
        be listed costs one attempt, however many actions come from it.
        """
        owner, repo = action.parsed.owner, action.parsed.repo
        cache_key = (owner, repo)
        if cache_key in cache:
            return cache[cache_key]

        path = f"/repos/{owner}/{repo}/tags"
        try:
            items, complete = api.get_paginated(path, max_pages=_TAG_MAX_PAGES)
        except ApiError as e:
            cache[cache_key] = _Tags({}, False, f'could not list tags to determine the version in use: {e}')
            return cache[cache_key]

        error = None
        if not complete:
            try:
                items, complete = api.get_paginated(path, max_pages=_TAG_EXTENDED_MAX_PAGES)
            except ApiError as e:
                error = f'could not list every tag to determine the version in use: {e}'

        by_commit: Dict[str, List[Version]] = {}
        for item in items:
            commit = item.get('commit') if isinstance(item, dict) else None
            sha = commit.get('sha') if isinstance(commit, dict) else None
            if not isinstance(sha, str) or not is_full_sha(sha.lower()):
                # A tag we cannot attribute to a commit might be the one in use.
                complete = False
                continue
            version = parse_version(item.get('name'))
            if version is not None:
                by_commit.setdefault(sha.lower(), []).append(version)

        cache[cache_key] = _Tags({sha: tuple(versions) for sha, versions in by_commit.items()}, complete, error)
        return cache[cache_key]

    @staticmethod
    def _versions(action: GraphAction, tags: Optional[_Tags]) -> Tuple[List[Version], List[Version]]:
        """
        Version names of the commit the action runs.

        Returns:
            (releases, partial): the full versions ("v1.5.0") and the
            partial ones ("v1", "v1.5") among the tags on the scanned commit
            and the reference as written.

            The reference as written is one more name of the same commit and
            gets no weight of its own: ``@v1``, ``@v1.5.0`` and the SHA of
            the commit both tags point at yield the same names, and so the
            same verdict.
        """
        written = parse_version(action.parsed.ref)
        at_commit = tags.by_commit.get(action.commit_sha.lower(), ()) if tags and action.commit_sha else ()

        releases: List[Version] = []
        partial: List[Version] = []
        seen = set()
        for version in ([written] if written is not None else []) + list(at_commit):
            if version.components in seen:
                continue
            seen.add(version.components)
            (releases if version.is_full else partial).append(version)
        return releases, partial

    def _evaluate(self, action: GraphAction, advisories: List[Tuple[_Advisory, List[_Range]]],
                  api: GraphApi, tag_cache: Dict[Tuple[str, str], _Tags], result: CheckResult) -> None:
        """Evaluate one action whose repository has live advisories."""
        item = _clean(action.ref, _MAX_ITEM)

        tags: Optional[_Tags] = None
        if action.commit_sha:
            tags = self._load_tags(action, api, tag_cache)
            if tags.error:
                result.errors.append((item, tags.error))

        releases, partial = self._versions(action, tags)
        written = parse_version(action.parsed.ref)
        # "No advisory covers it" needs every tag on the commit to have been
        # seen, unless the reference itself names the release.
        believable = (written is not None and written.is_full) or (tags is not None and tags.complete)

        unsettled = 0
        for advisory, ranges in advisories:
            # A release on the commit that the advisory covers settles it.
            match = _first(releases, ranges, Coverage.INSIDE)
            alias = None
            if match is None:
                alias = _first(partial, ranges, Coverage.INSIDE)
                if alias is not None and not releases:
                    # Only partial names, and the advisory covers one.
                    match = alias
                elif alias is not None:
                    # The advisory covers a partial tag on the commit, but
                    # every release tag on it is outside the range: this may
                    # be a later release the floating tag moved to, or the
                    # commit the advisory describes with one more tag pushed
                    # onto it. That cannot be told apart from here.
                    result.findings.append(
                        self._unverified_finding(action, advisory, alias[0], alias[1], releases))

            # "= 1" names the floating tag v1. In a repository that has no
            # such tag the advisory can only mean the release 1.0.0; while
            # it is unknown whether the tag exists, neither reading is safe.
            undecided_alias = False
            if match is None and alias is None:
                padded = self._alias_release(releases, ranges, tags)
                if padded is not None and tags is not None and tags.complete:
                    match = padded
                elif padded is not None:
                    undecided_alias = True
            if match is not None:
                result.findings.append(self._advisory_finding(action, advisory, match[0], match[1]))
                continue

            parsed = [entry for entry in ranges if entry.parsed is not None]
            if len(parsed) != len(ranges):
                result.errors.append((
                    item,
                    f'advisory {advisory.ghsa_id} lists a version range that could not be parsed, '
                    'so it is unknown whether this action is affected'))

            # A partial tag on the commit that the range boundary splits
            # ("v45" against "<= 45.0.7") may stand for an affected release.
            # For an ordered range a release tag on the commit outside the
            # range settles it: a floating tag on the patched release ("v6"
            # on v6.4.0 against "< 6.4.0") is how every fixed action looks
            # (see the known limits in the module docstring). Next to an
            # alias range of a malware advisory ("v1.0" against "= 1" in a
            # repository without a tag v1) it does not: the partial tag may
            # be what the advisory lists.
            straddle = self._straddling(partial, parsed, tags) if alias is None else None
            if straddle is not None and releases and advisory.malicious:
                named = self._straddling(
                    partial, [entry for entry in parsed if is_alias_range(entry.parsed)], tags)
                if named is not None:
                    result.findings.append(self._unverified_finding(
                        action, advisory, named[0], named[1], releases, straddles=True))

            # A release is outside every range it did not match. Without a
            # release, each range has to exclude some partial name of the commit.
            if undecided_alias:
                ruled_out = False
            elif releases:
                ruled_out = True
            else:
                ruled_out = straddle is None and bool(parsed) and all(
                    _first(partial, [entry], Coverage.OUTSIDE) is not None for entry in parsed)
            if not (ruled_out and believable):
                unsettled += 1

        # A failed tag listing is already recorded as an error for this action.
        if unsettled and not (tags is not None and tags.error):
            result.findings.append(self._unknown_finding(action, [advisory for advisory, _ in advisories], tags))

    @staticmethod
    def _alias_release(releases: List[Version], ranges: List[_Range],
                       tags: Optional[_Tags]) -> Optional[Tuple[Version, _Range]]:
        """
        First release on the commit that equals an alias range by zero
        padding (1.0.0 for "= 1", 1.2.0 for "= 1.2") in a repository that is
        not known to have the floating tag the range names.

        The floating tag is not on the scanned commit when this is called.
        Where it exists on another commit the advisory names that tag, and
        the release is outside the range.
        """
        for entry in ranges:
            if entry.parsed is None or not is_alias_range(entry.parsed) or _alias_tag_exists(entry, tags):
                continue
            for version in releases:
                if names_alias_release(version, entry.parsed):
                    return version, entry
        return None

    @staticmethod
    def _straddling(partial: List[Version], ranges: List[_Range],
                    tags: Optional[_Tags]) -> Optional[Tuple[Version, _Range]]:
        """
        First (partial version, range) pair of the commit whose coverage is
        undetermined.

        A partial name next to an alias range ("v1.0" against "= 1") counts
        only while the repository is not known to have the floating tag the
        range names: where that tag exists, it is what the advisory lists.
        """
        for entry in ranges:
            if entry.parsed is None or _alias_tag_exists(entry, tags):
                continue
            for version in partial:
                if coverage(version, entry.parsed) is Coverage.UNDETERMINED:
                    return version, entry
        return None

    @staticmethod
    def _advisory_finding(action: GraphAction, advisory: _Advisory, version: Version,
                          entry: _Range) -> Dict[str, Any]:
        identifier = advisory.ghsa_id + (f' / {advisory.cve_id}' if advisory.cve_id else '')
        package = action.parsed.base
        summary = f' Advisory summary: "{advisory.summary}".' if advisory.summary else ''
        where = (f'{package} is used at version {version.raw} '
                 f'(reference {action.ref}, commit {action.commit_sha or "unresolved"})')

        if entry.first_patched:
            fix = (f'Upgrade {package} to version {entry.first_patched} or later and pin it to the '
                   'commit SHA of that release.')
        else:
            fix = (f'The advisory lists no patched version: remove {package} or replace it with a '
                   'maintained alternative.')

        extra = {'advisory': _advisory_extra(advisory, entry), 'matched_version': version.raw}

        if advisory.malicious:
            return make_finding(
                RULE_COMPROMISED_ACTION,
                f'Action version listed as compromised: {package} ({advisory.ghsa_id})',
                'critical',
                f'{where}. The published GitHub security advisory {identifier} lists this version '
                f'(range "{entry.raw}") as compromised with embedded malicious code (CWE-506). This '
                'follows the version range of the advisory; the scanned commit itself was not '
                f'analysed for the malicious code.{summary} See {advisory.url}',
                f'{fix} Assume that secrets available to workflows which ran the affected version '
                'were exposed: rotate them and review the logs of those runs.',
                action, malicious=True, **extra)

        return make_finding(
            RULE_KNOWN_VULNERABLE_ACTION,
            f'Action version with a known vulnerability: {package} ({advisory.ghsa_id})',
            advisory.severity,
            f'{where}. The published GitHub security advisory {identifier} (severity '
            f'{advisory.severity}) covers this version (range "{entry.raw}").{summary} '
            f'See {advisory.url}',
            fix,
            action, **extra)

    @staticmethod
    def _unverified_finding(action: GraphAction, advisory: _Advisory, alias: Version, entry: _Range,
                            releases: List[Version], straddles: bool = False) -> Dict[str, Any]:
        """
        The advisory covers a partial tag on the commit - every release the
        tag stands for, or with ``straddles`` only some of them - and the
        commit also carries a release outside the range.

        For a malware advisory this is ``RULE_COMPROMISED_UNVERIFIED`` (high,
        not flagged malicious, blocks the pinning gate as missing coverage);
        for any other advisory the informational
        ``RULE_ADVISORY_FLOATING_TAG``. The text states only what is known.
        """
        identifier = advisory.ghsa_id + (f' / {advisory.cve_id}' if advisory.cve_id else '')
        package = action.parsed.base
        summary = f' Advisory summary: "{advisory.summary}".' if advisory.summary else ''
        named = [version.raw for version in releases[:_MAX_SHOWN]]
        release = _plural(len(named), 'release', 'releases') + ' ' + ', '.join(named)
        where = f'{package} is used at commit {action.commit_sha or "unresolved"} (reference {action.ref})'
        if advisory.malicious:
            about = (f'The published GitHub security advisory {identifier} reports embedded malicious '
                     f'code (CWE-506) for the range "{entry.raw}"')
        else:
            about = (f'The published GitHub security advisory {identifier} (severity {advisory.severity}) '
                     f'covers the range "{entry.raw}"')

        if straddles:
            # The range boundary falls among the releases the tag stands for.
            unknown = (f'ActChain cannot tell whether this commit is one of the releases the advisory '
                       f'describes: the tag {alias.raw} points at this commit and stands for releases '
                       f'of which some are inside the affected range, while the commit also carries '
                       f'{release} outside that range')
        elif entry.parsed is not None and is_alias_range(entry.parsed):
            # "= 1": the advisory names the tag itself.
            unknown = (f'ActChain cannot tell whether this commit is the one the advisory describes: '
                       f'{alias.raw} is listed by the advisory and points at this commit, which also '
                       f'carries {release} outside the affected range')
        else:
            # An ordered range: the advisory names releases, and the tag
            # stands for releases that are all inside it.
            unknown = (f'ActChain cannot tell whether this commit is one of the releases the advisory '
                       f'describes: the tag {alias.raw} points at this commit and stands only for '
                       f'releases inside the affected range, while the commit also carries {release} '
                       f'outside that range')
        recommendation = (
            f'Read the advisory to confirm that the commit in use is not the one it describes, and '
            f'reference {package} by the commit SHA of a release outside the advisory range, not by '
            f'the floating tag {alias.raw}.')
        extra = {'advisory': _advisory_extra(advisory, entry), 'floating_tag': alias.raw,
                 'release_versions': named}

        if advisory.malicious:
            return make_finding(
                RULE_COMPROMISED_UNVERIFIED,
                f'Cannot tell whether this is the compromised version: {package} ({advisory.ghsa_id})',
                'high',
                f'{where}. {about}. {unknown}. The scanned commit itself was not analysed for the '
                f'malicious code, so the pinning gate treats this as missing coverage and does not '
                f'pass it at any severity threshold.{summary} See {advisory.url}',
                recommendation,
                action, malicious=False, **extra)

        return make_finding(
            RULE_ADVISORY_FLOATING_TAG,
            f'Cannot tell whether an advisory applies to the commit in use: {package} ({advisory.ghsa_id})',
            'medium',
            f'{where}. {about}. {unknown}.{summary} See {advisory.url}',
            recommendation,
            action, **extra)

    @staticmethod
    def _unknown_finding(action: GraphAction, advisories: List[_Advisory], tags: Optional[_Tags]) -> Dict[str, Any]:
        package = action.parsed.base
        count = len(advisories)
        compromised = sum(1 for advisory in advisories if advisory.malicious)
        if not action.commit_sha:
            reason = 'the commit behind the reference could not be resolved'
        elif tags is not None and not tags.complete:
            reason = (f'the tag list of the repository was not complete, so a release tag that points at '
                      f'commit {action.commit_sha} may be missing from what could be listed')
        else:
            reason = f'no full release tag (such as v1.2.3) points at commit {action.commit_sha}'
        if compromised:
            about = (f', {compromised} of which {_plural(compromised, "reports", "report")} a release '
                     'compromised with embedded malicious code (CWE-506)')
        else:
            about = ', none of which reports a compromised release (CWE-506)'
        return make_finding(
            RULE_ADVISORY_VERSION_UNKNOWN,
            f'Cannot tell whether {package} is affected by published advisories',
            'medium',
            f'The GitHub Advisory Database has {count} security {_plural(count, "advisory", "advisories")} '
            f'for {package}{about}, but the version in use (reference {action.ref}) could not be '
            f'determined: {reason}. Advisories describe affected releases as version ranges, so this '
            'action could not be checked against all of them.',
            f'Reference {package} by a full release version (or the commit SHA of one) so it can be '
            f'checked, and review the advisories at https://github.com/{action.parsed.repo_full_name}'
            '/security/advisories.',
            action, advisory_count=count, compromised_advisory_count=compromised)
