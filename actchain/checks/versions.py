# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Version parsing and advisory range matching for action references.

Advisories describe affected versions as semver-style ranges
("<= 45.0.7", ">= 4.0.0, < 4.1.3", "= 1"), while workflows reference actions
by tag, branch or commit. This module turns tag-like strings into comparable
versions and evaluates them against those ranges.

Every input here is untrusted (tag names come from the scanned dependency
chain, range strings from an API response), so parsing is strict, bounded
and never raises on hostile text other than :class:`RangeError` for a range
that cannot be understood - which callers must treat as "could not check",
never as "not affected".
"""

import re
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple

_MAX_VERSION_LENGTH = 64
_MAX_RANGE_LENGTH = 200
_MAX_CLAUSES = 8
_FULL_COMPONENTS = 3

# One optional leading "v", then 1-6 dot-separated numeric components of at
# most 9 digits each. Anything else (pre-release or build suffixes such as
# "-rc1" or "-node20", prefixed monorepo tags, a 40-digit commit SHA) is not
# a version.
_VERSION_RE = re.compile(r'[vV]?([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})')
_CLAUSE_RE = re.compile(r'(<=|>=|<|>|=)\s*(\S+)')


class RangeError(ValueError):
    """A vulnerable-version range could not be parsed."""


class Coverage(Enum):
    """How the releases a version can denote relate to a range."""

    INSIDE = 'inside'                # every one of them is in the range
    OUTSIDE = 'outside'              # none of them is
    UNDETERMINED = 'undetermined'    # some are, some are not


@dataclass(frozen=True)
class Version:
    """A parsed numeric version."""

    components: Tuple[int, ...]
    raw: str  # the string it was parsed from

    @property
    def is_full(self) -> bool:
        """True when the version names one release (three or more components).

        Shorter versions ("v4", "v4.1") name a set of releases - every 4.x.y,
        every 4.1.z - without saying which one.
        """
        return len(self.components) >= _FULL_COMPONENTS


@dataclass(frozen=True)
class RangeClause:
    """One ``<operator> <version>`` constraint of a range."""

    operator: str
    version: Version


@dataclass(frozen=True)
class VersionRange:
    """A conjunction of clauses, e.g. ``>= 4.0.0, < 4.1.3``."""

    clauses: Tuple[RangeClause, ...]
    raw: str


def parse_version(text: object) -> Optional[Version]:
    """
    Parse a tag-like string as a numeric version.

    Args:
        text: Candidate string (a ref as written, or a tag name).

    Returns:
        The version, or None when the string is not purely numeric
        dot-separated components after one optional leading "v".
    """
    if not isinstance(text, str) or not text or len(text) > _MAX_VERSION_LENGTH:
        return None
    match = _VERSION_RE.fullmatch(text)
    if not match:
        return None
    return Version(tuple(int(part) for part in match.group(1).split('.')), text)


def parse_range(text: object) -> VersionRange:
    """
    Parse an advisory ``vulnerable_version_range`` string.

    Args:
        text: Range string: comma-separated ``<op> <version>`` clauses with
            ``op`` one of ``<``, ``<=``, ``>``, ``>=``, ``=``.

    Returns:
        The parsed range.

    Raises:
        RangeError: If the string is not a range this module understands
            (including versions with pre-release suffixes).
    """
    if not isinstance(text, str):
        raise RangeError('range is not a string')
    if len(text) > _MAX_RANGE_LENGTH:
        raise RangeError('range is too long')
    parts = text.split(',')
    if len(parts) > _MAX_CLAUSES:
        raise RangeError('range has too many clauses')

    clauses = []
    for part in parts:
        match = _CLAUSE_RE.fullmatch(part.strip())
        if not match:
            raise RangeError('range clause is not "<operator> <version>"')
        version = parse_version(match.group(2))
        if version is None:
            raise RangeError('range version is not numeric')
        clauses.append(RangeClause(match.group(1), version))
    return VersionRange(tuple(clauses), text)


def compare(left: Version, right: Version) -> int:
    """
    Compare two versions numerically, padding the shorter with zeros.

    Returns:
        -1, 0 or 1.
    """
    return _compare_components(left.components, right.components)


def _compare_components(left: Tuple[int, ...], right: Tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def _clause_holds(version: Version, clause: RangeClause) -> bool:
    order = compare(version, clause.version)
    if clause.operator == '<':
        return order < 0
    if clause.operator == '<=':
        return order <= 0
    if clause.operator == '>':
        return order > 0
    if clause.operator == '>=':
        return order >= 0
    return order == 0


def _partial_clause_coverage(version: Version, clause: RangeClause) -> Coverage:
    """
    Relate every release a partial version can denote to one clause.

    "v28" denotes the releases from 28.0.0 (included) up to 29 (excluded).
    A bound that lies inside that span splits it, which is the only case
    that cannot be decided.
    """
    lowest = version.components
    ceiling = lowest[:-1] + (lowest[-1] + 1,)
    bound = clause.version.components
    all_below = _compare_components(ceiling, bound) <= 0     # every release <  bound
    none_below = _compare_components(lowest, bound) >= 0     # every release >= bound
    all_above = _compare_components(lowest, bound) > 0       # every release >  bound

    if clause.operator == '<':
        inside, outside = all_below, none_below
    elif clause.operator == '<=':
        inside, outside = all_below, all_above
    elif clause.operator == '>':
        inside, outside = all_above, all_below
    elif clause.operator == '>=':
        inside, outside = none_below, all_below
    else:
        inside, outside = False, all_below or all_above
    if inside:
        return Coverage.INSIDE
    return Coverage.OUTSIDE if outside else Coverage.UNDETERMINED


def is_alias_range(version_range: VersionRange) -> bool:
    """True for a range that is one ``=`` clause with a partial version
    ("= 1"): it names a floating tag, not a release."""
    clauses = version_range.clauses
    return len(clauses) == 1 and clauses[0].operator == '=' and not clauses[0].version.is_full


def names_alias_release(version: Version, version_range: VersionRange) -> bool:
    """True when ``version`` is the release that an alias range equals by
    zero padding: 1.0.0 for "= 1", 1.2.0 for "= 1.2".

    :func:`coverage` reports such a release as outside the range, because
    the range names the floating tag. In a repository that has no tag of
    that name the release is the only thing the range can mean, which the
    caller has to establish from the tag list.
    """
    return (is_alias_range(version_range) and version.is_full
            and compare(version, version_range.clauses[0].version) == 0)


def coverage(version: Version, version_range: VersionRange) -> Coverage:
    """
    Relate ``version`` to ``version_range``.

    A full version names one release and is simply tested against every
    clause. A partial version ("v28", "v6.5") names a set of releases (every
    28.x.y, every 6.5.z): it is inside the range when every one of them is,
    outside when none can be, and undetermined when the range boundary falls
    among them ("v4" against "< 4.1.3") - which the caller has to settle some
    other way, never by guessing.

    One exception: a range that is a single ``=`` clause with a partial
    version ("= 1") names the floating tag of that name ("v1"), not the
    release 1.0.0. The identical partial version is inside it; a full
    version is never inside it by zero padding ("v1.0.0" is a release of its
    own, which the advisory does not list - unless the repository has no
    such floating tag, see :func:`names_alias_release`).

    Args:
        version: Candidate version.
        version_range: Parsed advisory range.

    Returns:
        The :class:`Coverage` of the range over the version.
    """
    clauses = version_range.clauses
    names_alias = is_alias_range(version_range)
    if version.is_full:
        if names_alias:
            return Coverage.OUTSIDE
        holds = all(_clause_holds(version, clause) for clause in clauses)
        return Coverage.INSIDE if holds else Coverage.OUTSIDE

    if names_alias and clauses[0].version.components == version.components:
        return Coverage.INSIDE

    results = [_partial_clause_coverage(version, clause) for clause in clauses]
    if Coverage.OUTSIDE in results:
        return Coverage.OUTSIDE
    if all(result is Coverage.INSIDE for result in results):
        return Coverage.INSIDE
    return Coverage.UNDETERMINED


def matches(version: Version, version_range: VersionRange) -> bool:
    """
    Decide whether ``version`` is certainly covered by ``version_range``.

    Args:
        version: Candidate version.
        version_range: Parsed advisory range.

    Returns:
        True when :func:`coverage` is :attr:`Coverage.INSIDE`. False does not
        mean "not affected" for a partial version: use :func:`coverage` to
        tell "outside" from "undetermined".
    """
    return coverage(version, version_range) is Coverage.INSIDE
