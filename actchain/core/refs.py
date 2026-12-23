# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Centralized parsing and validation of GitHub Action references.

A single strict grammar is used everywhere a ref is parsed (resolver, GitHub
client, pinning), so subpath actions (``owner/repo/path@ref``) behave
consistently and malformed/hostile strings are rejected early.
"""

import re
from dataclasses import dataclass
from typing import Any, List, Optional

# GitHub owner: 1-39 chars, alphanumeric or hyphen, no leading hyphen.
_OWNER = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})?'
# Repository name: GitHub allows letters, digits, '.', '_', '-'.
_REPO = r'[A-Za-z0-9._-]{1,100}'
# Optional subpath inside the repository (composite actions in subfolders).
_SUBPATH = r'(?:/[A-Za-z0-9._-]+)*'
# Git ref: tag, branch (may contain '/'), or commit SHA. No spaces, no '@',
# no YAML/GitHub expression characters.
_REF = r'[A-Za-z0-9._/-]{1,255}'

# Patterns end with \Z, not $: "$" also matches before a trailing newline.
_ACTION_REF_RE = re.compile(
    rf'^(?P<owner>{_OWNER})/(?P<repo>{_REPO})(?P<subpath>{_SUBPATH})(?:@(?P<ref>{_REF}))?\Z'
)

_FULL_SHA_RE = re.compile(r'^[0-9a-f]{40}\Z')
_FULL_SHA_ANY_CASE_RE = re.compile(r'^[0-9a-fA-F]{40}\Z')
_SHORT_SHA_RE = re.compile(r'^[0-9a-f]{7,39}\Z')
_REF_NAME_RE = re.compile(rf'^{_REF}\Z')
_DOT_SEGMENTS = ('.', '..')

LOCAL_PREFIX = './'
# Some repositories write ``uses: $/path``. What the runner makes of that
# prefix is not established here, so such a reference is never guessed at:
# it is reported as not scanned, under its own name.
REPO_RELATIVE_PREFIX = '$/'
REPO_RELATIVE_NOTE = "repository-relative '$/' reference; not supported, not scanned"
# Longer than any path a real repository uses for an action or workflow.
MAX_LOCAL_PATH_CHARS = 255
# Characters that would change the meaning of a contents-API request path.
_LOCAL_PATH_FORBIDDEN = frozenset('\\?#%')


@dataclass(frozen=True)
class ActionRef:
    """A parsed ``uses:`` reference of the form owner/repo[/subpath][@ref]."""

    owner: str
    repo: str
    subpath: str  # '' or 'path/inside/repo'
    ref: str      # '' when no @ref was given
    raw: str      # the original string

    @property
    def repo_full_name(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def base(self) -> str:
        """owner/repo plus subpath, without the ref."""
        return f"{self.repo_full_name}/{self.subpath}" if self.subpath else self.repo_full_name

    @property
    def is_sha_pinned(self) -> bool:
        return bool(_FULL_SHA_RE.match(self.ref))

    @property
    def is_short_sha(self) -> bool:
        return bool(_SHORT_SHA_RE.match(self.ref))

    @property
    def is_reusable_workflow(self) -> bool:
        """True for job-level reusable workflow refs (owner/repo/.github/workflows/x.yml@ref)."""
        return self.subpath.startswith('.github/workflows/')


def parse_action_ref(raw: str) -> Optional[ActionRef]:
    """
    Parse an action reference against the strict grammar.

    Returns None for anything that is not a plain remote action reference:
    docker:// images, local ./ actions, expression refs (``${{ ... }}``),
    and malformed or hostile strings - including a repository name or a
    subpath segment that is ``.`` or ``..``.
    """
    if not raw or not isinstance(raw, str):
        return None
    if raw.startswith(('docker://', './', '/')):
        return None
    if '${{' in raw or any(c.isspace() for c in raw):
        return None

    match = _ACTION_REF_RE.match(raw)
    if not match:
        return None

    # '.' and '..' are not names: an HTTP stack collapses them, so the
    # request would leave the named repository (or the named path) while the
    # result is recorded under it. The same rule as is_plain_ref_name.
    if match.group('repo') in _DOT_SEGMENTS:
        return None
    subpath = match.group('subpath')
    if subpath and any(segment in _DOT_SEGMENTS or not segment for segment in subpath[1:].split('/')):
        return None

    return ActionRef(
        owner=match.group('owner'),
        repo=match.group('repo'),
        subpath=match.group('subpath').lstrip('/'),
        ref=match.group('ref') or '',
        raw=raw,
    )


def is_full_sha(value: str) -> bool:
    """True if value is a full 40-hex commit SHA."""
    return bool(_FULL_SHA_RE.match(value or ''))


def normalize_full_sha(value: Any) -> Optional[str]:
    """
    Return the lower-case form of a full 40-hex commit SHA written in any letter case.

    GitHub resolves a SHA whatever its letter case, so ``ABC...`` and
    ``abc...`` name the same commit and must be treated as the same pin.

    Args:
        value: A candidate SHA.

    Returns:
        The SHA in lower case, or None when ``value`` is not 40 hex characters.
    """
    if not isinstance(value, str) or not _FULL_SHA_ANY_CASE_RE.match(value):
        return None
    return value.lower()


def is_plain_ref_name(name: Any) -> bool:
    """
    True when ``name`` can be a tag or branch name that is safe inside a request path.

    Rejects empty segments and ``.``/``..`` (which a URL normaliser would
    collapse into a different path) on top of the reference character set.
    """
    if not isinstance(name, str) or not _REF_NAME_RE.match(name) or '..' in name:
        return False
    return all(segment not in ('', '.') for segment in name.split('/'))


def normalize_local_path(raw: Any) -> Optional[str]:
    """
    Normalise a local ``uses: ./path`` reference to a path inside the repository.

    The runner resolves such a reference against the checkout of the
    repository whose workflow is running, so the result is a path relative to
    that repository's root.

    Args:
        raw: The reference as written (must start with ``./``).

    Returns:
        The normalised repository-relative path ('' for the repository root),
        or None when the reference is not local, is too long, contains
        characters that are not safe in a request path, or leaves the
        repository through ``..``.
    """
    if not isinstance(raw, str) or not raw.startswith(LOCAL_PREFIX):
        return None
    if len(raw) > MAX_LOCAL_PATH_CHARS:
        return None
    if any(c in _LOCAL_PATH_FORBIDDEN or ord(c) < 0x20 or ord(c) == 0x7f for c in raw):
        return None
    if '${{' in raw:
        return None

    segments: List[str] = []
    for segment in raw.split('/'):
        if segment in ('', '.'):
            continue
        if segment == '..':
            if not segments:
                return None
            segments.pop()
            continue
        segments.append(segment)
    return '/'.join(segments)
