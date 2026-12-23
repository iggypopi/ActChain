# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Pinned actions whose own steps still use mutable references.

Pinning ``uses: some/action@<sha>`` freezes that action's ``action.yml``, but
references inside it are resolved again on every run: the ``uses:`` of its
steps (``other/thing@v1``, ``docker://image:tag``) and, for a docker action,
the registry image it runs in (``runs.image: docker://image:tag``). Makes no
API requests.
"""

import re
from typing import Any, List, Optional, Tuple

from ..constants import RULE_TRANSITIVE_MUTABLE_REF
from ..core.refs import parse_action_ref
from ..utils.security_utils import SecurityUtils
from .api import GraphApi
from .base import CheckResult, GraphCheck, make_finding
from .graph import ActionGraph, GraphAction

_MAX_CHILDREN_INSPECTED = 5000
_MAX_MUTABLE_REFS = 50
_MAX_REFS_IN_TEXT = 5
_MAX_REF_CHARS = 200
# Longer than any reference GitHub accepts; bounds the work per child.
_MAX_CHILD_CHARS = 4096

_DOCKER_PREFIX = 'docker://'
_DIGEST_SUFFIX_RE = re.compile(r'@sha256:[0-9a-f]{64}$')


def _clean(value: str) -> str:
    return SecurityUtils.strip_control_chars(value[:_MAX_REF_CHARS * 2], keep_newlines=False)[:_MAX_REF_CHARS]


def is_mutable_reference(child: Any) -> bool:
    """
    Tell whether a reference used by an action can change without the action changing.

    Only two forms are known to be immutable: a remote action pinned to a
    full lower-case commit SHA and a ``docker://`` image with a ``@sha256:``
    digest. Local references are part of the calling repository. Everything
    else counts as mutable, including a reference the strict grammar does
    not accept (git allows ref names such as ``v1+build``): a reference that
    cannot be shown to be pinned is not pinned.

    Args:
        child: A ``uses:`` value as written in an action's steps, or a
            docker action's ``runs.image``.

    Returns:
        False for the two pinned forms, for local references, and for
        values that are not text, blank or too long to inspect; True for
        every other reference.
    """
    if not isinstance(child, str) or not child.strip() or len(child) > _MAX_CHILD_CHARS:
        return False
    if _is_docker_reference(child):
        return not _DIGEST_SUFFIX_RE.search(child[len(_DOCKER_PREFIX):])
    if child.startswith(('./', '../')):
        return False
    parsed = parse_action_ref(child)
    if parsed is not None:
        return not parsed.is_sha_pinned
    return True


def _is_docker_reference(value: str) -> bool:
    # The runner matches the scheme without regard to letter case.
    return value[:len(_DOCKER_PREFIX)].lower() == _DOCKER_PREFIX


def own_registry_image(action: GraphAction) -> Optional[str]:
    """
    The registry image a docker action runs in, when it names one.

    Args:
        action: A resolved action of the graph.

    Returns:
        ``runs.image`` when the action is a docker action and the value is a
        ``docker://`` registry reference; None otherwise. ``image:
        Dockerfile`` is built from the action's own commit and is not a
        registry reference.
    """
    content = action.content
    runs = content.get('runs') if isinstance(content, dict) else None
    if not isinstance(runs, dict):
        return None
    using, image = runs.get('using'), runs.get('image')
    if not isinstance(using, str) or using.strip().lower() != 'docker':
        return None
    if not isinstance(image, str) or not _is_docker_reference(image):
        return None
    return image


class TransitiveMutableRefCheck(GraphCheck):
    """Pinned actions whose own steps still use mutable references."""

    name = 'transitive-refs'

    def run(self, graph: ActionGraph, api: GraphApi) -> CheckResult:
        """
        Report every action that uses at least one mutable reference.

        Args:
            graph: The resolved action graph.
            api: Unused; this check makes no requests.

        Returns:
            One finding per parent action; an error for each action whose
            references could not all be inspected.
        """
        result = CheckResult()
        for ref in graph.actions:
            action = graph.actions[ref]
            children = action.children
            image = own_registry_image(action)
            if not children and image is None:
                continue
            if children and not isinstance(children, (tuple, list)):
                result.errors.append((_clean(str(ref)), 'references used by this action could not be read'))
                continue

            children = children or ()
            inspected = list(children[:_MAX_CHILDREN_INSPECTED])
            image_is_mutable = False
            if image is not None:
                image_is_mutable = is_mutable_reference(image)
                # First, so the display bound can never push it out of sight.
                inspected.insert(0, image)
            mutable, total, oversized = self._mutable_children(inspected)
            if len(children) > _MAX_CHILDREN_INSPECTED:
                result.errors.append((
                    _clean(str(ref)),
                    f"uses {len(children)} references; only the first {_MAX_CHILDREN_INSPECTED} were inspected"))
            if oversized:
                result.errors.append((
                    _clean(str(ref)),
                    f"{oversized} reference(s) longer than {_MAX_CHILD_CHARS} characters were not inspected"))
            if mutable:
                result.findings.append(self._finding(action, mutable, total, image_is_mutable))
        return result

    @staticmethod
    def _mutable_children(children: Any) -> Tuple[List[str], int, int]:
        """Return (bounded distinct mutable refs for display, distinct mutable count, oversized count)."""
        seen = set()
        shown: List[str] = []
        oversized = 0
        for child in children:
            if isinstance(child, str) and len(child) > _MAX_CHILD_CHARS:
                oversized += 1
                continue
            if not is_mutable_reference(child) or child in seen:
                continue
            seen.add(child)
            if len(shown) < _MAX_MUTABLE_REFS:
                shown.append(_clean(child))
        return shown, len(seen), oversized

    @staticmethod
    def _finding(action: GraphAction, mutable: List[str], total: int,
                 image_is_mutable: bool = False) -> dict:
        listed = ', '.join(mutable[:_MAX_REFS_IN_TEXT])
        if total > _MAX_REFS_IN_TEXT:
            listed += f' and {total - _MAX_REFS_IN_TEXT} more'
        noun = 'reference' if total == 1 else 'references'
        image_note = ''
        if image_is_mutable:
            image_note = (
                " The first one is the container image the action itself runs in (runs.image): a "
                "registry tag, pulled again on every run. (An image built from a Dockerfile in "
                "the action's repository is not a registry reference and is not counted here.)")
        return make_finding(
            RULE_TRANSITIVE_MUTABLE_REF,
            f"Pinning does not freeze {total} {noun} used inside {_clean(str(action.ref))}",
            'medium',
            f"This action uses {total} mutable {noun}: {listed}.{image_note} Pinning the action "
            f"to a commit freezes its own action.yml, but these are resolved again on every run, "
            f"so whoever controls them can change what runs in your workflow without the pinned "
            f"commit changing.",
            "Ask the action's maintainers to pin these references to full commit SHAs and image "
            "digests, vendor the action into your repository, or accept the residual risk.",
            action,
            mutable_refs=mutable,
            mutable_ref_count=total,
        )
