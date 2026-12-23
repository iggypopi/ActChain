# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Contract for graph checks.

A graph check inspects the resolved action dependency graph (and, through
:class:`~actchain.checks.api.GraphApi`, GitHub metadata about the actions in
it) and returns findings in the same shape the file scanners produce.

Failure semantics are fail-closed, like the scanners: anything a check could
not determine is reported as an error (which the pinning policy gate treats
as missing coverage), never as the absence of a finding.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from ..utils.security_utils import SecurityUtils
from .api import GraphApi
from .graph import ActionGraph, GraphAction

_MAX_TEXT = 2000


class CheckError(Exception):
    """The check could not run at all (recorded as a coverage error)."""


@dataclass
class CheckResult:
    """Outcome of one graph check."""

    findings: List[Dict[str, Any]] = field(default_factory=list)
    # (item, message) pairs for things the check could not determine, e.g.
    # ("owner/repo@ref", "could not list tags"). Each becomes a coverage error.
    errors: List[Tuple[str, str]] = field(default_factory=list)


class GraphCheck(ABC):
    """Base class for graph checks."""

    #: Short stable name shown in progress output and error records.
    name = 'graph-check'

    @abstractmethod
    def run(self, graph: ActionGraph, api: GraphApi) -> CheckResult:
        """
        Inspect the graph and return findings.

        Raises:
            CheckError: If the check cannot run at all.
        """


def _clean(text: Any, limit: int = _MAX_TEXT) -> str:
    return SecurityUtils.strip_control_chars(str(text), keep_newlines=False)[:limit]


def make_finding(rule_id: str, title: str, severity: str, description: str,
                 recommendation: str, action: GraphAction, **extra: Any) -> Dict[str, Any]:
    """
    Build a finding dict for ``action`` in the standard finding shape.

    Text fields are control-character-stripped and truncated: descriptions
    often quote repository-supplied values (names, refs, advisory text).

    Args:
        rule_id: One of the ``RULE_*`` constants.
        title: Short headline.
        severity: critical | high | medium | low.
        description: What was found and why it matters.
        recommendation: What the user should do.
        action: The graph action the finding is about.
        **extra: Additional keys to store on the finding (for example
            ``malicious=True`` or an ``advisory`` dict).

    Returns:
        The finding dict (without ``finding_id``/``source_scanner``; the
        pipeline assigns those).
    """
    finding: Dict[str, Any] = {
        'rule_id': rule_id,
        'title': _clean(title, 200),
        'severity': severity,
        'description': _clean(description),
        'location': action.location,
        'recommendation': _clean(recommendation),
        'action_ref': _clean(action.ref, 300),
    }
    finding.update(extra)
    return finding
