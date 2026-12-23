# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Read-only view of the resolved action dependency graph for the graph checks.

Built once from the ScanContext after discovery, so checks work on plain data
(easy to construct in tests) instead of reaching into pipeline state.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple

from ..core.refs import ActionRef, parse_action_ref


@dataclass(frozen=True)
class GraphAction:
    """One resolved action in the chain."""

    ref: str                      # as written in the workflow / parent action
    parsed: ActionRef             # owner, repo, subpath, ref name
    commit_sha: str               # commit the content was fetched at ('' if unresolved)
    depth: int                    # 0 = used directly by a scanned workflow
    action_type: str              # composite | javascript | docker | ...
    raw_content: str              # action.yml text at commit_sha
    content: Any                  # parsed action.yml
    # Repository facts recorded at discovery: full_name (canonical, after
    # redirects), archived, disabled, fork, default_branch, created_at,
    # pushed_at, stargazers_count. Empty when unavailable.
    repo_meta: Dict[str, Any] = field(default_factory=dict)
    # References this action's own steps use, exactly as written (action
    # refs and docker:// images; resolved or not).
    children: Tuple[str, ...] = ()
    # Scanned workflow files that use this action directly (depth 0).
    workflows: Tuple[str, ...] = ()

    @property
    def location(self) -> Dict[str, Any]:
        """Finding location: the using workflow for direct actions, else the
        ``action_<ref>`` pseudo-path the scanners use for fetched actions."""
        if self.workflows:
            return {'path': self.workflows[0], 'line': 0, 'column': 0}
        return {'path': f'action_{self.ref}', 'line': 0, 'column': 0}


@dataclass
class ActionGraph:
    """All resolved actions of a scan, keyed by the reference as written."""

    actions: Dict[str, GraphAction] = field(default_factory=dict)
    # Resolved remote references that could not be represented here (their
    # data or reference was malformed): the checks never saw them, so the
    # stage records each as missing coverage.
    unrepresented: List[str] = field(default_factory=list)

    @classmethod
    def from_context(cls, context: Any) -> 'ActionGraph':
        """Build the graph view from a ScanContext after discovery."""
        children: Dict[str, List[str]] = {}
        stack = [node for roots in context.action_nodes.values() for node in roots]
        while stack:
            node = stack.pop()
            if node.status == 'resolved':
                refs = children.setdefault(node.ref, [])
                for child in node.children:
                    if child.ref not in refs:
                        refs.append(child.ref)
            stack.extend(node.children)

        direct: Dict[str, List[str]] = {}
        for path, refs in context.workflow_step_refs.items():
            for ref in refs:
                direct.setdefault(ref, []).append(path)

        graph = cls()
        for ref, data in context.actions.items():
            parsed = parse_action_ref(ref) if isinstance(ref, str) else None
            if parsed is None or not isinstance(data, dict):
                # Local actions (./path) have no repository of their own to
                # check; anything else that cannot be represented is a gap.
                if not (isinstance(ref, str) and ref.startswith(('./', '../'))):
                    graph.unrepresented.append(str(ref))
                continue
            graph.actions[ref] = GraphAction(
                ref=ref,
                parsed=parsed,
                commit_sha=data.get('commit_sha') or '',
                depth=context.action_depths.get(ref, 0),
                action_type=str(data.get('type', 'unknown')),
                raw_content=data.get('raw_content') or '',
                content=data.get('content'),
                repo_meta=dict(data.get('repo_meta') or {}),
                children=tuple(children.get(ref, ())),
                workflows=tuple(sorted(direct.get(ref, ()))),
            )
        return graph
