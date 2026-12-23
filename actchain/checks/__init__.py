# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Graph checks: supply-chain checks ActChain runs itself over the resolved
action dependency graph, using only the GitHub API it already talks to.
"""

from typing import List

from .api import ApiBudgetExceeded, ApiError, GraphApi
from .base import CheckError, CheckResult, GraphCheck, make_finding
from .graph import ActionGraph, GraphAction


def default_checks() -> List[GraphCheck]:
    """The graph checks run by default, in execution order."""
    from .advisories import AdvisoryCheck
    from .impostor import ImpostorCommitCheck
    from .repo_health import RepoHealthCheck
    from .transitive import TransitiveMutableRefCheck

    return [
        AdvisoryCheck(),
        ImpostorCommitCheck(),
        RepoHealthCheck(),
        TransitiveMutableRefCheck(),
    ]


__all__ = [
    'ActionGraph',
    'ApiBudgetExceeded',
    'ApiError',
    'CheckError',
    'CheckResult',
    'GraphAction',
    'GraphApi',
    'GraphCheck',
    'default_checks',
    'make_finding',
]
