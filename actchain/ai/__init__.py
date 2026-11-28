# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Optional AI analysis for ActChain (the ``--ai`` flag, ``actchain[ai]`` extra).

Exposes the budgeted Anthropic client plus the two analysis agents: triage
(annotates tool findings in place) and audit (hunts for malicious behavior in
resolved action definitions).
"""

from .audit import audit_actions, count_auditable_actions
from .client import (
    AIAnalysisError,
    AIAuthenticationFailed,
    AIBatchRefused,
    AIBudgetExhausted,
    AIClient,
    AIRequestRejected,
    AIUnrecoverableError,
)
from .summary import analysis_problems, audit_problem, failure_reasons_text, triage_problem
from .triage import triage_findings

__all__ = [
    'AIAnalysisError',
    'AIAuthenticationFailed',
    'AIBatchRefused',
    'AIBudgetExhausted',
    'AIClient',
    'AIRequestRejected',
    'AIUnrecoverableError',
    'analysis_problems',
    'audit_actions',
    'audit_problem',
    'count_auditable_actions',
    'failure_reasons_text',
    'triage_findings',
    'triage_problem',
]
