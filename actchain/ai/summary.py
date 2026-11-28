# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Shared wording for incomplete AI analysis.

The terminal panel, the HTML and PDF reports, the stage notices and the
policy-gate reason all describe the same triage/audit summaries; building the
text in one place keeps them from disagreeing about what did not run.

Everything here returns plain text. Callers escape it for their medium
(Rich markup, HTML, PDF).
"""

from typing import Any, Dict, List, Optional


def failure_reasons_text(summary: Optional[Dict[str, Any]]) -> str:
    """Join the recorded failure reasons of a triage or audit summary."""
    reasons = [str(r) for r in ((summary or {}).get('failure_reasons') or []) if r]
    return '; '.join(reasons) if reasons else 'no reason recorded'


def _positive_int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def triage_problem(triage: Optional[Dict[str, Any]]) -> Optional[str]:
    """
    Describe what is missing from AI triage, or None when it completed.

    Covers triage that did not run at all (``error``), failed requests, and
    requests never sent because triage stopped early.
    """
    if not isinstance(triage, dict):
        return None
    if triage.get('error'):
        return f"AI triage did not run - {triage['error']}"
    failed = _positive_int(triage.get('failed_chunks'))
    if not failed:
        return None
    total = triage.get('chunks', '?')
    text = f"{failed} of {total} triage request(s) failed"
    not_attempted = _positive_int(triage.get('not_attempted_chunks'))
    if not_attempted:
        text += f", {not_attempted} more never sent"
    return f"{text} - {failure_reasons_text(triage)}"


def audit_problem(coverage: Optional[Dict[str, Any]]) -> Optional[str]:
    """
    Describe what is missing from the AI audit, or None when it completed.

    Covers an audit that did not run at all (``error``), failed requests, and
    actions left without analysis.
    """
    if not isinstance(coverage, dict):
        return None
    if coverage.get('error'):
        return f"AI audit did not run - {coverage['error']}"
    failed_batches = _positive_int(coverage.get('failed_batches'))
    not_analyzed = _positive_int(coverage.get('failed')) + _positive_int(coverage.get('not_audited'))
    if not failed_batches and not not_analyzed:
        return None
    total = coverage.get('batches', '?')
    return (f"{not_analyzed} action(s) NOT analyzed - {failed_batches} of {total} "
            f"audit request(s) failed - {failure_reasons_text(coverage)}")


def analysis_problems(ai: Optional[Dict[str, Any]]) -> List[str]:
    """
    All problems of an ``ai`` summary dict, in display order.

    When AI analysis was enabled, a step with no summary at all did not run
    (its stage failed before recording anything); that is reported too, so a
    missing section can never read as a clean analysis.
    """
    if not isinstance(ai, dict):
        return []
    problems: List[Optional[str]] = []
    if ai.get('error'):
        problems.append(f"AI analysis unavailable - {ai['error']}")
    if ai.get('enabled'):
        triage = ai.get('triage')
        coverage = ai.get('audit_coverage')
        problems.append(triage_problem(triage) if isinstance(triage, dict)
                        else 'AI triage did not run')
        problems.append(audit_problem(coverage) if isinstance(coverage, dict)
                        else 'AI audit did not run')
    return [p for p in problems if p]
