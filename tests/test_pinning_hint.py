# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Tests for the post-scan pinning hint panel."""

from rich.console import Console

from actchain.cli.display import ActChainDisplay
from actchain.pipeline.context import ScanContext


def _display_with_recording_console():
    display = ActChainDisplay()
    display.console = Console(record=True, width=100, force_terminal=False)
    return display


def _context(config, findings):
    context = ScanContext(config=config)
    for finding in findings:
        context.add_finding(finding)
    return context


def test_hint_shown_for_unpinned_findings_without_create_pr():
    display = _display_with_recording_console()
    context = _context({'create_pr': False}, [
        {'rule_id': 'unpinned-uses', 'severity': 'low'},
        {'rule_id': 'template-injection', 'severity': 'high'},
    ])
    display._display_pinning_hint(context)
    text = display.console.export_text()
    assert "1 unpinned action reference(s)" in text
    assert "--create-pr" in text
    assert "--ai" in text


def test_hint_suppressed_when_create_pr_enabled():
    display = _display_with_recording_console()
    context = _context({'create_pr': True}, [
        {'rule_id': 'unpinned-uses', 'severity': 'low'},
    ])
    display._display_pinning_hint(context)
    assert display.console.export_text() == ""


def test_hint_suppressed_without_unpinned_findings():
    display = _display_with_recording_console()
    context = _context({'create_pr': False}, [
        {'rule_id': 'template-injection', 'severity': 'high'},
    ])
    display._display_pinning_hint(context)
    assert display.console.export_text() == ""


def test_hint_omits_ai_note_when_ai_enabled():
    display = _display_with_recording_console()
    context = _context({'create_pr': False, 'ai': True}, [
        {'rule_id': 'unpinned-github-action', 'severity': 'low'},
    ])
    display._display_pinning_hint(context)
    text = display.console.export_text()
    assert "Pinning available" in text
    assert "ANTHROPIC_API_KEY" not in text
