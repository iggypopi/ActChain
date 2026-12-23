# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
A workflow that uses YAML anchors or aliases is never rewritten by the pin
planner: an alias lets one written reference stand for a step elsewhere, and
scanners report such a step at the anchor's line, so a line-based exemption
could be spent on a reference the pull request leaves mutable.
"""

import pytest

from actchain.pinning.planner import (
    REASON_ANCHORS,
    build_pin_plan,
    has_anchors_or_aliases,
)
from tests.test_round2_gate import HEAD, SHA, make_context, plan_for, run_gate

UPPER = 'ABCDEF0123ABCDEF0123ABCDEF0123ABCDEF0123'

ATTACK_UPPER_SHA = HEAD + (
    "    steps:\n"
    "      - { uses: acme/tool@" + UPPER + ", with: { k: &u evil/act@main } }\n"
    "      - uses: *u\n"
)
ATTACK_MATRIX = HEAD.replace(
    "    runs-on: ubuntu-latest\n",
    "    runs-on: ubuntu-latest\n"
    "    strategy:\n      matrix:\n        include:\n"
    "          - { uses: actions/checkout@v4, k: &u evil/act@main }\n",
) + "    steps:\n      - uses: actions/checkout@v4\n      - uses: *u\n"


class TestDetection:
    @pytest.mark.parametrize('text', [
        'a: &x 1\nb: *x\n', 'a: &x {b: 1}\n', 'steps:\n  - *step\n', 'a:\n  <<: *d\n',
    ])
    def test_anchor_or_alias_is_detected(self, text):
        assert has_anchors_or_aliases(text)

    @pytest.mark.parametrize('text', [
        'run: echo "a && b" *.txt\n', "with:\n  glob: '**/*.py'\n", 'run: |\n  ls *.c & wait\n',
        'name: R&D\n',
    ])
    def test_ampersand_and_star_in_scalars_are_not(self, text):
        assert not has_anchors_or_aliases(text)

    def test_text_the_yaml_scanner_rejects_counts_as_unpinnable(self):
        assert has_anchors_or_aliases('a: "unterminated &x\n')


class TestPlanner:
    def test_upper_case_sha_line_with_an_anchor_gets_no_entry(self):
        plan = plan_for(ATTACK_UPPER_SHA, ['acme/tool@' + UPPER, 'evil/act@main'],
                        {'acme/tool@' + UPPER: UPPER.lower(), 'evil/act@main': SHA})
        assert plan.entries == []
        assert plan.new_contents == {}
        assert REASON_ANCHORS in {skip.reason for skip in plan.skipped}

    def test_matrix_line_that_looks_like_a_step_is_not_rewritten(self):
        plan = plan_for(ATTACK_MATRIX, ['actions/checkout@v4', 'evil/act@main'])
        assert plan.entries == []
        assert plan.new_contents == {}
        assert {skip.reason for skip in plan.skipped} == {REASON_ANCHORS}

    def test_file_without_anchors_is_still_pinned(self):
        plan = plan_for(HEAD + "    steps:\n      - uses: acme/tool@v1\n", ['acme/tool@v1'])
        assert [(e.line_number, e.new_sha) for e in plan.entries] == [(8, SHA)]

    def test_build_pin_plan_is_importable_entry_point(self):
        assert callable(build_pin_plan)


class TestGate:
    def test_aliased_step_reported_at_the_anchor_line_blocks(self):
        # zizmor reports "uses: *u" at the line where &u is defined (line 8).
        context = make_context(content=ATTACK_UPPER_SHA,
                               refs=('acme/tool@' + UPPER, 'evil/act@main'), findings_at=(8,))
        gate = run_gate(context)
        assert not gate.passed
        assert gate.excluded_findings == 0
        assert any('anchors' in reason for reason in gate.reasons)
