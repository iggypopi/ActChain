# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Built-in rule scanner: runs ActChain's bundled rule pack in-process, with no
external binary.

One rule pack, two engines
--------------------------
The rules under ``actchain/rules/github-actions/*.yaml`` are ordinary
Semgrep/OpenGrep rule files and can be run with the real engines
(``semgrep scan --config actchain/rules/github-actions --disable-nosem
<file>``). This module interprets the same files itself. To keep the two
engines in exact agreement the pack is restricted to the subset below, which
this interpreter implements completely. A rule that uses anything outside
the subset is REJECTED when the pack is loaded (``ScannerError``): a rule is
never skipped silently.

Rule subset
-----------
Each file is ``rules: [...]``; each rule has exactly these keys::

    id             actchain-<lowercase letters, digits, hyphens>
    message        what was found and why it matters (the finding description)
    severity       ERROR | WARNING | INFO   (Semgrep's own scale)
    languages      [regex]                  (plain text, any file type)
    metadata       see below
    pattern-regex  the condition

Metadata keys (Semgrep ignores them; unknown keys are rejected so a typo
cannot disable a flag)::

    title              short headline                               required
    actchain-severity  critical | high | medium | low               required
    confidence         high | medium | low                          required
    recommendation     what the user should do                      required
    references         list of http(s) URLs                         optional
    malicious          true: the finding indicates active compromise optional
                       (ActChain shows an alert and exits with code 2)
    category           free text                                    optional

``severity`` must agree with ``actchain-severity`` (critical/high = ERROR,
medium = WARNING, low = INFO) so both engines rank a rule the same way.
A key that appears twice in one mapping is rejected (YAML loaders disagree
about which one wins), and so is ``$`` in ``message``, ``title`` or
``recommendation`` (Semgrep would substitute matched text for ``$1``).

``malicious`` is reserved for patterns that have no legitimate use AND were
measured as such: in the bundled pack only ``actchain-runner-memory-access``
sets it, and that rule matches only a read of ``/proc/<pid>/mem`` and the
expression that extracts the runner's secret records from a dump (naming
that path, or reading ``/proc/<pid>/maps``, is the medium
``actchain-runner-process-inspection``). Severity follows the same idea: things that many legitimate
workflows do are medium or low; high and critical (which block the pinning
pull request) are for indicator-grade patterns.

Regex subset
------------
Semgrep matches with PCRE2 in UTF mode; this module uses Python's ``re``.
Patterns must stay inside the constructs that behave identically in both
(verified against Semgrep 1.187; ``tests/test_rule_pack.py`` runs both
engines over every fixture and compares the results):

* The pattern starts with ``(?x)``: whitespace and line breaks outside
  character classes are ignored, so alternatives can be laid out one per
  line. Write a literal space as ``[ ]``; ``#`` must be escaped or inside a
  class (no regex comments).
* Printable ASCII only. Escapes: backslash + punctuation, and
  ``\\d \\D \\w \\W \\s \\S \\b \\B \\n \\t \\r`` (compiled with ``re.ASCII``,
  which is what PCRE2 does without UCP). In a character class a range must
  join two single characters, and ``&&``, ``||``, ``~~`` and ``--`` are
  rejected (reserved for set operations by Python).
* Groups: ``(?:...)``, the lookarounds ``(?=...) (?!...) (?<=...) (?<!...)``
  and at most nine plain capture groups ``(...)``, which exist only so that
  ``\\1``-``\\9`` can require the same text again later in the match. A
  capture group cannot be quantified or sit inside a lookaround or a
  repeated group, and a backreference must come after its group has
  closed. No named groups and no inline flags.
* Repetition is always bounded: ``?``, ``{n}`` and ``{n,m}`` with
  ``m <= 400``. ``*``, ``+``, ``{n,}``, lazy and possessive quantifiers are
  rejected. A group may only be repeated with ``{...}`` when nothing inside
  it is quantified and every alternation inside it is decided by its first
  character (the alternatives start with different characters), so one
  iteration can match in only one way. An empty alternative is rejected;
  use ``?``.
* ``.``, ``^`` and ``$`` are rejected: PCRE2 as built into Semgrep treats
  CR as a line break for them and Python does not. Use ``[^\\n]``,
  ``(?<![^\\n])`` (start of line) and ``(?![^\\r\\n])`` (end of line).
* ``(?i)`` is rejected (the engines fold non-ASCII characters differently);
  spell case variants out, e.g. ``[Ii][Ee][Xx]``.

Bounded work
------------
A backtracking matcher can be made slow by its input, and Python cannot
interrupt a match once it has started, so the cost of every rule is bounded
when the pack is loaded:

* The validator computes an upper bound on the number of single-character
  tests one match attempt (one start position) can perform, and rejects a
  rule above ``MAX_STEPS_PER_START``. The model: a character or class costs
  one test; a sequence is tried left to right, and a quantified item
  ``X{n,m}`` retries everything after it once per length it can give back
  (``m - n + 1`` times) unless what follows cannot begin with a character
  ``X`` matches, in which case the retries fail on their first test;
  alternatives add up; a lookaround is evaluated once each time it is
  reached. This rejects ``a{0,400}a{0,400}b`` (cost multiplies) as well as
  ``(?:a|aa){1,400}`` (ambiguous repetition, which would be exponential).
  The bound is deliberately pessimistic; ``Rule.work_bound`` holds it.
* A file is scanned in chunks of start positions sized so that one chunk of
  one rule stays below ``_STEPS_PER_CHUNK`` tests by that bound, and the
  time budget (``SCAN_TIME_BUDGET_SECONDS`` per file, all rules) is checked
  after every chunk. A scan therefore overruns its budget by at most one
  chunk. Chunking does not change the result: each chunk sees as much text
  beyond its end as the rule can look at (``Rule.reach``).
* Exceeding the budget is an error report, never a clean one. Findings
  collected before the cut are kept next to the error.

These are worst-case limits. ``tests/test_builtin_scanner.py`` measures the
bundled pack on inputs built to maximise backtracking at the size limit.

Matching semantics
------------------
* Rules run over the raw text of the file, not over parsed YAML. A match
  anywhere counts, INCLUDING on YAML comment lines, inside shell comments
  and in prose (a prompt, a description): neither engine can tell them apart
  from code, and a "comment" inside a ``run: |`` block is a decision made by
  the shell, not by YAML. Inline suppression comments are not honoured (run
  Semgrep with ``--disable-nosem`` to get the same behaviour).
* A finding is reported at the line where the match starts (1-based, counting
  LF only, like Semgrep). The column is the 1-based UTF-8 byte offset within
  that line, also like Semgrep. Several matches of one rule starting on the
  same line are one finding. A few alternatives deliberately continue onto
  the following line(s) (a pipe at the end of a line, a payload decoded on
  one line and run on the next); they are still reported where they start.
* Findings never quote the matched text: it is attacker-controlled.

Where the two engines differ
----------------------------
On every file both engines accept, they report the same rule at the same
line and column. They differ in what they refuse and how much they list:

* Text with no visible character (empty, white space, NUL bytes, zero-width
  characters, nothing but a byte order mark), text that is not valid
  Unicode (a lone surrogate), a file over ``MAX_INPUT_BYTES``, and an
  action for which the original ``action.yml`` text is not available are
  ERRORS here (nothing was analysed, and the pipeline records missing
  coverage), with the same wording as in the Zizmor and OpenGrep adapters.
  A leading byte order mark is not part of the text: it is removed before
  matching, as the OpenGrep adapter removes it before staging the file
  (Semgrep run by hand on a file that starts with one counts its three
  bytes in the columns of the first line). An action is never scanned through a re-serialised copy of its
  parsed content: that text exists nowhere, its line numbers mean nothing,
  and re-wrapping hides matches. Semgrep reports an empty file as clean.
* At most ``MAX_FINDINGS_PER_RULE`` findings per rule per file are listed.
  The whole file is still matched: the last listed finding carries
  ``truncated: true`` and ``omitted_matches`` (how many further lines the
  rule matched and the first of their line numbers), and says so in its
  description. The OpenGrep adapter has its own, larger cap, so a line
  beyond this cap can appear as found by that engine only.
* Bytes that are not valid UTF-8 are replaced with U+FFFD and the file is
  scanned. Semgrep reports nothing for such a file.

What a text rule cannot see
---------------------------
The rules recognise how a technique is written, not what the code does.
They do not follow indirection: a command assembled from variables, a
script downloaded in one step and run in another, an alias, a payload kept
in a file the scan does not fetch (``dist/index.js``, ``install.sh``), or
any spelling of a technique that the pack does not list. A clean result
from this scanner means "none of the known spellings", never "safe".
"""

import bisect
import logging
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, NoReturn, Optional, Tuple

import yaml

from .base import BaseScanner, ScannerError
from ..constants import ACTCHAIN_RULE_PREFIX, BUILTIN_SCANNER_NAME, SEVERITY_LEVELS
from ..rules import bundled_rules_dir
from ..utils.security_utils import SecurityUtils, UnusableContent

logger = logging.getLogger('actchain.scanners.builtin')

#: Largest input scanned, in UTF-8 bytes. GitHub rejects workflow files over
#: 512 KiB; anything larger is reported as an error, never as clean.
MAX_INPUT_BYTES = 512 * 1024
#: Findings listed per rule per file. The last one says how many more lines matched.
MAX_FINDINGS_PER_RULE = 25
#: Line numbers of unlisted matches recorded on a truncated finding.
MAX_OMITTED_LINES_LISTED = 100
#: Wall-clock budget for one file across all rules. Exceeding it is an error.
SCAN_TIME_BUDGET_SECONDS = 30.0
#: Largest accepted upper bound on character tests per start position of one rule.
MAX_STEPS_PER_START = 250_000

# Upper bound, by the validator's model, on the tests one chunk of one rule
# may perform between two checks of the time budget.
_STEPS_PER_CHUNK = 200_000_000
_MAX_CHUNK = 65536
_MIN_CHUNK = 512

_MAX_RULE_FILES = 200
_MAX_RULE_FILE_BYTES = 256 * 1024
_MAX_RULES = 500
_MAX_REGEX_LENGTH = 8000
_MAX_QUANTIFIER = 400
_MAX_CAPTURE_GROUPS = 9
_MAX_TEXT = 2000
_MAX_REFERENCES = 10

_RULE_KEYS = frozenset({'id', 'message', 'severity', 'languages', 'metadata', 'pattern-regex'})
_REQUIRED_METADATA = ('title', 'actchain-severity', 'confidence', 'recommendation')
_METADATA_KEYS = frozenset(_REQUIRED_METADATA) | {'references', 'malicious', 'category'}
_SEVERITIES = ('critical', 'high', 'medium', 'low')
_CONFIDENCES = ('high', 'medium', 'low')
_SEMGREP_SEVERITY = {'critical': 'ERROR', 'high': 'ERROR', 'medium': 'WARNING', 'low': 'INFO'}
# Semgrep loads any of these from a rule directory; this loader reads only ".yaml".
_RULE_FILE_SUFFIXES = ('.yaml', '.yml', '.json')

_RULE_ID = re.compile(r'actchain-[a-z0-9]+(?:-[a-z0-9]+)*\Z')
_MAX_RULE_ID_LENGTH = 80
_VERBOSE_PREFIX = '(?x)'
_GROUP_OPENERS = ('(?:', '(?=', '(?!', '(?<=', '(?<!')
_ESCAPE_LETTERS = frozenset('dDwWsSbBntr')
_CLASS_ESCAPE_LETTERS = frozenset('dDwWsSntr')
_QUANTIFIER = re.compile(r'\{([0-9]{1,4})(?:,([0-9]{1,4}))?\}')
_REFERENCE_URL = re.compile(r'https?://[\x21-\x7e]{1,500}\Z')

# Character sets are bit masks: bit n for ASCII code n, bit 128 for "any
# character outside ASCII" (which a negated class or \D \W \S matches).
_ALL_CHARS = (1 << 129) - 1


def _mask_of(chars: str) -> int:
    mask = 0
    for char in chars:
        mask |= 1 << ord(char)
    return mask


_DIGIT_MASK = _mask_of('0123456789')
_WORD_MASK = _DIGIT_MASK | _mask_of('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_')
_SPACE_MASK = _mask_of(' \t\n\r\x0b\x0c')
_CLASS_MASKS = {
    'd': _DIGIT_MASK, 'w': _WORD_MASK, 's': _SPACE_MASK,
    'D': _ALL_CHARS ^ _DIGIT_MASK, 'W': _ALL_CHARS ^ _WORD_MASK, 'S': _ALL_CHARS ^ _SPACE_MASK,
}
_CONTROL_ESCAPES = {'n': '\n', 't': '\t', 'r': '\r'}

# Node kinds of a parsed pattern.
_SET, _EDGE, _LOOK, _SEQ, _ALT, _REP, _REF = range(7)


class _Node:
    """One node of a parsed pattern (see ``_SubsetParser``)."""

    __slots__ = ('kind', 'mask', 'items', 'low', 'high')

    def __init__(self, kind: int, mask: int = 0, items: Tuple['_Node', ...] = (), low: int = 1, high: int = 1):
        self.kind = kind
        self.mask = mask      # _SET: the characters matched; _LOOK: 1 if positive, 0 if negative
        self.items = items    # children; for _REF, the body of the group referred to
        self.low = low        # _REP: bounds; _LOOK: 1 for a lookahead, 0 for a lookbehind
        self.high = high


class _SubsetParser:
    """
    Recursive-descent parser for the regex subset.

    It rejects everything outside the subset (with the offset of the first
    offending construct) and returns the pattern as a tree, from which the
    work bound and the reach of the rule are computed.
    """

    def __init__(self, pattern: str):
        self.pattern = pattern
        self.pos = len(_VERBOSE_PREFIX)
        self.end = len(pattern)
        # Bodies of capture groups, in order of their opening parenthesis; None while still open.
        self.captures: List[Optional[_Node]] = []

    def fail(self, pos: int, why: str) -> NoReturn:
        raise ScannerError(f"unsupported regex construct at offset {pos}: {why}")

    def parse(self) -> _Node:
        node, _ = self._alternation(in_group=False, in_lookaround=False)
        return node

    def _alternation(self, in_group: bool, in_lookaround: bool) -> Tuple[_Node, List[bool]]:
        """Parse alternatives up to the closing parenthesis (or the end of the pattern)."""
        # [contains a quantifier, contains a capture group]
        flags = [False, False]
        alternatives = []
        while True:
            start = self.pos
            sequence = self._sequence(flags, in_lookaround)
            if not sequence.items:
                self.fail(start, "empty alternative; use ? to make something optional")
            alternatives.append(sequence if len(sequence.items) > 1 else sequence.items[0])
            if self.pos < self.end and self.pattern[self.pos] == '|':
                self.pos += 1
                continue
            break
        if self.pos < self.end:
            # Only ')' stops a sequence before the end of the pattern.
            if not in_group:
                self.fail(self.pos, "unbalanced )")
            self.pos += 1
        elif in_group:
            raise ScannerError("unsupported regex construct: unbalanced (")
        node = alternatives[0] if len(alternatives) == 1 else _Node(_ALT, items=tuple(alternatives))
        return node, flags

    def _sequence(self, flags: List[bool], in_lookaround: bool) -> _Node:
        pattern = self.pattern
        items: List[_Node] = []
        # What a quantifier here would apply to: 'atom', 'group', 'lookaround',
        # 'capture', or None; and the flags of that group.
        last: Optional[str] = None
        last_flags = [False, False]

        while self.pos < self.end:
            i = self.pos
            char = pattern[i]
            if char in '|)':
                break
            if char in ' \t\n':
                # Ignored under (?x). A quantifier separated from its atom by
                # whitespace is not handled the same way by both engines.
                last = None
                self.pos += 1
            elif char == '\r' or not ' ' <= char <= '~':
                self.fail(i, "only printable ASCII is allowed")
            elif char == '\\':
                escaped = pattern[i + 1:i + 2]
                if not escaped or not ' ' <= escaped <= '~':
                    self.fail(i, "dangling or non-ASCII escape")
                self.pos += 2
                if escaped in '123456789':
                    index = int(escaped) - 1
                    if index >= len(self.captures) or self.captures[index] is None:
                        self.fail(i, f"escape \\{escaped} does not refer to a capture group that has closed")
                    items.append(_Node(_REF, items=(self.captures[index],)))
                    last = None
                elif (escaped.isalnum() or escaped == '_') and escaped not in _ESCAPE_LETTERS:
                    self.fail(i, f"escape \\{escaped}")
                elif escaped in 'bB':
                    items.append(_Node(_EDGE))
                    last = None
                else:
                    items.append(_Node(_SET, mask=_escape_mask(escaped)))
                    last = 'atom'
            elif char == '[':
                mask, self.pos = _parse_character_class(pattern, i, self.fail)
                items.append(_Node(_SET, mask=mask))
                last = 'atom'
            elif char == '(':
                node, last, last_flags = self._group(in_lookaround)
                items.append(node)
                flags[0] = flags[0] or last_flags[0]
                flags[1] = flags[1] or last_flags[1]
            elif char == '?':
                if last not in ('atom', 'group'):
                    self.fail(i, "? must directly follow a character, class or (?:...) group")
                items[-1] = _Node(_REP, items=(items[-1],), low=0, high=1)
                flags[0] = True
                last = None
                self.pos += 1
            elif char == '{':
                match = _QUANTIFIER.match(pattern, i)
                if match is None:
                    self.fail(i, "{ must start a bounded quantifier {n} or {n,m}")
                low = int(match.group(1))
                high = int(match.group(2)) if match.group(2) is not None else low
                if high < low or high < 1 or high > _MAX_QUANTIFIER:
                    self.fail(i, f"quantifier bounds must satisfy n <= m, 1 <= m <= {_MAX_QUANTIFIER}")
                if last is None:
                    self.fail(i, "quantifier must directly follow a character, class or group")
                if last == 'capture':
                    self.fail(i, "a capture group cannot be quantified")
                if last == 'lookaround' or (last == 'group' and last_flags[0]):
                    self.fail(i, "a repeated group must not be a lookaround or contain a quantifier")
                if last == 'group':
                    if last_flags[1]:
                        self.fail(i, "a repeated group must not contain a capture group")
                    self._require_decided_by_first_character(items[-1], i)
                items[-1] = _Node(_REP, items=(items[-1],), low=low, high=high)
                flags[0] = True
                last = None
                self.pos = match.end()
            elif char in '.^$':
                self.fail(i, f"{char} differs between engines on CR; use an explicit class or lookaround")
            elif char in '*+':
                self.fail(i, f"unbounded quantifier {char}")
            elif char in ']}':
                self.fail(i, f"unescaped {char}")
            elif char == '#':
                self.fail(i, "# must be escaped or inside a class")
            else:
                items.append(_Node(_SET, mask=1 << ord(char)))
                last = 'atom'
                self.pos += 1
        return _Node(_SEQ, items=tuple(items))

    def _group(self, in_lookaround: bool) -> Tuple[_Node, str, List[bool]]:
        """Parse the group opening at the current position."""
        pattern = self.pattern
        start = self.pos
        opener = next((o for o in _GROUP_OPENERS if pattern.startswith(o, start)), None)
        if opener is None:
            if pattern.startswith('(?', start):
                self.fail(start, "only (?:...), (...) and lookaround groups are allowed")
            if in_lookaround:
                self.fail(start, "a capture group cannot be inside a lookaround")
            if len(self.captures) >= _MAX_CAPTURE_GROUPS:
                self.fail(start, f"more than {_MAX_CAPTURE_GROUPS} capture groups")
            index = len(self.captures)
            self.captures.append(None)
            self.pos = start + 1
            body, flags = self._alternation(in_group=True, in_lookaround=False)
            self.captures[index] = body
            flags[1] = True
            return body, 'capture', flags
        self.pos = start + len(opener)
        if opener == '(?:':
            body, flags = self._alternation(in_group=True, in_lookaround=in_lookaround)
            return body, 'group', flags
        body, flags = self._alternation(in_group=True, in_lookaround=True)
        return (_Node(_LOOK, mask=1 if opener in ('(?=', '(?<=') else 0, items=(body,),
                      low=1 if opener in ('(?=', '(?!') else 0), 'lookaround', flags)

    def _require_decided_by_first_character(self, node: _Node, pos: int) -> None:
        """Reject a repeated group in which one iteration could match in more than one way."""
        if node.kind == _ALT:
            seen = 0
            for alternative in node.items:
                leading = _leading(alternative)
                if leading is None:
                    self.fail(pos, "in a repeated group every alternative must start with a character or class")
                if leading & seen:
                    self.fail(pos, "in a repeated group the alternatives must start with different characters")
                seen |= leading
        if node.kind in (_ALT, _SEQ):
            for child in node.items:
                self._require_decided_by_first_character(child, pos)


def _escape_mask(escaped: str) -> int:
    if escaped in _CLASS_MASKS:
        return _CLASS_MASKS[escaped]
    return 1 << ord(_CONTROL_ESCAPES.get(escaped, escaped))


def _parse_character_class(pattern: str, start: int, fail: Any) -> Tuple[int, int]:
    """Validate the character class opening at ``start``; return (its character set, the offset after it)."""
    i = start + 1
    negated = pattern.startswith('^', i)
    if negated:
        i += 1
    first = i
    end = len(pattern)
    mask = 0
    # Code of the previous single character when a "-" after it could start a range.
    range_start: Optional[int] = None
    while i < end:
        char = pattern[i]
        if char == ']':
            if i == first:
                fail(start, "empty character class")
            return (_ALL_CHARS ^ mask if negated else mask), i + 1
        if char == '[':
            fail(i, "unescaped [ inside a character class")
        if char in '&|~-' and pattern.startswith(char * 2, i):
            fail(i, f"{char * 2} inside a character class")
        if char == '-' and i != first and pattern[i + 1:i + 2] != ']':
            # A range: both ends must be single characters.
            if range_start is None:
                fail(i, "a range inside a character class must start with a single character")
            upper, after = _class_item(pattern, i + 1, fail)
            if upper is None or upper < range_start:
                fail(i, "a range inside a character class must end with a single, higher character")
            for code in range(range_start, upper + 1):
                mask |= 1 << code
            range_start = None
            i = after
            continue
        code, after = _class_item(pattern, i, fail)
        if code is None:
            mask |= _CLASS_MASKS[pattern[i + 1]]
        else:
            mask |= 1 << code
        range_start = code
        i = after
    fail(start, "unterminated character class")
    return 0, end


def _class_item(pattern: str, i: int, fail: Any) -> Tuple[Optional[int], int]:
    """One item of a character class: (its code, or None for \\d-style escapes; the offset after it)."""
    char = pattern[i:i + 1]
    if char == '\\':
        escaped = pattern[i + 1:i + 2]
        if not escaped or not ' ' <= escaped <= '~':
            fail(i, "dangling or non-ASCII escape")
        if (escaped.isalnum() or escaped == '_') and escaped not in _CLASS_ESCAPE_LETTERS:
            fail(i, f"escape \\{escaped} inside a character class")
        if escaped in _CLASS_MASKS:
            return None, i + 2
        return ord(_CONTROL_ESCAPES.get(escaped, escaped)), i + 2
    if not char:
        fail(i, "unterminated character class")
    if char == '[':
        fail(i, "unescaped [ inside a character class")
    if char not in ' \t' and not ' ' <= char <= '~':
        fail(i, "only printable ASCII is allowed")
    return ord(char), i + 1


def _leading(node: _Node) -> Optional[int]:
    """Characters a match of ``node`` must begin with; None when it can be empty or starts with an assertion."""
    if node.kind == _SET:
        return node.mask
    if node.kind == _SEQ:
        union = 0
        for item in node.items:
            optional = item.kind == _REP and item.low == 0
            leading = _leading(item.items[0] if optional else item)
            if leading is None:
                return None
            union |= leading
            if not optional:
                return union
        return None
    if node.kind == _ALT:
        union = 0
        for alternative in node.items:
            leading = _leading(alternative)
            if leading is None:
                return None
            union |= leading
        return union
    if node.kind == _REP and node.low > 0:
        return _leading(node.items[0])
    return None


def _reach(node: _Node) -> int:
    """Upper bound on how many characters after its start a match attempt of ``node`` can examine."""
    if node.kind in (_SET, _EDGE):
        return 1
    if node.kind == _LOOK:
        return _reach(node.items[0]) if node.low else 0
    if node.kind == _ALT:
        return max(_reach(item) for item in node.items)
    if node.kind == _REP:
        return node.high * _reach(node.items[0])
    return sum(_reach(item) for item in node.items)


# The continuation after the last node of a pattern: (cost, characters it can
# start with, cost of failing on its first character). Reaching it is a match.
_PATTERN_END = (1, _ALL_CHARS, 1)


def _bound(node: _Node, after: Tuple[int, int, int]) -> Tuple[int, int, int]:
    """
    Work bound for ``node`` followed by the continuation ``after``.

    Returns:
        (upper bound on character tests to exhaust every way of matching,
        the characters the combination can start with, the tests spent when
        the first character it needs is not there). The module docstring
        states the model.
    """
    cost, first, fast = after
    kind = node.kind
    if kind == _SET:
        return 1 + cost, node.mask, 1
    if kind == _EDGE:
        return 1 + cost, first, 1 + fast
    if kind == _REF:
        width = max(1, _reach(node.items[0]))
        # The text matched again starts the way its group did.
        leading = _leading(node.items[0])
        return width + cost, leading if leading is not None else _ALL_CHARS, width + fast
    if kind == _LOOK:
        body = node.items[0]
        inner = _bound(body, _PATTERN_END)[0]
        if node.low:
            # A lookahead narrows what the next character can be.
            if node.mask:
                first &= body.mask if body.kind == _SET else _leading(body) or _ALL_CHARS
            elif body.kind == _SET:
                first &= _ALL_CHARS ^ body.mask
        return inner + cost, first, inner + fast
    if kind == _SEQ:
        for item in reversed(node.items):
            after = _bound(item, after)
        return after
    if kind == _ALT:
        parts = [_bound(item, after) for item in node.items]
        leads = [_leading(item) for item in node.items]
        union = 0
        for part in parts:
            union |= part[1]
        # Whatever the next character is, only the alternatives that can
        # start with it get past their first test.
        worst = 0
        for bit in range(129):
            probe = 1 << bit
            if union & probe:
                worst = max(worst, sum(part[0] for part, lead in zip(parts, leads) if lead is None or lead & probe))
        worst = max(worst, sum(part[0] for part, lead in zip(parts, leads) if lead is None))
        fast = sum(part[2] for part in parts)
        return worst + fast, union, fast

    body = node.items[0]
    low, high = node.low, node.high
    skipped_first = first if low == 0 else 0
    skipped_fast = fast if low == 0 else 0
    if body.kind == _SET:
        if body.mask & first:
            total = high + (high - low + 1) * cost
        else:
            # What follows cannot start with a character this item consumed,
            # so giving characters back only produces immediate failures.
            total = high + cost + (high - low) * fast
        return total, body.mask | skipped_first, 1 + skipped_fast
    leading = _leading(body)
    retry = fast if leading is not None and not leading & first else cost
    if high == 1:
        taken = _bound(body, after)
        return taken[0] + (retry if low == 0 else 0), taken[1] | skipped_first, taken[2] + skipped_fast
    once = _bound(body, _PATTERN_END)
    return (high * once[0] + cost + (high - low) * retry,
            (leading if leading is not None else _ALL_CHARS) | skipped_first, once[2] + skipped_fast)


def _analyse(pattern: str) -> Tuple[int, int]:
    """Validate a pattern against the subset; return (work bound per start position, reach)."""
    if not isinstance(pattern, str) or not pattern.startswith(_VERBOSE_PREFIX):
        raise ScannerError(f"pattern must be a string starting with {_VERBOSE_PREFIX}")
    if len(pattern) > _MAX_REGEX_LENGTH:
        raise ScannerError(f"pattern is longer than {_MAX_REGEX_LENGTH} characters")
    try:
        tree = _SubsetParser(pattern).parse()
        return _bound(tree, _PATTERN_END)[0], _reach(tree)
    except RecursionError as e:
        raise ScannerError("unsupported regex construct: groups are nested too deeply") from e


def check_regex_subset(pattern: str) -> None:
    """
    Verify that a pattern stays inside the documented regex subset.

    Args:
        pattern: The ``pattern-regex`` value, including its ``(?x)`` prefix.

    Raises:
        ScannerError: Naming the first construct outside the subset, or
            saying that the pattern can do too much work per start position.
    """
    work_bound, _ = _analyse(pattern)
    if work_bound > MAX_STEPS_PER_START:
        raise ScannerError(
            f"pattern can backtrack too much: up to {min(work_bound, 10 ** 18)} character tests per start "
            f"position (the limit is {MAX_STEPS_PER_START}). Shorten the repetitions, or separate them with "
            f"something they cannot match.")


@dataclass(frozen=True)
class Rule:
    """One rule of the pack, validated and compiled."""

    rule_id: str
    message: str
    title: str
    severity: str
    confidence: str
    recommendation: str
    malicious: bool
    references: Tuple[str, ...]
    category: str
    pattern: str
    regex: 're.Pattern[str]'
    source: str
    #: Upper bound on character tests per start position (see "Bounded work").
    work_bound: int = MAX_STEPS_PER_START
    #: Characters after its start that a match attempt can examine.
    reach: int = MAX_INPUT_BYTES


def _clean(text: Any, limit: int = _MAX_TEXT) -> str:
    return SecurityUtils.strip_control_chars(str(text), keep_newlines=False)[:limit]


def _require_text(rule_id: str, name: str, value: Any, limit: int = _MAX_TEXT) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ScannerError(f"rule {rule_id}: {name} must be a non-empty string")
    text = ' '.join(value.split())
    if len(text) > limit:
        raise ScannerError(f"rule {rule_id}: {name} is longer than {limit} characters")
    if '$' in text:
        # Semgrep replaces $1 and $NAME in a message with matched text.
        raise ScannerError(f"rule {rule_id}: {name} must not contain '$'")
    return _clean(text, limit)


def parse_rule(raw: Any, source: str) -> Rule:
    """
    Validate one rule mapping against the subset and compile it.

    Args:
        raw: The rule as loaded from YAML.
        source: File name, for error messages.

    Returns:
        The compiled rule.

    Raises:
        ScannerError: If the rule uses anything outside the subset.
    """
    if not isinstance(raw, dict):
        raise ScannerError(f"{source}: a rule must be a mapping")
    rule_id = raw.get('id')
    if not isinstance(rule_id, str) or len(rule_id) > _MAX_RULE_ID_LENGTH or not _RULE_ID.match(rule_id):
        raise ScannerError(
            f"{source}: rule id {_clean(rule_id, 100)!r} must start with {ACTCHAIN_RULE_PREFIX!r} and "
            f"contain only lowercase letters, digits and single hyphens")

    keys = {str(key) for key in raw}
    unsupported = sorted(keys - _RULE_KEYS)
    if unsupported:
        raise ScannerError(
            f"rule {rule_id}: unsupported key(s) {_clean(', '.join(unsupported), 300)}; the built-in engine "
            f"implements only {', '.join(sorted(_RULE_KEYS))}")
    missing = sorted(_RULE_KEYS - keys)
    if missing:
        raise ScannerError(f"rule {rule_id}: missing key(s) {', '.join(missing)}")

    if raw['languages'] != ['regex']:
        raise ScannerError(f"rule {rule_id}: languages must be exactly [regex]")

    metadata = raw['metadata']
    if not isinstance(metadata, dict):
        raise ScannerError(f"rule {rule_id}: metadata must be a mapping")
    meta_keys = {str(key) for key in metadata}
    unknown = sorted(meta_keys - _METADATA_KEYS)
    if unknown:
        raise ScannerError(f"rule {rule_id}: unknown metadata key(s) {_clean(', '.join(unknown), 300)}")
    absent = [key for key in _REQUIRED_METADATA if key not in meta_keys]
    if absent:
        raise ScannerError(f"rule {rule_id}: missing metadata key(s) {', '.join(absent)}")

    severity = metadata['actchain-severity']
    if severity not in _SEVERITIES:
        raise ScannerError(f"rule {rule_id}: actchain-severity must be one of {', '.join(_SEVERITIES)}")
    if raw['severity'] != _SEMGREP_SEVERITY[severity]:
        raise ScannerError(
            f"rule {rule_id}: severity must be {_SEMGREP_SEVERITY[severity]} when actchain-severity is {severity}")
    confidence = metadata['confidence']
    if confidence not in _CONFIDENCES:
        raise ScannerError(f"rule {rule_id}: confidence must be one of {', '.join(_CONFIDENCES)}")

    malicious = metadata.get('malicious', False)
    if not isinstance(malicious, bool):
        raise ScannerError(f"rule {rule_id}: malicious must be true or false")

    references = metadata.get('references', [])
    if not isinstance(references, list) or len(references) > _MAX_REFERENCES or not all(
            isinstance(ref, str) and _REFERENCE_URL.match(ref) for ref in references):
        raise ScannerError(f"rule {rule_id}: references must be a list of at most {_MAX_REFERENCES} http(s) URLs")

    category = metadata.get('category', '')
    if not isinstance(category, str) or len(category) > 100:
        raise ScannerError(f"rule {rule_id}: category must be a short string")

    pattern = raw['pattern-regex']
    try:
        work_bound, reach = _analyse(pattern)
        check_regex_subset(pattern)
    except ScannerError as e:
        raise ScannerError(f"rule {rule_id}: {e}") from e
    try:
        regex = re.compile(pattern[len(_VERBOSE_PREFIX):], re.ASCII | re.VERBOSE)
    except (re.error, RecursionError, OverflowError) as e:
        raise ScannerError(f"rule {rule_id}: pattern does not compile: {e}") from e
    if regex.search(''):
        raise ScannerError(f"rule {rule_id}: pattern matches the empty string")

    return Rule(
        rule_id=rule_id,
        message=_require_text(rule_id, 'message', raw['message']),
        title=_require_text(rule_id, 'title', metadata['title'], 200),
        severity=severity,
        confidence=confidence,
        recommendation=_require_text(rule_id, 'recommendation', metadata['recommendation']),
        malicious=malicious,
        references=tuple(references),
        category=_clean(category, 100),
        pattern=pattern,
        regex=regex,
        source=source,
        work_bound=work_bound,
        reach=reach,
    )


class _UniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that refuses a mapping with a repeated key instead of keeping the last one."""

    def construct_mapping(self, node: Any, deep: bool = False) -> Dict[Any, Any]:
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            try:
                duplicate = key in seen
                seen.add(key)
            except TypeError:
                continue
            if duplicate:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {_clean(key, 80)!r}", key_node.start_mark)
        return super().construct_mapping(node, deep)


def load_rule_pack(directory: Optional[Path] = None) -> Tuple[Rule, ...]:
    """
    Load and validate every ``*.yaml`` rule file in a directory.

    Args:
        directory: Rule directory; defaults to the bundled pack.

    Returns:
        The rules, sorted by id.

    Raises:
        ScannerError: If the directory holds no rules, or any file or rule
            is unreadable, malformed or outside the supported subset.
    """
    return _load_rule_pack(str(Path(directory) if directory is not None else bundled_rules_dir()))


@lru_cache(maxsize=8)
def _load_rule_pack(directory: str) -> Tuple[Rule, ...]:
    root = Path(directory)
    if not root.is_dir():
        raise ScannerError(f"rule pack directory not found: {root}")
    entries = sorted(root.iterdir())
    files = [p for p in entries if p.is_file() and p.suffix == '.yaml']
    # Semgrep would also load these; refusing them keeps both engines on the same rules.
    stray = [p.name for p in entries
             if (p.is_file() and p.suffix != '.yaml' and p.suffix.lower() in _RULE_FILE_SUFFIXES)
             or (p.is_dir() and p.name != '__pycache__')]
    if stray:
        raise ScannerError(
            f"a rule pack holds only .yaml files, directly in its directory; found: "
            f"{_clean(', '.join(stray), 300)}")
    if not files:
        raise ScannerError(f"rule pack {root} contains no rule files")
    if len(files) > _MAX_RULE_FILES:
        raise ScannerError(f"rule pack {root} has more than {_MAX_RULE_FILES} files")

    rules: Dict[str, Rule] = {}
    for path in files:
        try:
            if path.stat().st_size > _MAX_RULE_FILE_BYTES:
                raise ScannerError(f"{path.name}: rule file is larger than {_MAX_RULE_FILE_BYTES} bytes")
            document = yaml.load(path.read_text(encoding='utf-8'), Loader=_UniqueKeyLoader)  # nosec B506
        except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as e:
            raise ScannerError(f"{path.name}: cannot read rule file: {e}") from e
        if not isinstance(document, dict) or list(document) != ['rules'] or not isinstance(document['rules'], list):
            raise ScannerError(f"{path.name}: a rule file must contain exactly one top-level key, 'rules' (a list)")
        if not document['rules']:
            raise ScannerError(f"{path.name}: rule file contains no rules")
        for raw in document['rules']:
            rule = parse_rule(raw, path.name)
            if rule.rule_id in rules:
                raise ScannerError(
                    f"duplicate rule id {rule.rule_id} in {path.name} and {rules[rule.rule_id].source}")
            rules[rule.rule_id] = rule
            if len(rules) > _MAX_RULES:
                raise ScannerError(f"rule pack {root} has more than {_MAX_RULES} rules")
    return tuple(rules[rule_id] for rule_id in sorted(rules))


class _IncompleteScan(ScannerError):
    """The scan stopped early; ``findings`` holds what was established before it did."""

    def __init__(self, message: str, findings: List[Dict[str, Any]]):
        super().__init__(message)
        self.findings = findings


class BuiltinRulesScanner(BaseScanner):
    """Scanner that evaluates the bundled rule pack natively."""

    def __init__(self, min_severity: str = "low", rules_dir: Optional[Path] = None):
        """
        Initialize the scanner and load the rule pack.

        Args:
            min_severity: Minimum severity level to report.
            rules_dir: Rule directory to load instead of the bundled pack.

        Raises:
            ScannerError: If the rule pack cannot be loaded in full.
        """
        super().__init__(min_severity)
        self.scanner_name = BUILTIN_SCANNER_NAME
        if self.min_severity not in SEVERITY_LEVELS:
            raise ScannerError(f"unknown minimum severity: {_clean(min_severity, 40)!r}")
        self.rules = load_rule_pack(rules_dir)
        self._active_rules = tuple(r for r in self.rules if self.should_include_finding(r.severity))

    def scan_workflow(self, content: str, path: str) -> Dict[str, Any]:
        """Scan a workflow file with the rule pack."""
        return self._scan_into_report(self.generate_scan_id(), path, content, "workflow")

    def scan_action(self, action_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Scan an action definition with the rule pack.

        Only the original file text (``raw_content``) is scanned. Without it
        the result is an error report: the action was not analysed.
        """
        scan_id = self.generate_scan_id()
        ref = action_data.get("ref", "unknown") if isinstance(action_data, dict) else "unknown"
        path = f"action_{ref}"
        raw_content = action_data.get('raw_content') if isinstance(action_data, dict) else None
        if not isinstance(raw_content, (str, bytes, bytearray)) or not raw_content:
            return self.create_error_report(
                scan_id, path, "No content available: the action's original file text is missing or empty. "
                               "The action was NOT analysed.")

        report = self._scan_into_report(scan_id, path, raw_content, "action")
        if "error" not in report["results"]:
            report["action"] = ref
            report["type"] = action_data.get("type", "unknown")
        return report

    def _scan_into_report(self, scan_id: str, path: str, content: Any, what: str) -> Dict[str, Any]:
        try:
            findings = self._scan_text(content, path)
        except _IncompleteScan as e:
            logger.error(f"Incomplete scan of {what} with the built-in rules: {e}")
            report = self.create_error_report(scan_id, path, str(e))
            report["results"]["findings"] = e.findings
            return report
        except Exception as e:
            logger.error(f"Error scanning {what} with the built-in rules: {e}")
            return self.create_error_report(scan_id, path, str(e))
        report = self.create_base_report(scan_id, path)
        report["results"]["findings"] = findings
        return report

    def _scan_text(self, content: Any, path: str) -> List[Dict[str, Any]]:
        """
        Evaluate every active rule against one file's text.

        Args:
            content: The file text (``bytes`` are decoded as UTF-8).
            path: The path to report findings under.

        Returns:
            Findings ordered by line, then rule id.

        Raises:
            ScannerError: If the input is missing or too large. If the time
                budget ran out, the error is an ``_IncompleteScan`` carrying
                the findings made so far.
        """
        if isinstance(content, (bytes, bytearray)):
            if len(content) > MAX_INPUT_BYTES:
                raise ScannerError(self._too_large(len(content)))
            content = bytes(content).decode('utf-8', errors='replace')
        try:
            # Also removes a leading byte order mark, as the OpenGrep adapter
            # does before it stages a file, so that both report the same
            # column for a match on the first line.
            content = SecurityUtils.text_to_scan(content)
        except UnusableContent as e:
            raise ScannerError(str(e)) from e
        size = len(content) if len(content) > MAX_INPUT_BYTES else len(content.encode('utf-8', errors='replace'))
        if size > MAX_INPUT_BYTES:
            raise ScannerError(self._too_large(size))

        line_starts = [0]
        position = content.find('\n')
        while position != -1:
            line_starts.append(position + 1)
            position = content.find('\n', position + 1)

        length = len(content)
        deadline = time.monotonic() + SCAN_TIME_BUDGET_SECONDS
        findings: List[Dict[str, Any]] = []
        for rule in self._active_rules:
            rule_findings: List[Dict[str, Any]] = []
            omitted_lines: List[int] = []
            omitted = 0
            last_line = 0
            chunk = max(_MIN_CHUNK, min(_MAX_CHUNK, _STEPS_PER_CHUNK // max(1, rule.work_bound)))
            position = 0
            while True:
                # Start positions [position, limit) are decided in this pass.
                # The text up to window_end is visible, so a match starting
                # before limit is exactly what it would be on the whole file.
                limit = position + chunk
                window_end = limit + rule.reach
                if window_end >= length:
                    limit = window_end = length
                resume = limit
                for match in rule.regex.finditer(content, position, window_end):
                    start = match.start()
                    if start >= limit:
                        break
                    if match.end() == start:
                        raise ScannerError(f"rule {rule.rule_id} produced an empty match; refusing to continue")
                    resume = max(resume, match.end())
                    line = bisect.bisect_right(line_starts, start)
                    if line == last_line:
                        continue
                    last_line = line
                    if len(rule_findings) == MAX_FINDINGS_PER_RULE:
                        omitted += 1
                        if len(omitted_lines) < MAX_OMITTED_LINES_LISTED:
                            omitted_lines.append(line)
                        continue
                    prefix = content[line_starts[line - 1]:start]
                    column = len(prefix.encode('utf-8', errors='replace')) + 1
                    rule_findings.append(self._make_finding(rule, path, line, column))
                position = resume
                finished = position >= length
                if finished or time.monotonic() > deadline:
                    break
            if omitted:
                self._mark_truncated(rule_findings[-1], omitted, omitted_lines)
            findings.extend(rule_findings)
            if not finished or time.monotonic() > deadline:
                raise _IncompleteScan(self._out_of_time(), self._ordered(findings))

        return self._ordered(findings)

    @staticmethod
    def _ordered(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return sorted(findings, key=lambda f: (f["location"]["line"], f["rule_id"]))

    @staticmethod
    def _too_large(size: int) -> str:
        return (f"File is too large for the built-in rules ({size} bytes; the limit is "
                f"{MAX_INPUT_BYTES}). It was NOT analysed.")

    @staticmethod
    def _out_of_time() -> str:
        return (f"The built-in rules did not finish within {SCAN_TIME_BUDGET_SECONDS:.0f} seconds. "
                f"The file was NOT fully analysed.")

    @staticmethod
    def _mark_truncated(finding: Dict[str, Any], omitted: int, lines: List[int]) -> None:
        finding["truncated"] = True
        finding["omitted_matches"] = {"count": omitted, "lines": list(lines)}
        listed = ', '.join(str(line) for line in lines)
        more = f" and {omitted - len(lines)} more" if omitted > len(lines) else ""
        finding["description"] += (
            f" NOTE: only the first {MAX_FINDINGS_PER_RULE} lines this rule matched are listed as findings. "
            f"It matched on {omitted} further line(s) of this file: {listed}{more}.")

    @staticmethod
    def _make_finding(rule: Rule, path: str, line: int, column: int) -> Dict[str, Any]:
        finding: Dict[str, Any] = {
            "rule_id": rule.rule_id,
            "title": rule.title,
            "severity": rule.severity,
            "description": rule.message,
            "location": {"path": path, "line": line, "column": column},
            "recommendation": rule.recommendation,
            "confidence": rule.confidence,
        }
        if rule.references:
            finding["references"] = list(rule.references)
        if rule.malicious:
            finding["malicious"] = True
        return finding
