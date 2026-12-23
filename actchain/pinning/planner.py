# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Pin-plan builder: textual rewrite of workflow ``uses:`` lines to commit SHAs.

The planner is a pure function over already-scanned data. It never resolves
refs itself (R2): the only SHAs it writes are the ``commit_sha`` values the
GitHub client recorded when the exact action content was fetched and scanned,
so a mutable tag moving after the scan can never be endorsed unseen.

Rewrites are purely textual (R8): the original file formatting, comments and
anchors are preserved, and only the ``@ref`` token of a confirmed step-level
``uses:`` line is replaced. A line-locating regex finds *candidates*; every
candidate is then validated with :func:`actchain.core.refs.parse_action_ref`
and must match a ref the YAML parser extracted for that workflow, which kills
``uses:``-looking text inside ``run:`` scripts and comments.

Lines are numbered the way the scanners number them: a line ends at LF (or
CRLF) and nowhere else. A file holding any other line-break character is not
rewritten at all, because YAML parsers, scanners and this module would not
agree on where its lines are. A parser-confirmed reference the locators do
not recognise is never ignored silently: it becomes a SkippedPin, so the
policy gate can say which line has to be pinned by hand.
"""

import difflib
import re

import yaml
from typing import Any, Dict, List, Optional, Tuple

from ..core.refs import is_full_sha, parse_action_ref
from ..pipeline.context import PinPlan, PinPlanEntry, SkippedPin

# Fixed, non-dynamic skip reasons (rendered verbatim in the PR body).
REASON_REUSABLE_WORKFLOW = 'reusable-workflow (pin manually)'
REASON_NO_REF = 'no ref specified'
REASON_NO_RECORDED_SHA = 'no scanned commit SHA recorded'
REASON_UNSUPPORTED_SHAPE = 'unsupported YAML shape (pin manually)'
REASON_MULTIPLE_USES = "more than one 'uses:' on the line (pin manually)"
REASON_LINE_BREAKS = 'file contains unusual line-break characters (pin manually)'
REASON_ANCHORS = 'file uses YAML anchors or aliases (pin manually)'

# Characters some YAML parsers and str.splitlines() treat as a line break
# while zizmor and the other scanners count LF only: NEL, LS, PS, VT, FF, the
# FS/GS/RS separators and a CR that is not part of CRLF. With one of them in
# a file, "line N" means different things to different tools.
_UNUSUAL_BREAK_RE = re.compile('[\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]|\r(?!\n)')

# A ``uses`` mapping key, plain or quoted.
_USES_KEY_RE = re.compile(r'(?<![\w-])["\']?uses["\']?[ \t]*:')
# A line that ends with a ``uses`` key: the value follows on the next line.
_USES_KEY_AT_END_RE = re.compile(r'(?<![\w-])["\']?uses["\']?[ \t]*:[ \t]*(?:#.*)?$')
# Text after the first reference of a flow-mapping line that could carry a
# second step: another ``uses``, an escape sequence (a key spelled with
# escapes), an alias or a merge key.
_FLOW_REST_UNSAFE = ('\\', '*', '<<')

# Candidate locator for a block-style step line:
#   [indent][- ]uses: [quote]<token>[quote][spaces][# comment]
# The token charset is deliberately loose — strict validation is done by
# parse_action_ref afterwards, never by this regex.
_BLOCK_USES_RE = re.compile(
    r'^(?P<prefix>[ \t]*(?:-[ \t]+)?uses:[ \t]+)'
    r'(?P<quote>["\'])?'
    r'(?P<token>[^\s"\'#]+)'
    r'(?(quote)(?P=quote))'
    r'(?P<trailing>[ \t]*|[ \t]+#.*)$'
)

# Candidate locator for a flow-mapping step line: "[- ]{ uses: <token> ... }".
_FLOW_USES_RE = re.compile(
    r'^(?P<prefix>[ \t]*(?:-[ \t]+)?\{[ \t]?uses:[ \t]+)'
    r'(?P<quote>["\'])?'
    r'(?P<token>[^\s"\'#,{}]+)'
    r'(?(quote)(?P=quote))'
    r'(?P<suffix>[ \t]*[,}].*)$'
)

# Block scalar header: "key: |" / "key: >" (optionally "- key: |"), with
# optional indentation/chomping indicators and trailing comment. Lines inside
# the scalar are script text, never workflow steps, and must stay untouched.
_BLOCK_SCALAR_HEADER_RE = re.compile(
    r'^(?P<prefix>[ \t]*(?:-[ \t]+)*)'
    r'(?P<key>[^#\n]*?):[ \t]*'
    r'[|>][0-9]*[+-]?[0-9]*[ \t]*(?:#.*)?$'
)


def _block_scalar_key_indent(line: str) -> Optional[int]:
    """Detect a YAML block scalar header and return its key indent.

    For a sequence-entry form (``- run: |``) the key indent is the column of
    the key itself (``run``), i.e. after the dash, so a following sibling key
    at the same depth (``env:``) correctly terminates the scalar.

    Args:
        line: The line text without its line ending.

    Returns:
        The key's column when the line opens a block scalar, else None.
    """
    match = _BLOCK_SCALAR_HEADER_RE.match(line)
    if match is None:
        return None
    return len(match.group('prefix'))


def _indent_width(line: str) -> int:
    """Return the number of leading whitespace characters of a line.

    Args:
        line: The line text without its line ending.

    Returns:
        The leading-whitespace length (YAML forbids tabs in indentation, so
        a plain character count is sufficient).
    """
    return len(line) - len(line.lstrip(' \t'))


def has_unusual_line_breaks(content: str) -> bool:
    """Whether the text holds a line-break character other than LF / CRLF."""
    return bool(_UNUSUAL_BREAK_RE.search(content))


def has_anchors_or_aliases(content: str) -> bool:
    """Whether the YAML text defines an anchor or uses an alias.

    With an alias, one written reference can stand for a step somewhere else
    in the file (``uses: *ref``, ``- *step``, ``<<: *defaults``), and scanners
    report such a step at the anchor's line. A line-based rewrite can then
    neither pin every step nor tell which finding belongs to which line, so
    the file is left to be pinned by hand. Text the YAML scanner cannot
    read is treated the same way.
    """
    if '&' not in content and '*' not in content:
        return False
    try:
        for token in yaml.scan(content, Loader=yaml.SafeLoader):
            if isinstance(token, (yaml.AliasToken, yaml.AnchorToken)):
                return True
    except Exception:  # pylint: disable=broad-except
        return True
    return False


def unpinnable_reason(content: str) -> Optional[str]:
    """The fixed reason a file must not be rewritten at all, or None."""
    if has_unusual_line_breaks(content):
        return REASON_LINE_BREAKS
    if has_anchors_or_aliases(content):
        return REASON_ANCHORS
    return None


def _contains_ref(line: str, token: str) -> bool:
    """Whether ``token`` appears in ``line`` as a whole reference."""
    return re.search(r'(?<![\w./@-])' + re.escape(token) + r'(?![\w./@-])', line) is not None


def _pinnable_refs(step_refs: set) -> set:
    """The parser-confirmed step refs a pin could apply to: remote actions
    that are not already pinned to a full commit SHA."""
    wanted = set()
    for token in step_refs:
        if not isinstance(token, str):
            continue
        parsed = parse_action_ref(token)
        if parsed is not None and not parsed.is_sha_pinned:
            wanted.add(token)
    return wanted


def build_pin_plan(
    workflows: List[Dict[str, str]],
    workflow_step_refs: Dict[str, List[str]],
    actions: Dict[str, Dict[str, Any]],
) -> PinPlan:
    """Build the textual pin plan for the scanned workflow files.

    Pure function: no network and no filesystem access. Only SHAs already
    recorded at scan time are written (R2) — refs are never re-resolved.

    Args:
        workflows: Scanned workflow files, each ``{"name", "path", "content"}``.
        workflow_step_refs: Map of workflow path to the raw ``uses:`` refs the
            YAML parser extracted for that file. A candidate line is rewritten
            only if its token is string-equal to one of these refs.
        actions: Map of raw action ref to its resolved action data;
            ``action_data["commit_sha"]`` is the full commit SHA the scanned
            content was fetched at.

    Returns:
        A PinPlan with planned entries, skipped refs, rewritten file contents
        and their scan-time originals (changed files only) and a unified diff
        of all changes.
    """
    plan = PinPlan()

    for workflow in workflows:
        path = workflow.get('path') or ''
        content = workflow.get('content')
        if not path or not isinstance(content, str) or not content:
            continue

        step_refs = set(workflow_step_refs.get(path) or [])
        new_content = _rewrite_workflow(content, path, step_refs, actions, plan)

        if new_content != content:
            plan.new_contents[path] = new_content
            # Scan-time original, so PR creation can verify the repo still
            # matches what was scanned before committing (TOCTOU guard).
            plan.base_contents[path] = content

    plan.diff_text = _build_diff_text(workflows, plan.new_contents)
    return plan


def _rewrite_workflow(
    content: str,
    path: str,
    step_refs: set,
    actions: Dict[str, Dict[str, Any]],
    plan: PinPlan,
) -> str:
    """Rewrite one workflow file line by line, recording entries and skips.

    Args:
        content: Original workflow file text.
        path: Workflow path (used in plan entries).
        step_refs: Raw ``uses:`` refs the parser extracted for this file.
        actions: Resolved action data keyed by raw ref.
        plan: Plan being built; entries/skips are appended in place.

    Returns:
        The rewritten file text (equal to ``content`` when nothing changed).
    """
    # Number lines exactly as zizmor does: split on LF only (a CR before it
    # belongs to the line ending). str.splitlines() would also split on NEL,
    # LS, PS, VT, FF and a lone CR and shift every later line number.
    lines = content.split('\n')
    # A file with such a character is not rewritten: its references become
    # SkippedPins, so the findings about them keep blocking the gate.
    file_reason = unpinnable_reason(content)
    pinnable = file_reason is None
    wanted = _pinnable_refs(step_refs)
    located: set = set()
    scalar_key_indent: Optional[int] = None  # inside a block scalar when set
    scalar_is_uses = False                   # ... that is the value of a uses: key
    previous_ends_with_uses = False

    def skip_unlocated(line: str, line_number: int, in_uses_value: bool) -> None:
        """Record a parser-confirmed reference the locators did not handle."""
        if not (in_uses_value or _USES_KEY_RE.search(line)):
            return
        found = [token for token in wanted if _contains_ref(line, token)]
        if not found:
            return
        located.update(found)
        if not pinnable:
            reason = file_reason
        elif len(_USES_KEY_RE.findall(line)) > 1:
            reason = REASON_MULTIPLE_USES
        else:
            reason = REASON_UNSUPPORTED_SHAPE
        plan.skipped.append(SkippedPin(path, line_number, reason))

    for index, raw_line in enumerate(lines):
        line = raw_line[:-1] if raw_line.endswith('\r') else raw_line
        ending = raw_line[len(line):]

        if scalar_key_indent is not None:
            # Inside a run:-style block scalar: blank lines never terminate
            # it, and more-indented lines are scalar content (script text) —
            # untouched even when they look like (or equal) a real step line.
            if not line.strip():
                continue
            if _indent_width(line) > scalar_key_indent:
                if scalar_is_uses:
                    # "uses: >-" with the reference on the following lines.
                    skip_unlocated(line, index + 1, True)
                continue
            scalar_key_indent = None  # scalar closed; process this line
            scalar_is_uses = False

        if not line.strip():
            continue
        if line.strip().startswith('#'):
            continue  # commented-out line

        value_of_uses = previous_ends_with_uses
        previous_ends_with_uses = bool(_USES_KEY_AT_END_RE.search(line))

        header_indent = _block_scalar_key_indent(line)
        if header_indent is not None:
            scalar_key_indent = header_indent
            scalar_is_uses = bool(_USES_KEY_RE.search(line))
            continue

        handled, new_line = _rewrite_line(line, path, index + 1, step_refs, actions, plan,
                                          file_reason)
        if handled is not None:
            # The line is accounted for, with every reference written on it.
            located.add(handled)
            located.update(token for token in wanted if _contains_ref(line, token))
        else:
            skip_unlocated(line, index + 1, value_of_uses)
        if new_line is not None:
            lines[index] = new_line + ending

    # A reference the YAML parser found but no line accounts for (an alias,
    # a key spelled with escapes, ...): still not pinned, still recorded.
    # Line 0 means "position unknown".
    for token in sorted(wanted - located):
        plan.skipped.append(SkippedPin(
            path, 0, REASON_UNSUPPORTED_SHAPE if pinnable else file_reason))

    return '\n'.join(lines)


def _match_candidate(line: str) -> Optional[Tuple[str, str, str, str, bool]]:
    """Match a line against the block and flow ``uses:`` locators.

    Args:
        line: The line text without its line ending.

    Returns:
        ``(prefix, quote, token, rest, is_flow)`` for a candidate line, where
        ``rest`` is the trailing text after the token (and closing quote), or
        None when the line is not a ``uses:`` candidate at all.
    """
    match = _BLOCK_USES_RE.match(line)
    if match:
        return (match.group('prefix'), match.group('quote') or '',
                match.group('token'), match.group('trailing'), False)

    match = _FLOW_USES_RE.match(line)
    if match:
        return (match.group('prefix'), match.group('quote') or '',
                match.group('token'), match.group('suffix'), True)

    return None


def _rewrite_line(
    line: str,
    path: str,
    line_number: int,
    step_refs: set,
    actions: Dict[str, Dict[str, Any]],
    plan: PinPlan,
    file_reason: Optional[str] = None,
) -> Tuple[Optional[str], Optional[str]]:
    """Apply the pinning decision table (R8) to a single line.

    Args:
        line: Line text without its line ending.
        path: Workflow path for plan records.
        line_number: 1-based line number for plan records.
        step_refs: Parser-confirmed raw refs for this workflow.
        actions: Resolved action data keyed by raw ref.
        plan: Plan being built; entries/skips are appended in place.
        file_reason: Set when the file must not be rewritten at all (unusual
            line-break characters, YAML anchors or aliases): a would-be entry
            becomes a SkippedPin with this reason.

    Returns:
        ``(handled, new_line)``. ``handled`` is the parser-confirmed reference
        this line was recognised as holding (an entry or a SkippedPin was
        recorded for it, or it needs neither), or None when the line is not
        a recognised step line. ``new_line`` is the rewritten line, or None
        when the line must stay untouched.
    """
    candidate = _match_candidate(line)
    if candidate is None:
        return None, None
    prefix, quote, token, rest, is_flow = candidate

    parsed = parse_action_ref(token)
    if parsed is None or token not in step_refs:
        # Not a parser-confirmed step ref (e.g. uses:-looking text inside a
        # run: script). The caller checks the line for other references.
        return None, None

    if is_flow and (_USES_KEY_RE.search(rest) or 'uses' in rest
                    or any(mark in rest for mark in _FLOW_REST_UNSAFE)):
        # The line may hold a second step. Rewriting the first reference
        # would make the line look fixed while the other one stays mutable,
        # so the whole line is refused and left to be pinned by hand.
        reason = REASON_MULTIPLE_USES if 'uses' in rest else REASON_UNSUPPORTED_SHAPE
        plan.skipped.append(SkippedPin(path, line_number, reason))
        return token, None

    if parsed.is_sha_pinned:
        return token, None  # already pinned: idempotent re-runs change nothing

    if parsed.is_reusable_workflow:
        plan.skipped.append(SkippedPin(path, line_number, REASON_REUSABLE_WORKFLOW))
        return token, None

    if parsed.ref == '':
        plan.skipped.append(SkippedPin(path, line_number, REASON_NO_REF))
        return token, None

    if file_reason is not None:
        plan.skipped.append(SkippedPin(path, line_number, file_reason))
        return token, None

    action_data = actions.get(token)
    sha = action_data.get('commit_sha') if isinstance(action_data, dict) else None
    if not sha or not is_full_sha(str(sha)):
        # R2: we only ever pin SHAs recorded at scan time; anything else
        # (missing, falsy, malformed) means this ref cannot be pinned safely.
        plan.skipped.append(SkippedPin(path, line_number, REASON_NO_RECORDED_SHA))
        return token, None
    sha = str(sha)

    if sha == parsed.ref:
        return token, None  # already effectively pinned

    # Replace ONLY the ref substring after '@' within the matched token.
    new_token = token[:len(token) - len(parsed.ref)] + sha
    plan.entries.append(PinPlanEntry(
        workflow_path=path,
        line_number=line_number,
        action_base=parsed.base,
        old_ref=parsed.ref,
        new_sha=sha,
    ))

    rebuilt = f'{prefix}{quote}{new_token}{quote}'
    if is_flow:
        # A trailing comment would break the flow mapping — never append one.
        return token, rebuilt + rest
    if '#' in rest:
        return token, rebuilt + rest  # existing comment stays untouched
    return token, f'{rebuilt}  # {parsed.ref}'


def _build_diff_text(
    workflows: List[Dict[str, str]],
    new_contents: Dict[str, str],
) -> str:
    """Build a unified diff covering every changed workflow file.

    Args:
        workflows: The scanned workflow files (original contents).
        new_contents: Rewritten text per changed workflow path.

    Returns:
        The concatenated ``difflib.unified_diff`` output, one changed file
        after another, joined with newlines ('' when nothing changed).
    """
    diff_lines: List[str] = []
    for workflow in workflows:
        path = workflow.get('path') or ''
        if path not in new_contents:
            continue
        old_text = workflow.get('content') or ''
        diff_lines.extend(difflib.unified_diff(
            old_text.splitlines(),
            new_contents[path].splitlines(),
            fromfile=f'a/{path}',
            tofile=f'b/{path}',
            lineterm='',
        ))
    return '\n'.join(diff_lines)
