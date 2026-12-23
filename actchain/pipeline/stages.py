# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
The concrete pipeline stages.

Order for a scan: DiscoveryStage -> one ScannerStage per scanner ->
GraphChecksStage (on by default) -> AITriageStage -> AIAuditStage (both
opt-in) -> PolicyGateStage -> ReportStage -> PinningPRStage (the order is
built in actchain/cli/display.py). See the Stage base class for error
semantics; see GateResult for the fail-closed gate invariants.
"""

import json
import logging
from collections import Counter
from typing import Dict, List, Optional, Set

from .base import Stage, StageError
from .context import ActionNode, GateResult, ScanContext
from .events import EventCallback, ItemProgress, Notice
from ..ai.summary import audit_problem, triage_problem
from ..constants import (
    ACTCHAIN_RULE_PREFIX,
    GATE_COVERAGE_GAP_RULE_IDS,
    MALICIOUS_RULE_IDS,
    MAX_TOTAL_ACTIONS,
    PIN_REMEDIATED_RULE_IDS,
    SEVERITY_LEVELS,
    TRANSITIVE_RESIDUAL_RULE_IDS,
    ZIZMOR_SCANNER_NAME,
)
from ..core.workflow_parser import WorkflowParseError
from ..utils.file_utils import FileUtils

logger = logging.getLogger('actchain.pipeline.stages')

# Error sources that represent incomplete scan coverage (the policy gate
# fails closed on these; AI-stage problems are advisory and never counted).
_COVERAGE_STAGES_PREFIXES = ('discovery', 'scan:')


def _is_coverage_error(stage_name: str) -> bool:
    return any(stage_name == p or stage_name.startswith(p) for p in _COVERAGE_STAGES_PREFIXES)


# Node statuses that mean "this reference was not scanned".
_UNSCANNED_STATUSES = ('unresolved', 'error', 'limit', 'max_depth', 'reusable_workflow')
# Node statuses that need no scan of their own. Anything in neither list is
# a status this version does not know, and counts as unscanned.
_COVERED_STATUSES = ('resolved', 'docker', 'already_processed')
_UNRECOGNISED_STATUS = 'unrecognised_status'
_MAX_REPORTED_ERRORS = 200
_GATE_SEVERITIES = ('critical', 'high', 'medium', 'low')
# Every per-action status the AI audit assigns; only 'audited' is full coverage.
_AI_AUDIT_STATUSES = ('audited', 'truncated', 'skipped_cap', 'failed', 'not_audited')


def _one_line(value) -> str:
    """Text with control characters removed and every run of whitespace
    (line breaks included) collapsed to one space. Error messages quote
    scanned content, and one message must stay one line of a report."""
    from ..utils.security_utils import SecurityUtils
    # Whitespace first: LS/PS are line breaks and must become a space, not vanish.
    return SecurityUtils.strip_control_chars(' '.join(str(value).split()))


def _node_status_counts(context: ScanContext) -> Dict[str, int]:
    """Count the unscanned references of the action trees by status. A
    status outside the known ones is counted under 'unrecognised_status'."""
    counts: Dict[str, int] = {}
    stack = [node for roots in context.action_nodes.values() for node in roots]
    while stack:
        node = stack.pop()
        status = node.status
        if not isinstance(status, str) or status not in _COVERED_STATUSES:
            key = status if isinstance(status, str) and status in _UNSCANNED_STATUSES \
                else _UNRECOGNISED_STATUS
            counts[key] = counts.get(key, 0) + 1
        stack.extend(node.children)
    return counts


def _unaccounted_workflows(context: ScanContext) -> List[str]:
    """Workflow files handed to the scan that were neither parsed nor
    recorded as skipped: nothing is known about them."""
    paths = []
    for workflow in context.workflows:
        path = workflow.get('path') if isinstance(workflow, dict) else None
        if path not in context.parsed_workflows and path not in context.skipped_workflows:
            paths.append(str(path))
    return paths


def _graph_checks_state(context: ScanContext) -> Dict:
    """
    Which graph checks had to run and which did.

    'expected' is every default check plus whatever the stage recorded, so a
    recorded list that is shorter than the real one cannot pass for complete.
    'ran' and the recorded 'expected' must be lists: any other shape means
    the stage's result cannot be read, which is "did not run".
    """
    from ..checks import default_checks

    recorded = context.graph_checks if isinstance(context.graph_checks, dict) else {}
    expected, ran = recorded.get('expected'), recorded.get('ran')
    readable = isinstance(expected, list) and bool(expected) and isinstance(ran, list)
    if not readable:
        return {'readable': False, 'expected': [], 'ran': [], 'missing': [],
                'api_calls': recorded.get('api_calls', 0)}
    required = [check.name for check in default_checks()]
    required += [name for name in expected if name not in required]
    return {'readable': True, 'expected': required, 'ran': list(ran),
            'missing': [name for name in required if name not in ran],
            'api_calls': recorded.get('api_calls', 0)}


def coverage_summary(context: ScanContext) -> Dict:
    """
    What the scan covered and what it could not check.

    A scan with missing coverage is not a clean scan, with or without
    --create-pr: this summary feeds the terminal, every report format and the
    exit code, so an incomplete scan is visible everywhere.
    """
    errors = [e for e in context.errors if _is_coverage_error(e.stage)]

    unscanned = _node_status_counts(context)
    skipped_workflows = list(context.skipped_workflows) + _unaccounted_workflows(context)

    graph_enabled = bool(context.config.get('graph_checks', True))
    graph = _graph_checks_state(context)
    graph_complete = (not graph_enabled) or (graph['readable'] and not graph['missing'])

    return {
        'complete': not (errors or skipped_workflows or context.discovery_truncated
                         or unscanned or not graph_complete),
        'scanners': [str(getattr(s, 'scanner_name', s)) for s in context.scanners],
        'graph_checks': {
            'enabled': graph_enabled,
            'expected': graph['expected'],
            'ran': graph['ran'],
            'api_calls': graph['api_calls'],
        },
        'honor_ignores': bool(context.config.get('honor_ignores')),
        'errors': [{'stage': e.stage, 'item': str(e.item)[:300], 'message': str(e.message)[:500]}
                   for e in errors[:_MAX_REPORTED_ERRORS]],
        'errors_total': len(errors),
        'skipped_workflows': skipped_workflows[:_MAX_REPORTED_ERRORS],
        'unscanned_references': unscanned,
        'discovery_truncated': bool(context.discovery_truncated),
    }


class DiscoveryStage(Stage):
    """Parse workflows and recursively resolve the action dependency chain.

    Produces plain-data ActionNode trees plus the ref -> action_data map.
    Per-workflow parse failures are recorded and skipped; the stage fails
    only when no workflow could be parsed at all.

    Local actions (``./path``) are read from the scanned repository and
    followed like any other action. A reference written with the ``$/``
    prefix is not interpreted at all: it is reported as not scanned. An
    action whose definition could not be searched in full for references is
    a discovery error. Reusable workflows (job-level ``uses:``)
    are not fetched: each one that is not itself among the scanned workflow
    files becomes a 'reusable_workflow' node, which counts as unscanned.
    """

    name = 'discovery'
    critical = True

    _MAX_NOTE_CHARS = 200
    _MAX_GENERATED_NOTE_CHARS = 300
    _MAX_REUSABLE_REF_CHARS = 300

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        processed: Set[str] = set()
        total = len(context.workflows)
        scanned_paths = {self._repo_path(workflow.get('path')) for workflow in context.workflows}

        for index, workflow in enumerate(context.workflows, 1):
            path = workflow['path']
            emit(ItemProgress(stage=self.name, label=f"parsing {workflow['name']}",
                              done=index, total=total))
            try:
                parsed = context.workflow_parser.parse(workflow['content'])
            except WorkflowParseError as e:
                context.skipped_workflows.append(path)
                context.add_error(self.name, path, str(e))
                emit(Notice(stage=self.name, level='warning',
                            title=f"Workflow parsing failed: {workflow['name']}",
                            body=str(e)))
                continue

            context.parsed_workflows[path] = parsed
            refs = context.workflow_parser.extract_actions(parsed)
            context.workflow_step_refs[path] = sorted(refs)

            roots: List[ActionNode] = []
            for ref in sorted(refs):
                roots.append(self._discover(context, ref, 0, processed, emit))
            roots.extend(self._reusable_workflow_nodes(context, parsed, scanned_paths))
            context.action_nodes[path] = roots

        if not context.parsed_workflows:
            raise StageError("No workflows could be parsed")

    @staticmethod
    def _repo_path(path) -> str:
        """A workflow path as given, reduced to its repository-relative form."""
        text = path if isinstance(path, str) else ''
        while text.startswith('./'):
            text = text[2:]
        return text.lstrip('/')

    def _reusable_workflow_nodes(self, context: ScanContext, parsed: Dict,
                                 scanned_paths: Set[str]) -> List[ActionNode]:
        """
        Nodes for the reusable workflows one workflow calls and this scan does not cover.

        A remote reusable workflow is never fetched. A local one is a
        workflow file of the scanned repository: it needs a node only when it
        is not among the workflows being scanned (a single-workflow scan).
        These references are deliberately kept out of ``context.actions`` and
        ``workflow_step_refs``: nothing was read for them.
        """
        from ..core.refs import (
            LOCAL_PREFIX, REPO_RELATIVE_NOTE, REPO_RELATIVE_PREFIX, normalize_local_path)
        from ..utils.security_utils import SecurityUtils

        extract = getattr(context.workflow_parser, 'extract_reusable_workflows', None)
        if extract is None:
            return []

        nodes: List[ActionNode] = []
        for reference in sorted(extract(parsed)):
            if reference.startswith(LOCAL_PREFIX):
                local_path = normalize_local_path(reference)
                if local_path is not None and local_path in scanned_paths:
                    continue
                note = ("a workflow file of this repository that is not among the scanned "
                        "workflows; it was not read")
            elif reference.startswith(REPO_RELATIVE_PREFIX):
                # Not guessed at: it is neither matched against the scanned
                # workflows nor called another repository's workflow.
                note = REPO_RELATIVE_NOTE
            else:
                note = "a reusable workflow of another repository; it was not fetched or scanned"
            shown = SecurityUtils.strip_control_chars(
                reference[:self._MAX_REUSABLE_REF_CHARS], keep_newlines=False)
            nodes.append(ActionNode(ref=shown, depth=0, status='reusable_workflow', note=note))
        return nodes

    def _discover(self, context: ScanContext, ref: str, depth: int,
                  processed: Set[str], emit: EventCallback,
                  parent: Optional[str] = None) -> ActionNode:
        """Resolve one action and its dependencies into an ActionNode.

        ``parent`` is the reference of the action whose definition contains
        ``ref`` (None for a reference written in a workflow).
        """
        max_depth = context.config.get('max_depth', 5)

        if ref in processed:
            return ActionNode(ref=ref, depth=depth, status='already_processed')
        if depth >= max_depth:
            return ActionNode(ref=ref, depth=depth, status='max_depth')
        if len(processed) >= MAX_TOTAL_ACTIONS:
            if not context.discovery_truncated:
                logger.warning(
                    f"Reached the limit of {MAX_TOTAL_ACTIONS} resolved actions; "
                    "remaining references will not be scanned."
                )
            context.discovery_truncated = True
            return ActionNode(ref=ref, depth=depth, status='limit')
        if ref.startswith('docker://'):
            return ActionNode(ref=ref, depth=depth, status='docker')

        processed.add(ref)

        try:
            action_data = context.action_resolver.resolve_action(ref)
        except Exception as e:  # noqa: BLE001 - per-item isolation
            context.add_error(self.name, ref, f"resolution error: {e}")
            return ActionNode(ref=ref, depth=depth, status='error', note=str(e)[:200])

        if not action_data:
            return ActionNode(ref=ref, depth=depth, status='unresolved',
                              note=(self._generated_path_note(context, ref, parent)
                                    or self._failure_note(context, ref)))

        # Depth statistics count RESOLVED actions only (first-seen depth);
        # unresolved refs appear as tree nodes and gate reasons instead.
        context.action_depths.setdefault(ref, depth)
        context.actions[ref] = action_data
        emit(ItemProgress(stage=self.name, label=f"resolved {ref}",
                          done=len(processed), total=None))

        children: List[ActionNode] = []
        if depth < max_depth:
            try:
                dependencies = context.action_resolver.get_action_dependencies(
                    action_data, context.workflow_parser
                )
            except Exception as e:  # noqa: BLE001
                context.add_error(self.name, ref, f"dependency extraction error: {e}")
                dependencies = set()
            # A definition that could not be searched in full may use actions
            # nobody looked at: that is missing coverage, so it is an error
            # (the gate blocks), not a log line.
            problem = self._dependency_problem(context, action_data)
            if problem:
                context.add_error(self.name, ref, f"dependencies may be incomplete: {problem}")
            for dep in sorted(dependencies):
                children.append(self._discover(context, dep, depth + 1, processed, emit, parent=ref))

        return ActionNode(ref=ref, depth=depth, status='resolved', children=children)

    @staticmethod
    def _dependency_problem(context: ScanContext, action_data: Dict) -> str:
        """Why the dependencies just extracted may be incomplete ('' when they are not)."""
        explain = getattr(context.action_resolver, 'dependency_problem', None)
        if explain is None:
            return ''
        try:
            problem = explain(action_data)
        except Exception as e:  # noqa: BLE001 - not knowing is itself a problem
            return f"the dependency search could not report its result ({type(e).__name__})"
        return problem[:300] if isinstance(problem, str) else ''

    def _generated_path_note(self, context: ScanContext, ref: str, parent: Optional[str]) -> str:
        """
        The note for a local path that a third-party action refers to and that does not exist.

        Some actions write a local action into the workspace at run time and
        then use it. Such a path is not in the scanned repository, so there
        is nothing to read: the reference stays unresolved (the gate still
        blocks), and the note says what it is instead of "not found".

        Returns:
            The note, or '' when this is not that case: the reference is not
            local, it was written in a workflow or in a local action, or the
            path was not established to be absent.
        """
        from ..core.refs import LOCAL_PREFIX
        from ..utils.security_utils import SecurityUtils

        if not isinstance(parent, str) or not ref.startswith(LOCAL_PREFIX):
            return ''
        parent_data = context.actions.get(parent)
        if (parent.startswith(LOCAL_PREFIX) or not isinstance(parent_data, dict)
                or parent_data.get('local')):
            return ''
        missing = getattr(context.action_resolver, 'local_path_missing', None)
        if missing is None:
            return ''
        try:
            if missing(ref) is not True:
                return ''
        except Exception:  # noqa: BLE001 - the note is informative only
            return ''
        repo_name = getattr(context.github_client, 'repo_name', None)
        repo = repo_name[:80] if isinstance(repo_name, str) and repo_name else 'the scanned repository'
        note = (f"local path referenced by {parent[:100]}; it does not exist in {repo} "
                f"(it may be created at run time) and cannot be scanned")
        return SecurityUtils.strip_control_chars(note, keep_newlines=False)[:self._MAX_GENERATED_NOTE_CHARS]

    def _failure_note(self, context: ScanContext, ref: str) -> str:
        """Why a reference was not resolved, as far as the resolver can say."""
        from ..utils.security_utils import SecurityUtils

        explain = getattr(context.action_resolver, 'failure_reason', None)
        if explain is None:
            return ''
        try:
            reason = explain(ref)
        except Exception:  # noqa: BLE001 - the note is informative only
            return ''
        if not isinstance(reason, str):
            return ''
        return SecurityUtils.strip_control_chars(reason, keep_newlines=False)[:self._MAX_NOTE_CHARS]


class ScannerStage(Stage):
    """Run one scanner over every parsed workflow and resolved action."""

    critical = False

    def __init__(self, scanner, scanner_index: int):
        self.scanner = scanner
        self.scanner_index = scanner_index
        self.name = f'scan:{scanner.scanner_name}'

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        workflows_by_path = {w['path']: w for w in context.workflows}
        items = list(context.parsed_workflows.keys())
        total = len(items) + len(context.actions)
        done = 0

        for path in items:
            workflow = workflows_by_path[path]
            done += 1
            emit(ItemProgress(stage=self.name, label=workflow['name'], done=done, total=total))
            try:
                report = self.scanner.scan_workflow(workflow['content'], path)
            except Exception as e:  # noqa: BLE001 - per-item isolation
                context.add_error(self.name, path, str(e))
                continue
            self._ingest_report(context, report, item=path,
                                workflow_name=workflow['name'])
            base_name = workflow['name'].replace('.yml', '').replace('.yaml', '')
            context.report_manager.save_report(
                report, f"main_workflow_{base_name}_{self.scanner_index}")

        for ref, action_data in context.actions.items():
            done += 1
            emit(ItemProgress(stage=self.name, label=ref, done=done, total=total))
            try:
                report = self.scanner.scan_action(action_data)
            except Exception as e:  # noqa: BLE001
                context.add_error(self.name, ref, str(e))
                continue
            self._ingest_report(context, report, item=ref)
            depth = context.action_depths.get(ref, 0)
            report_name = f"action_{ref.replace('/', '_')}_depth_{depth}_{self.scanner_index}"
            context.report_manager.save_report(report, report_name)

    def _ingest_report(self, context: ScanContext, report: Dict, item: str,
                       workflow_name: Optional[str] = None) -> None:
        results = report.get('results') if isinstance(report, dict) else None
        findings = results.get('findings') if isinstance(results, dict) else None
        if not isinstance(findings, list):
            # A report that does not follow the scanner contract says nothing
            # about the item: that is missing coverage, not a clean result.
            context.add_error(self.name, item, 'scanner returned a malformed report')
            return

        # Fail-closed bookkeeping: a scanner error report means this item was
        # NOT fully scanned; the policy gate must know. Key presence counts —
        # an empty error message is still an error.
        if 'error' in results:
            context.add_error(self.name, item, str(results['error']) or 'scanner error (no message)')

        for finding in findings:
            if not isinstance(finding, dict):
                context.add_error(self.name, item, 'scanner returned a malformed finding')
                continue
            finding['source_scanner'] = self.scanner.scanner_name
            if workflow_name:
                finding['workflow_name'] = workflow_name
            if finding.get('rule_id') in MALICIOUS_RULE_IDS:
                finding['malicious'] = True

            # ActChain's own rule pack can be evaluated by two engines (the
            # built-in one and OpenGrep/Semgrep). The same rule at the same
            # place is one finding, corroborated - not two.
            twin = _same_rule_same_place(context, finding)
            if twin is not None and twin.get('source_scanner') != self.scanner.scanner_name:
                seen_by = twin.setdefault('also_detected_by', [])
                if self.scanner.scanner_name not in seen_by:
                    seen_by.append(self.scanner.scanner_name)
                # A merge may only ever make the surviving finding stricter.
                if finding.get('malicious'):
                    twin['malicious'] = True
                if _severity_level(finding) > _severity_level(twin):
                    twin['severity'] = finding.get('severity')
                continue
            context.add_finding(finding)


def _severity_level(finding: Dict) -> int:
    return SEVERITY_LEVELS.get(str(finding.get('severity', 'low')).lower(), 1)


def _gate_severity_level(finding: Dict) -> Optional[int]:
    """The finding's severity level for the policy gate, or None when the
    severity is missing or not one of the four known words (the gate then
    blocks: an unreadable severity must not count as a low one)."""
    severity = finding.get('severity')
    if not isinstance(severity, str) or severity.lower() not in _GATE_SEVERITIES:
        return None
    return SEVERITY_LEVELS[severity.lower()]


def _finding_path(finding: Dict) -> Optional[str]:
    """The path a finding was reported under, or None when it has none."""
    location = finding.get('location')
    path = location.get('path') if isinstance(location, dict) else None
    return path if isinstance(path, str) and path else None


def _place(finding: Dict) -> Optional[tuple]:
    """(path, line) of a finding when it has a real position, else None."""
    location = finding.get('location')
    if not isinstance(location, dict):
        return None
    path, line = location.get('path'), location.get('line')
    if not isinstance(path, str) or not path:
        return None
    if not isinstance(line, int) or isinstance(line, bool) or line <= 0:
        return None
    return path, line


def _is_own_file(context: ScanContext, path: str) -> bool:
    """True when a finding's path is a file of the scanned repository itself:
    one of its workflows, or one of its local actions (scanners report those
    under the pseudo-path ``action_./...``). The repository's maintainers can
    fix such a file, so its findings are never "third-party residual risk"."""
    return path in context.parsed_workflows or path.startswith(('action_./', 'action_../'))


def _same_rule_same_place(context: ScanContext, finding: Dict) -> Optional[Dict]:
    """An already-recorded finding for the same ActChain rule at the same
    path and line, or None. Only ActChain's own rule ids are matched (other
    tools' ids are not ours to merge), and only findings with a real position:
    two findings without one are not known to be the same thing."""
    rule_id = finding.get('rule_id')
    if not isinstance(rule_id, str) or not rule_id.startswith(ACTCHAIN_RULE_PREFIX):
        return None
    place = _place(finding)
    if place is None:
        return None
    for existing in context.findings:
        if existing.get('rule_id') == rule_id and _place(existing) == place:
            return existing
    return None


class GraphChecksStage(Stage):
    """Run ActChain's own supply-chain checks over the resolved action graph.

    Checks query GitHub metadata about the actions in the chain (advisories,
    commit provenance, repository state). Like a scanner, anything a check
    cannot determine is a coverage error, so the policy gate fails closed.
    """

    name = 'scan:graph-checks'
    critical = False

    def enabled(self, context: ScanContext) -> bool:
        return bool(context.config.get('graph_checks', True))

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        from ..checks import ActionGraph, GraphApi, default_checks
        from ..constants import GRAPH_CHECKS_SCANNER_NAME

        from ..constants import GRAPH_CHECKS_MAX_API_CALLS

        graph = ActionGraph.from_context(context)
        # A resolved remote action the graph could not represent is an action
        # no check looked at.
        for ref in graph.unrepresented:
            context.add_error(self.name, str(ref)[:200], 'action could not be included in the graph checks')
        budget = context.config.get('graph_checks_budget') or GRAPH_CHECKS_MAX_API_CALLS
        api = GraphApi(context.github_client.github, max_calls=int(budget))
        checks = default_checks()
        ran: List[str] = []
        context.graph_checks = {'expected': [check.name for check in checks], 'ran': ran,
                                'api_calls': 0}

        for index, check in enumerate(checks, 1):
            emit(ItemProgress(stage=self.name, label=check.name, done=index, total=len(checks)))
            try:
                result = check.run(graph, api)
            except Exception as e:  # noqa: BLE001 - one failing check must not stop the others
                context.add_error(self.name, check.name, str(e) or type(e).__name__)
                continue
            ran.append(check.name)
            for item, message in result.errors:
                context.add_error(self.name, f"{check.name}: {item}", message)
            for finding in result.findings:
                finding['source_scanner'] = GRAPH_CHECKS_SCANNER_NAME
                context.add_finding(finding)

        context.graph_checks['api_calls'] = api.calls


class AITriageStage(Stage):
    """Optional: AI agent that validates/prioritizes the tool findings.

    Verdicts are advisory annotations only — they never remove findings and
    never influence the policy gate (see GateResult). AI failures are
    recorded in ai_summary, not as coverage errors.
    """

    name = 'ai-triage'

    def enabled(self, context: ScanContext) -> bool:
        return bool(context.config.get('ai'))

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        from ..ai import AIAnalysisError, AIClient, triage_findings

        model = context.config.get('ai_model')
        if context.ai_client is None:
            try:
                context.ai_client = AIClient(model)
            except AIAnalysisError as e:
                context.ai_summary['enabled'] = False
                context.ai_summary['error'] = str(e)
                emit(Notice(stage=self.name, level='warning',
                            title='AI analysis unavailable', body=str(e)))
                return
            # Privacy disclosure (R12): say exactly what leaves the machine,
            # using the audit's own selection so the two cannot drift.
            from ..ai import count_auditable_actions
            audited = count_auditable_actions(context.actions)
            emit(Notice(
                stage=self.name, level='info', title='AI analysis enabled',
                body=(f"Sending the tool findings and up to {audited} action "
                      f"definition(s) from the scanned repository to the "
                      f"Anthropic API (model {model}).")))
            context.ai_summary['enabled'] = True
            context.ai_summary['model'] = model

        try:
            summary = triage_findings(
                context.ai_client, context.findings,
                on_progress=lambda msg: emit(ItemProgress(stage=self.name, label=msg, done=0)))
            context.ai_summary['triage'] = summary
            problem = triage_problem(summary)
            if problem:
                emit(Notice(stage=self.name, level='warning',
                            title='AI triage incomplete', body=problem))
        except AIAnalysisError as e:
            context.ai_summary['triage'] = {'enabled': False, 'error': str(e)}
            emit(Notice(stage=self.name, level='warning',
                        title='AI triage unavailable', body=str(e)))
        context.ai_summary['calls'] = getattr(context.ai_client, 'calls_made', 0)


class AIAuditStage(Stage):
    """Optional: AI agent that inspects the action chain content itself for
    malicious behavior. May only ADD findings (never removes or downgrades)."""

    name = 'ai-audit'

    def enabled(self, context: ScanContext) -> bool:
        return bool(context.config.get('ai')) and context.ai_client is not None

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        from ..ai import AIAnalysisError, audit_actions

        try:
            findings, coverage = audit_actions(
                context.ai_client, context.actions, context.action_depths,
                on_progress=lambda msg: emit(ItemProgress(stage=self.name, label=msg, done=0)))
        except AIAnalysisError as e:
            context.ai_summary['audit_coverage'] = {'enabled': False, 'error': str(e)}
            emit(Notice(stage=self.name, level='warning',
                        title='AI audit unavailable', body=str(e)))
            return

        for finding in findings:
            context.add_finding(finding)
        context.ai_summary['audit_coverage'] = coverage
        context.ai_summary['calls'] = getattr(context.ai_client, 'calls_made', 0)

        problem = audit_problem(coverage)
        if problem:
            emit(Notice(stage=self.name, level='warning',
                        title='AI audit incomplete', body=problem))

        malicious = [f for f in findings if f.get('malicious')]
        if malicious:
            emit(Notice(stage=self.name, level='error',
                        title=f'AI audit flagged {len(malicious)} potentially malicious action(s)',
                        body='; '.join(f.get('action_ref', '?') for f in malicious[:10])))


class PolicyGateStage(Stage):
    """Evaluate the pinning policy gate and compute the pin plan.

    Runs before ReportStage so every report format carries the verdict.
    Monotonic: raw tool findings and AI-audit findings count; AI triage
    verdicts never exempt anything. Fail-closed: any coverage gap fails it.
    """

    name = 'policy-gate'

    def enabled(self, context: ScanContext) -> bool:
        return bool(context.config.get('create_pr'))

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        threshold = context.config.get('pr_gate_severity', 'high')
        threshold_known = isinstance(threshold, str) and threshold in _GATE_SEVERITIES
        gate = GateResult(evaluated=True, threshold=threshold if threshold_known
                          else _one_line(threshold)[:40])
        # A threshold this version does not know is never read as a lenient
        # one: the gate blocks, and findings are judged at the strictest level.
        threshold_level = SEVERITY_LEVELS[threshold] if threshold_known else 1
        if not threshold_known:
            gate.reasons.append(
                f"unknown --pr-gate-severity value '{gate.threshold}' "
                f"(expected one of: {', '.join(_GATE_SEVERITIES)})")

        # Fail-closed coverage checks.
        coverage_errors = [e for e in context.errors if _is_coverage_error(e.stage)]
        if coverage_errors:
            shown = '; '.join(
                f"{str(e.stage).split(':', 1)[-1]} on {_one_line(e.item)[:80]}: "
                f"{_one_line(e.message)[:140]}"
                for e in coverage_errors[:3])
            more = f" (+{len(coverage_errors) - 3} more)" if len(coverage_errors) > 3 else ''
            gate.reasons.append(
                f"{len(coverage_errors)} scan error(s) recorded — coverage incomplete: {shown}{more}")
        if context.skipped_workflows:
            gate.reasons.append(
                f"{len(context.skipped_workflows)} workflow(s) could not be fetched or parsed")
        unaccounted = _unaccounted_workflows(context)
        if unaccounted:
            gate.reasons.append(
                f"{len(unaccounted)} workflow(s) were neither scanned nor recorded as skipped")
        if context.discovery_truncated:
            gate.reasons.append("dependency discovery hit the action limit — chain not fully scanned")
        node_counts = _node_status_counts(context)
        unresolved = sum(node_counts.get(status, 0) for status in ('unresolved', 'error', 'limit'))
        if unresolved:
            gate.reasons.append(f"{unresolved} action reference(s) could not be resolved/scanned")
        depth_cut = node_counts.get('max_depth', 0)
        if depth_cut:
            gate.reasons.append(
                f"{depth_cut} action reference(s) beyond --max-depth were not scanned — "
                "raise --max-depth to cover the full chain"
            )
        reusable = node_counts.get('reusable_workflow', 0)
        if reusable:
            gate.reasons.append(
                f"{reusable} reusable workflow reference(s) (job-level 'uses:') are not "
                "scanned by ActChain — their content and the actions they call were not checked")
        unrecognised = node_counts.get(_UNRECOGNISED_STATUS, 0)
        if unrecognised:
            gate.reasons.append(
                f"{unrecognised} action reference(s) have a status this version does not "
                "recognise — treated as not scanned")
        if not context.scanners:
            gate.reasons.append("no scanners ran")
        elif not any(getattr(s, 'scanner_name', None) == ZIZMOR_SCANNER_NAME for s in context.scanners):
            # The built-in rules and graph checks do not look for workflow
            # misconfiguration (injection, dangerous triggers, permissions).
            gate.reasons.append(
                "the zizmor scanner did not run — the pinning gate requires it "
                "(install zizmor and use --scanner all or --scanner zizmor)")

        # The graph checks are part of what the gate vouches for.
        # Every default check must be in the list of completed ones.
        graph = _graph_checks_state(context)
        if not graph['readable']:
            gate.reasons.append("graph checks did not run (advisories, commit provenance)")
        elif graph['missing']:
            gate.reasons.append(
                "graph check(s) did not complete: " + ', '.join(str(n) for n in graph['missing'][:6]))

        # When the user opted into AI, the audit becomes part of the expected
        # coverage: a failed/partial audit fails the gate (triage stays
        # advisory either way).
        if context.config.get('ai'):
            gate.reasons.extend(self._ai_coverage_gaps(context))

        gate.honor_ignores = bool(context.config.get('honor_ignores'))

        # The pin plan comes first: a "fixed by pinning" exemption is only
        # granted to references this PR really rewrites. It is computed
        # regardless of the verdict (reports and --dry-run show what WOULD
        # be pinned).
        from ..pinning import build_pin_plan

        scanned_workflows = [w for w in context.workflows if w['path'] in context.parsed_workflows]
        context.pin_plan = build_pin_plan(scanned_workflows, context.workflow_step_refs,
                                          context.actions)
        # One plan entry fixes one reference. A line can be the place of
        # several findings (two references on it, or tools that disagree on
        # line numbers), so entries are counted, not just looked up.
        entries_at = Counter((entry.workflow_path, entry.line_number)
                             for entry in context.pin_plan.entries)
        exempted: Counter = Counter()

        # Finding checks (monotonic — ai_triage verdicts deliberately ignored).
        strict_transitive = bool(context.config.get('strict_transitive'))
        severity_blocking = 0
        residual_blocking = 0
        unverified_blocking = 0
        unknown_severity_blocking = 0
        unpinned_blocking: List[str] = []
        for finding in context.findings:
            rule_id = finding.get('rule_id')
            if not isinstance(rule_id, str):
                rule_id = None  # an unhashable or odd id matches no rule set
            residual = False
            if rule_id in PIN_REMEDIATED_RULE_IDS:
                # Whose file it is is decided from the path alone; the line
                # only decides whether the plan fixes it.
                path = _finding_path(finding)
                place = _place(finding)
                if path is not None and not _is_own_file(context, path):
                    # Inside a third-party action: the PR cannot change it.
                    residual = True
                else:
                    # One exemption per plan entry, per rule and scanner (two
                    # scanners may each report the one reference an entry fixes).
                    key = (place, rule_id, str(finding.get('source_scanner')))
                    if place is not None and exempted[key] < entries_at[place]:
                        # The pin plan rewrites this reference.
                        exempted[key] += 1
                        gate.excluded_findings += 1
                        continue
                    if place is None:
                        # In the repository's own file (or nowhere known) and
                        # without a usable line: it cannot be matched to the
                        # plan, so it is not known to be fixed.
                        gate.blocking_findings.append(finding)
                        unpinned_blocking.append(self._unpinned_place(context, path, None))
                        continue
                    # Otherwise it sits in one of the repository's own files
                    # but the plan leaves it alone (a reusable workflow, a
                    # reference that could not be resolved, a YAML shape the
                    # planner does not rewrite, a second reference on a
                    # rewritten line, ...): it stays an ordinary finding and
                    # blocks by its severity.
                    level = _gate_severity_level(finding)
                    if finding.get('malicious') or level is None or level >= threshold_level:
                        gate.blocking_findings.append(finding)
                        unpinned_blocking.append(self._unpinned_place(context, path, place[1]))
                    continue
            elif rule_id in TRANSITIVE_RESIDUAL_RULE_IDS:
                residual = True

            if rule_id in GATE_COVERAGE_GAP_RULE_IDS:
                gate.blocking_findings.append(finding)
                unverified_blocking += 1
                continue

            if residual:
                gate.residual_findings += 1
                if finding.get('malicious'):
                    gate.blocking_findings.append(finding)
                    severity_blocking += 1
                elif strict_transitive:
                    gate.blocking_findings.append(finding)
                    residual_blocking += 1
                continue

            severity_level = _gate_severity_level(finding)
            if severity_level is None and not finding.get('malicious'):
                # A severity this version cannot read is not a low one.
                gate.blocking_findings.append(finding)
                unknown_severity_blocking += 1
            elif finding.get('malicious') or severity_level >= threshold_level:
                gate.blocking_findings.append(finding)
                severity_blocking += 1

        if gate.blocking_findings:
            malicious_count = sum(1 for f in gate.blocking_findings if f.get('malicious'))
            if malicious_count:
                gate.reasons.append(f"{malicious_count} finding(s) flagged as malicious")
            if severity_blocking:
                gate.reasons.append(
                    f"{severity_blocking} blocking finding(s) at or above "
                    f"severity '{gate.threshold}'"
                )
            if unpinned_blocking:
                shown = '; '.join(unpinned_blocking[:5])
                more = f" (+{len(unpinned_blocking) - 5} more)" if len(unpinned_blocking) > 5 else ''
                gate.reasons.append(
                    f"{len(unpinned_blocking)} unpinned reference(s) in the repository's own "
                    f"files that this pull request does not pin — pin them by hand or rewrite "
                    f"the step as a plain 'uses: owner/repo@ref' line: {shown}{more}")
            if unknown_severity_blocking:
                gate.reasons.append(
                    f"{unknown_severity_blocking} finding(s) with a missing or unrecognised "
                    f"severity")
            if unverified_blocking:
                gate.reasons.append(
                    f"{unverified_blocking} finding(s) report something that could not be "
                    f"verified (a pinned commit's repository, or an action's version against "
                    f"published advisories)"
                )
            if residual_blocking:
                gate.reasons.append(
                    f"{residual_blocking} finding(s) about mutable references inside third-party "
                    f"actions that pinning cannot fix (--strict-transitive)"
                )

        # One reason is one line in every report, whatever an error message
        # or a path taken from the scanned repository contains.
        gate.reasons = [_one_line(reason) for reason in gate.reasons]
        gate.passed = not gate.reasons
        context.gate = gate

        verdict = 'PASSED' if gate.passed else 'BLOCKED'
        emit(Notice(stage=self.name, level='info' if gate.passed else 'warning',
                    title=f'Pinning policy gate: {verdict}',
                    body='; '.join(gate.reasons) if gate.reasons else
                    f"no blocking findings at or above '{gate.threshold}'"))

    @staticmethod
    def _unpinned_place(context: ScanContext, path: Optional[str], line: Optional[int]) -> str:
        """'file:line (why the plan skipped it)' for an unpinned reference
        in the repository's own files that the pin plan does not fix."""
        where = _one_line(path)[:120] if path else 'unknown file'
        if line is None:
            return f"{where} (line unknown)"
        reasons = [skip.reason for skip in (context.pin_plan.skipped if context.pin_plan else [])
                   if skip.workflow_path == path and skip.line_number == line]
        why = f" ({_one_line(reasons[0])[:80]})" if reasons else ''
        return f"{where}:{line}{why}"

    @staticmethod
    def _ai_coverage_gaps(context: ScanContext) -> List[str]:
        """Gate reasons for incomplete AI-audit coverage (only when --ai)."""
        reasons: List[str] = []
        summary = context.ai_summary or {}
        coverage = summary.get('audit_coverage') or {}

        if summary.get('error') or not summary.get('enabled'):
            reasons.append("AI analysis was requested but unavailable")
        elif coverage.get('error') or not coverage.get('enabled'):
            reasons.append("AI audit was requested but did not run")
        elif coverage.get('failed_batches'):
            reasons.append(f"AI audit incomplete: {audit_problem(coverage)}")
        else:
            recorded = coverage.get('statuses')
            recorded = recorded if isinstance(recorded, dict) else {}
            statuses = list(recorded.values())
            if any(status in ('failed', 'not_audited') for status in statuses):
                reasons.append("AI audit incomplete: some actions were not analyzed")
            # Which actions fall outside the audit is influenced by the
            # scanned content itself (a long dependency list pushes an action
            # past the cap; a large file is only sent head and tail), so an
            # audit that skipped or truncated anything is not full coverage.
            capped = sum(1 for status in statuses if status == 'skipped_cap')
            truncated = sum(1 for status in statuses if status == 'truncated')
            if capped:
                reasons.append(f"AI audit incomplete: {capped} action(s) were beyond the audit cap")
            if truncated:
                reasons.append(
                    f"AI audit incomplete: {truncated} action definition(s) were too large to be "
                    f"sent in full")
            # Only 'audited' means an action was analyzed in full. Every
            # scanned action needs a status, and a status word this version
            # does not know is not read as success.
            unrecognised = sum(1 for status in statuses if status not in _AI_AUDIT_STATUSES)
            if unrecognised:
                reasons.append(
                    f"AI audit incomplete: {unrecognised} action(s) have an audit status this "
                    f"version does not recognise")
            without_status = sum(1 for ref in context.actions if ref not in recorded)
            if without_status:
                reasons.append(
                    f"AI audit incomplete: {without_status} scanned action(s) have no audit result")

        if any(e.stage in ('ai-audit', 'ai-triage') for e in context.errors):
            reasons.append("AI stage recorded an unexpected error")
        return reasons

    @staticmethod
    def _count_nodes(context: ScanContext, statuses: Set[str]) -> int:
        count = 0
        stack = [n for roots in context.action_nodes.values() for n in roots]
        while stack:
            node = stack.pop()
            if node.status in statuses:
                count += 1
            stack.extend(node.children)
        return count


class ReportStage(Stage):
    """Generate consolidated JSON, HTML, optional PDF, trees and graph."""

    name = 'report'

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        self._attach_findings_counts(context)

        dependencies = [
            {
                'name': ref,
                'type': context.actions.get(ref, {}).get('type', 'unknown'),
                'depth': depth,
                'findings_count': self._finding_counts(context).get(ref, 0),
            }
            for ref, depth in sorted(context.action_depths.items())
        ]

        primary = context.workflows[0] if context.workflows else {}
        gate_dict = None
        if context.gate:
            gate_dict = {
                'evaluated': context.gate.evaluated,
                'passed': context.gate.passed,
                'threshold': context.gate.threshold,
                'reasons': context.gate.reasons,
                'blocking_findings_count': len(context.gate.blocking_findings),
                'excluded_findings': context.gate.excluded_findings,
                'residual_findings': context.gate.residual_findings,
                'honor_ignores': context.gate.honor_ignores,
            }
            if context.pin_plan:
                plan = context.pin_plan
                gate_dict['pin_plan'] = {
                    'files_changed': len(plan.new_contents),
                    'entries': [
                        {
                            'workflow': e.workflow_path,
                            'line': e.line_number,
                            'action': e.action_base,
                            'old_ref': e.old_ref,
                            'new_sha': e.new_sha,
                        }
                        for e in plan.entries[:100]
                    ],
                    'entries_total': len(plan.entries),
                    'skipped': [
                        {'workflow': s.workflow_path, 'line': s.line_number, 'reason': s.reason}
                        for s in plan.skipped[:50]
                    ],
                    'skipped_total': len(plan.skipped),
                }

        consolidated = context.report_manager.generate_consolidated_report(
            findings=context.findings,
            dependencies=dependencies,
            action_count_by_depth=context.action_count_by_depth(),
            workflow={'name': primary.get('name', 'unknown'), 'path': primary.get('path', 'unknown')},
            gate=gate_dict,
            ai=context.ai_summary or None,
            coverage=coverage_summary(context),
        )
        context.report_paths['consolidated'] = consolidated
        emit(ItemProgress(stage=self.name, label='consolidated report', done=1, total=None))

        if consolidated:
            from ..reports import convert_json_to_html
            try:
                context.report_paths['html'] = convert_json_to_html(consolidated)
            except Exception as e:  # noqa: BLE001
                logger.error(f"Failed to convert JSON to HTML: {e}")
                context.report_paths['html'] = None

            if context.config.get('pdf'):
                from ..reports.pdf_converter import convert_json_to_pdf
                try:
                    context.report_paths['pdf'] = convert_json_to_pdf(consolidated)
                except Exception as e:  # noqa: BLE001
                    logger.error(f"Failed to convert JSON to PDF: {e}")
                    context.report_paths['pdf'] = None
                if not context.report_paths['pdf']:
                    emit(Notice(
                        stage=self.name, level='warning', title='PDF report not generated',
                        body='PDF generation failed — if fpdf2 is missing, install it with: '
                             'pip install "actchain[pdf]"'))

        # Plain-text dependency trees (one file per workflow).
        for path, roots in context.action_nodes.items():
            workflow_name = next((w['name'] for w in context.workflows if w['path'] == path), path)
            text = self._render_tree_text(workflow_name, roots)
            base = workflow_name.replace('.yml', '').replace('.yaml', '')
            context.report_manager.save_workflow_tree(text, f"workflow_tree_{base}")

        if context.config.get('dependency_graph'):
            graph = context.report_manager.generate_dependency_graph(
                set(context.action_depths.keys()), context.action_count_by_depth())
            context.report_paths['graph'] = graph

        # Preview of the pin diff — written whenever a plan was computed, so
        # the exact proposed change is always on disk alongside the reports.
        if context.pin_plan is not None:
            preview_path = context.report_manager.scan_dir / 'pinning_preview.diff'
            FileUtils.safe_write_file(context.pin_plan.diff_text or '(no pinnable refs)\n',
                                      preview_path)
            context.report_paths['pin_preview'] = str(preview_path)

    _counts_cache_key = '_finding_counts_cache'

    def _finding_counts(self, context: ScanContext) -> Dict[str, int]:
        cached = getattr(context, self._counts_cache_key, None)
        if cached is not None:
            return cached
        counts: Counter = Counter()
        for finding in context.findings:
            path = finding.get('location', {}).get('path', '')
            if path.startswith('action_'):
                counts[path[len('action_'):]] += 1
            ref = finding.get('action_ref')
            if ref and not path.startswith('action_'):
                counts[ref] += 1
        setattr(context, self._counts_cache_key, dict(counts))
        return getattr(context, self._counts_cache_key)

    def _attach_findings_counts(self, context: ScanContext) -> None:
        counts = self._finding_counts(context)
        stack = [n for roots in context.action_nodes.values() for n in roots]
        while stack:
            node = stack.pop()
            if node.status == 'resolved':
                node.findings_count = counts.get(node.ref, 0)
            stack.extend(node.children)

    @staticmethod
    def _render_tree_text(workflow_name: str, roots: List[ActionNode]) -> str:
        lines = [f"Workflow: {workflow_name}"]

        def walk(node: ActionNode, indent: int) -> None:
            marker = {
                'resolved': f"[{node.findings_count} issue(s)]" if node.findings_count else "[ok]",
                'unresolved': "[not resolved]",
                'already_processed': "[already processed]",
                'max_depth': "[max depth reached]",
                'limit': "[action limit reached]",
                'docker': "[docker]",
                'error': "[error]",
                'reusable_workflow': "[reusable workflow - not scanned]",
            }.get(node.status, f"[{node.status}]")
            note = f" - {str(node.note)[:200]}" if node.note and node.status != 'resolved' else ""
            lines.append(f"{'  ' * indent}- {node.ref} (depth {node.depth}) {marker}{note}")
            for child in node.children:
                walk(child, indent + 1)

        for root in roots:
            walk(root, 1)
        return '\n'.join(lines) + '\n'


class PinningPRStage(Stage):
    """Open the pinning PR when the gate passed (and not a dry run).

    Runs after ReportStage so a PR failure can never lose the reports; the
    PR URL is patched into the consolidated JSON afterwards.
    """

    name = 'pinning-pr'

    def enabled(self, context: ScanContext) -> bool:
        return bool(context.config.get('create_pr')) and not context.config.get('dry_run')

    def run(self, context: ScanContext, emit: EventCallback) -> None:
        gate = context.gate
        plan = context.pin_plan

        if not gate or not gate.evaluated:
            emit(Notice(stage=self.name, level='warning', title='Pinning PR not opened',
                        body='Policy gate was not evaluated.'))
            return
        if not gate.passed:
            emit(Notice(stage=self.name, level='warning', title='Pinning PR not opened',
                        body='Policy gate blocked it: ' + '; '.join(gate.reasons)))
            return
        if not plan or not plan.entries:
            emit(Notice(stage=self.name, level='info', title='Pinning PR not opened',
                        body='Nothing to pin — all scanned actions are already SHA-pinned.'))
            return

        confirm = context.config.get('confirm_callback')
        if confirm is not None and not confirm(plan):
            emit(Notice(stage=self.name, level='info', title='Pinning PR not opened',
                        body='Declined at the confirmation prompt.'))
            return

        from ..pinning import PinningPRError, create_pinning_pr, render_pr_body

        stats = self._stats_from_findings(context)
        body = render_pr_body(
            plan, gate, stats, context.config.get('repo', ''),
            [s.scanner_name for s in context.scanners],
            bool(context.ai_summary.get('enabled')),
        )

        try:
            url = create_pinning_pr(
                context.github_client, plan,
                title='security: pin GitHub Actions to commit SHAs', body=body)
        except PinningPRError as e:
            context.add_error(self.name, '<pr>', str(e))
            emit(Notice(stage=self.name, level='error', title='Pinning PR failed', body=str(e)))
            return

        context.pr_url = url
        emit(Notice(stage=self.name, level='info', title='Pinning PR opened', body=url))
        self._patch_consolidated(context, url)

    @staticmethod
    def _stats_from_findings(context: ScanContext) -> Dict:
        counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'total': 0}
        for finding in context.findings:
            severity = str(finding.get('severity', 'low')).lower()
            if severity not in counts:
                severity = 'low'
            counts[severity] += 1
            counts['total'] += 1
        return {'severity_counts': counts}

    @staticmethod
    def _patch_consolidated(context: ScanContext, url: str) -> None:
        path = context.report_paths.get('consolidated')
        if not path:
            return
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
            data['pr_url'] = url
            FileUtils.safe_write_file(json.dumps(data, indent=2), path)
        except Exception as e:  # noqa: BLE001
            logger.warning(f"Could not record PR URL in consolidated report: {e}")
