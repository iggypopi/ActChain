# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
OpenGrep/Semgrep scanner implementation for ActChain.

Rule sources
------------
One engine invocation per scanned file, with one ``--config`` per source:

* the bundled ActChain rule pack (always; no network);
* every user-supplied rule file or directory (``extra_rules``);
* the Semgrep registry ruleset ``p/github-actions`` - only when
  ``use_registry`` is set, because the engine downloads it from semgrep.dev
  on every scan.

Without ``use_registry`` a scan makes no network request: usage metrics and
the version check (which real Semgrep performs against semgrep.dev even for
purely local rules) are both switched off.

Failure semantics
-----------------
Fail closed. A run that exits abnormally, prints something that is not the
expected JSON or more than the output limit, reports an entry in ``errors``
(whatever its level: a "warn" there is a rule that timed out or a file that
only partly parsed), lists a skipped rule, does not list the file as
scanned, or contains a result that cannot be read, produces an error on the
report. Findings that could be read are still reported next to the error, so
a file crafted to break one rule cannot hide what another rule found.

Registry rules are best-effort, and a registry rule that was not applied is
an error like any other. A registry rule may hand a piece of the file (a
``run:`` script) to a second parser through ``metavariable-pattern``; when
that parser stumbles, the engine reports a "warn" naming that rule and that
snippet, and the rule may have missed a match there. Whether that happens is
decided by the scanned file: a GitHub expression such as ``${{ matrix.os }}``
is not shell syntax (so it happens in many ordinary workflows), and the
author of a workflow or third-party ``action.yml`` can write text that makes
it happen on purpose, in front of a payload. The file therefore counts as
not fully analysed. Such an entry (and a registry rule the engine lists as
skipped) only gets its own wording: the error names the registry rule and
the line, says that the file's content prevented the rule from being
applied, and that rules from ``--opengrep-registry`` are best-effort. It is
recognised only when the registry was requested, the entry has exactly that
shape, and the rule it names comes neither from the bundled pack nor from a
user rule path; everything else is quoted as the engine reported it.

Limits
------
A file that is empty, or larger than :data:`MAX_INPUT_BYTES`, is an error
and never reaches the engine. There is no cap per rule: every match is
reported, one finding per rule and line, up to :data:`MAX_FINDINGS` results
per file; beyond that the first ones are kept and the file is an error.

Text shown to the user
----------------------
The engine fills a rule's ``message`` with text matched in the scanned file.
Only the bundled pack's messages are shown as the engine prints them (its
rules have nothing to fill in). For a user rule the message is read from the
rule file itself; for any other rule the description only names the rule.
"""

import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import weakref
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple

import yaml

from .base import BaseScanner, ScannerError
from .zizmor import display_ref, run_bounded
from ..constants import ACTCHAIN_RULE_PREFIX, SCANNER_TIMEOUT, SEVERITY_LEVELS
from ..rules import bundled_rules_dir
from ..utils.security_utils import SecurityUtils, UnusableContent
from ..utils.system_utils import (
    POLICY_BLOCK_HINT, PROBE_BLOCKED, PROBE_OK, SystemUtils
)

logger = logging.getLogger('actchain.scanners.opengrep')

#: Registry ruleset added by ``use_registry`` (downloaded from semgrep.dev).
REGISTRY_RULESET = 'p/github-actions'
#: Largest input handed to the engine, in UTF-8 bytes. Anything larger is
#: reported as an error, never as clean.
MAX_INPUT_BYTES = 1_000_000
#: Results read per file. More than this is reported as an error too.
MAX_FINDINGS = 1000

_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
_MAX_STDERR_BYTES = 64 * 1024
_MAX_RULE_FILES = 200
_MAX_RULE_FILE_BYTES = 256 * 1024
_MAX_EXTRA_RULES = 50
_MAX_LINE = 10_000_000
_MAX_RULE_ID = 200
_MAX_TITLE = 200
_MAX_TEXT = 2000
_MAX_REFERENCES = 10
_MAX_REFERENCE_LENGTH = 500
_MAX_ERRORS_QUOTED = 3
_MAX_ERROR_TEXT = 300
_MAX_RULE_TREE_ENTRIES = 5000
_MAX_NOTED_RULES = 5
_MAX_NOTED_LINES = 10

_SEVERITIES = ('critical', 'high', 'medium', 'low')
_CONFIDENCES = ('high', 'medium', 'low')
# Semgrep's classic scale (ERROR/WARNING/INFO) and the newer one.
_ENGINE_SEVERITY = {
    'ERROR': 'high', 'WARNING': 'medium', 'INFO': 'low',
    'CRITICAL': 'critical', 'HIGH': 'high', 'MEDIUM': 'medium', 'LOW': 'low',
}
# Severity of a result whose rule severity is missing or not one of the
# above. It must not slip under a severity threshold, and the policy gate's
# default threshold is "high".
_UNKNOWN_SEVERITY = 'high'
# The engine's warning that one rule's metavariable-pattern could not parse
# one extracted snippet. Anchored at the start and ending before the first
# backquote: everything after that quotes the scanned file, and a file whose
# own text imitates this sentence must not be able to produce a match. (The
# warning about the file itself has the backquote right after the header.)
_SNIPPET_WARNING = re.compile(
    r"Syntax error at line [^\n`]{0,1000}:(\d{1,8}):\n"
    r" When parsing a snippet as [A-Za-z0-9+#_. -]{1,40} for metavariable-pattern in rule "
    r"'([A-Za-z0-9._-]{1,300})', `"
)
# Metadata keys read from a rule. The first name is the one the bundled pack
# uses; the others are tolerated spellings in user and registry rules.
_SEVERITY_KEYS = ('actchain-severity', 'actchain_severity')
_TITLE_KEYS = ('title', 'shortDescription', 'short_description')
_RECOMMENDATION_KEYS = ('recommendation', 'remediation')
# Prefix given to a rule id that claims ActChain's reserved namespace without
# coming from the bundled pack.
_FOREIGN_PREFIX = 'x-'


class _Unreadable(Exception):
    """One engine result could not be turned into a finding."""


class _UserSource(NamedTuple):
    """The rules the engine loads from one directory of user rule files.

    Attributes:
        prefix: How the engine spells the directory at the start of the ids
            of its rules ("C.Users.me.rules").
        label: Short name for the directory, unique among the user sources.
        messages: Rule id as written in the rule file -> its message, or
            None when two rules with that id have different messages.
    """

    prefix: str
    label: str
    messages: Dict[str, Optional[str]]


class _RuleName(NamedTuple):
    """How one engine rule id is shown."""

    rule_id: str
    bundled: bool


class OpenGrepScanner(BaseScanner):
    """Scanner implementation using OpenGrep (or Semgrep) for GitHub Actions security scanning.

    Attributes:
        use_registry: Whether the semgrep.dev registry ruleset is used, i.e.
            whether scans contact a host other than the GitHub API.
        rule_sources: Human-readable description of every rule source, in
            the order they are passed to the engine.
        extra_rules: Absolute paths of the user-supplied rule files and
            directories.
    """

    def __init__(self, min_severity: str = "low", extra_rules=None, use_registry: bool = False):
        """
        Initialize the OpenGrep scanner.

        Args:
            min_severity: Minimum severity level to report.
            extra_rules: Additional rule files/directories supplied by the user.
            use_registry: Also run the semgrep.dev registry ruleset (opt-in:
                the engine downloads it at scan time).

        Raises:
            ScannerError: If no engine is installed, the bundled rule pack is
                missing or empty, or a path in ``extra_rules`` does not exist.
        """
        super().__init__(min_severity)
        self.scanner_name = "OpenGrep Scanner"
        self.use_registry = bool(use_registry)
        self._opengrep_path = self._ensure_opengrep_available()
        self.extra_rules = self._validate_extra_rules(extra_rules)
        self._user_sources = self._index_user_rules(self.extra_rules)
        self._bundled_marker = secrets.token_hex(16)
        self._bundled_config, bundled_count = self._stage_bundled_rules(self._bundled_marker)
        self._scrub_rule_id = _path_scrubber([])
        # Set once the registry ruleset could not be downloaded: the engine
        # retries for well over a minute before giving up, and would do so
        # again for every remaining file.
        self._registry_failure: Optional[str] = None

        self.rule_sources: List[str] = [
            f"ActChain bundled rule pack ({bundled_count} rule file{'s' if bundled_count != 1 else ''}, "
            f"shipped with ActChain, no network access)"
        ]
        self.rule_sources.extend(f"user-supplied rules: {path}" for path in self.extra_rules)
        if self.use_registry:
            self.rule_sources.append(
                f"Semgrep registry ruleset {REGISTRY_RULESET} "
                f"(downloaded from semgrep.dev by the engine on every file scan)"
            )

    @staticmethod
    def _ensure_opengrep_available() -> str:
        """
        Locate the opengrep executable, falling back to a compatible semgrep
        installation (OpenGrep is a fork with a compatible CLI, and
        ``actchain setup --install-all`` installs semgrep).

        Returns:
            Absolute path to the opengrep (or semgrep) executable

        Raises:
            ScannerError: If neither tool is available
        """
        blocked = None
        failed = None
        for tool in ("opengrep", "semgrep"):
            probe = SystemUtils.probe_command(tool)
            if probe['status'] == PROBE_OK:
                logger.info(f"Found {tool} at {probe['path']}")
                return probe['path']
            if probe['status'] == PROBE_BLOCKED:
                # Keep the first (preferred) blocked tool for the error text.
                blocked = blocked or (tool, probe)
                logger.warning(f"{tool} is installed but blocked by an OS policy: {probe['detail']}")
            elif probe['detail']:
                failed = failed or (tool, probe)
                logger.warning(f"Error checking {tool}: {probe['detail']}")

        if blocked:
            tool, probe = blocked
            raise ScannerError(
                f"{tool} is installed at {probe['path']} but your OS blocked "
                f"it from running ({probe['detail']}). {POLICY_BLOCK_HINT}"
            )

        if failed:
            tool, probe = failed
            raise ScannerError(
                f"{tool} was found at {probe['path']} but failed to run "
                f"({probe['detail']}). Try reinstalling it."
            )

        raise ScannerError(
            "OpenGrep (or semgrep) is not installed: 'pip install semgrep', or download "
            "OpenGrep from https://github.com/opengrep/opengrep/releases "
            "(see 'actchain setup')."
        )

    @staticmethod
    def _validate_extra_rules(extra_rules: Optional[Sequence[Any]]) -> List[str]:
        """
        Resolve the user-supplied rule paths.

        Paths are made absolute so the engine can never read one as a
        registry name ("p/..."), a URL or a command-line option.

        Returns:
            Absolute paths, in the order given.

        Raises:
            ScannerError: If there are too many paths or one does not exist.
        """
        if isinstance(extra_rules, (str, bytes, os.PathLike)):
            extra_rules = [extra_rules]
        paths = list(extra_rules or ())
        if len(paths) > _MAX_EXTRA_RULES:
            raise ScannerError(f"Too many extra rule paths ({len(paths)}; the limit is {_MAX_EXTRA_RULES}).")

        resolved: List[str] = []
        for raw in paths:
            if not isinstance(raw, (str, os.PathLike)) or not str(raw).strip():
                raise ScannerError(f"Invalid extra rule path: {_clean(repr(raw), 200)}")
            path = Path(os.path.abspath(str(raw)))
            if not (path.is_file() or path.is_dir()):
                raise ScannerError(f"Extra rule path does not exist: {_clean(str(raw), 300)}")
            resolved.append(str(path))
        return resolved

    @staticmethod
    def _index_user_rules(paths: Sequence[str]) -> List[_UserSource]:
        """
        Read the user rule files for what the engine does not report: each
        rule's message as its author wrote it (the engine prints it only
        with matched text filled in), and which directory a rule id belongs
        to.

        Best effort and bounded. A file that is too large, unreadable or not
        a rule file is skipped (the engine, not this index, decides whether
        a rule file is valid); the rules in it are then described without
        their message.

        Returns:
            One source per directory, longest ``prefix`` first.
        """
        by_directory: Dict[str, Dict[str, Optional[str]]] = {}
        budget = {'files': _MAX_RULE_FILES, 'entries': _MAX_RULE_TREE_ENTRIES}
        for raw in paths:
            path = Path(raw)
            # The engine names a rule after the directory its file is in,
            # never after the file.
            directory, files = (path, _rule_files_below(path, budget)) if path.is_dir() else (path.parent, [path])
            messages = by_directory.setdefault(str(directory), {})
            for rule_file in files:
                for rule_id, message in _messages_in_rule_file(rule_file):
                    messages[rule_id] = message if messages.get(rule_id, message) == message else None

        names = [_NOT_IN_RULE_ID.sub('', Path(directory).name)[:60] or 'rules' for directory in by_directory]
        sources = []
        for position, (directory, messages) in enumerate(by_directory.items()):
            label = names[position] if names.count(names[position]) == 1 else f"{names[position]}#{position + 1}"
            sources.append(_UserSource(_dotted_path(directory), label, messages))
        return sorted((source for source in sources if source.prefix),
                      key=lambda source: len(source.prefix), reverse=True)

    def _user_rule(self, check_id: str) -> Optional[Tuple[_UserSource, str]]:
        """The user source an engine rule id belongs to and the id's remainder, or None."""
        for source in self._user_sources:
            head = check_id[:len(source.prefix) + 1]
            if sys.platform == 'win32':
                matches = head.lower() == source.prefix.lower() + '.'
            else:
                matches = head == source.prefix + '.'
            if matches and len(check_id) > len(head):
                return source, check_id[len(head):]
        return None

    def _is_registry_rule(self, check_id: str) -> bool:
        """Whether a rule can only have come from the registry ruleset."""
        return (self.use_registry and self._bundled_marker not in check_id
                and self._user_rule(check_id) is None)

    def _static_message(self, check_id: str) -> Optional[str]:
        """The message of a user rule as written in its rule file, or None when it is not known."""
        found = self._user_rule(check_id)
        if found is None:
            return None
        source, remainder = found
        # A rule file below the directory adds its sub-directories to the
        # id, and a rule's own id may contain dots: the longest known id the
        # remainder ends with is the rule.
        own_id = max((rule_id for rule_id in source.messages
                      if remainder == rule_id or remainder.endswith('.' + rule_id)), key=len, default=None)
        return source.messages[own_id] if own_id is not None else None

    def _stage_bundled_rules(self, marker: str) -> Tuple[str, int]:
        """
        Copy the bundled rule pack into a private directory named ``marker``.

        The engine prefixes every rule id with the path of the configuration
        the rule came from, so a result whose id carries the (unguessable,
        per-instance) marker provably comes from the bundled pack. Nothing a
        user rule file or the registry contains can produce it.

        Only the rule files directly inside the pack directory are copied:
        the same set the built-in engine loads.

        Returns:
            The staged directory (to pass as ``--config``) and the number of
            rule files in it.

        Raises:
            ScannerError: If the pack is missing, empty, unreadable or
                implausibly large.
        """
        source = Path(bundled_rules_dir())
        try:
            rule_files = sorted(
                entry for entry in source.iterdir()
                if entry.suffix in ('.yaml', '.yml') and entry.is_file() and not entry.is_symlink()
            ) if source.is_dir() else []
        except OSError as e:
            raise ScannerError(f"ActChain's bundled rule pack could not be read: {e}") from e
        if not rule_files:
            raise ScannerError(
                "ActChain's bundled rule pack is missing or empty (the installation is incomplete); "
                "refusing to run the OpenGrep scanner without it. Reinstall ActChain."
            )
        if len(rule_files) > _MAX_RULE_FILES:
            raise ScannerError(f"ActChain's bundled rule pack has more than {_MAX_RULE_FILES} files.")

        staging_root = tempfile.mkdtemp(prefix='actchain_rules_')
        weakref.finalize(self, shutil.rmtree, staging_root, True)
        staged = Path(staging_root) / f"actchain-{marker}"
        try:
            staged.mkdir()
            for rule_file in rule_files:
                if rule_file.stat().st_size > _MAX_RULE_FILE_BYTES:
                    raise ScannerError(
                        f"Bundled rule file {rule_file.name} is larger than {_MAX_RULE_FILE_BYTES} bytes.")
                shutil.copyfile(rule_file, staged / rule_file.name)
        except OSError as e:
            raise ScannerError(f"ActChain's bundled rule pack could not be prepared: {e}") from e
        return str(staged), len(rule_files)

    def scan_workflow(self, content: str, path: str) -> Dict[str, Any]:
        """Scan a workflow file using OpenGrep."""
        scan_id = self.generate_scan_id()

        try:
            # Registry and user rules for GitHub Actions are commonly scoped
            # to .github/workflows/ paths, so stage the temp copy under that
            # layout.
            findings, error = self._scan_staged('.github/workflows/workflow.yml', content, path)
        except Exception as e:
            logger.error(f"Error scanning workflow with OpenGrep: {e}")
            return self.create_error_report(scan_id, path, str(e))

        report = self.create_base_report(scan_id, path)
        report["results"]["findings"] = findings
        if error:
            report["results"]["error"] = error
        return report

    def scan_action(self, action_data: Dict[str, Any]) -> Dict[str, Any]:
        """Scan an action using OpenGrep."""
        scan_id = self.generate_scan_id()
        ref = action_data.get("ref", "unknown") if isinstance(action_data, dict) else "unknown"
        # The reference is whatever a workflow puts after "uses:" (a
        # repository, a local "./path", an image) and only labels the
        # result; the staged file name never depends on it.
        path = f"action_{display_ref(ref)}"
        if not isinstance(action_data, dict) or 'content' not in action_data:
            return self.create_error_report(scan_id, path, "No content available")

        try:
            # Only the original action.yml text is scanned. A re-serialized
            # copy of the parsed content has different line breaks and
            # quoting, so rules can miss on it; without the text the action
            # is reported as not scanned.
            raw_content = action_data.get('raw_content')
            if raw_content is None:
                return self.create_error_report(
                    scan_id, path, "No content available (the action definition text is missing)")

            findings, error = self._scan_staged('action.yml', raw_content, path)
        except Exception as e:
            logger.error(f"Error scanning action with OpenGrep: {e}")
            return self.create_error_report(scan_id, path, str(e))

        report = self.create_base_report(scan_id, path)
        report["action"] = ref
        report["type"] = action_data.get("type", "unknown")
        report["results"]["findings"] = findings
        if error:
            report["results"]["error"] = error
        return report

    def _scan_staged(self, staged_name: str, content: Any, original_path: str
                     ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """
        Write ``content`` to a private temp copy named ``staged_name`` and scan it.

        Raises:
            ScannerError: If the content is unusable or the engine failed.
        """
        if isinstance(content, (bytes, bytearray)):
            content = bytes(content).decode('utf-8', errors='replace')
        if not isinstance(content, str):
            raise ScannerError("No content available")
        size = len(content) if len(content) > MAX_INPUT_BYTES else len(content.encode('utf-8', errors='replace'))
        if size > MAX_INPUT_BYTES:
            raise ScannerError(
                f"File is too large for the OpenGrep scanner ({size} bytes; the limit is "
                f"{MAX_INPUT_BYTES}). It was NOT analysed."
            )
        try:
            # Removes a byte order mark (the runner's YAML loader skips it;
            # the engine's parsers do not all do so) and refuses text that
            # cannot be written as UTF-8 and text with nothing visible in
            # it: the engine reports an empty file as scanned and clean, and
            # a file with nothing in it is not something to call analysed.
            content = SecurityUtils.text_to_scan(content)
        except UnusableContent as e:
            raise ScannerError(str(e)) from e
        if self._registry_failure:
            raise ScannerError(f"{self._registry_failure} The download was not attempted again for this file.")

        with SecurityUtils.secure_temp_dir_file(staged_name, content) as temp_file_path:
            staging_root = Path(temp_file_path).parents[len(Path(staged_name).parts) - 1]
            return self._run_opengrep_scan(temp_file_path, original_path, str(staging_root))

    def _build_command(self, file_path: str) -> List[str]:
        """The engine command line for one staged file."""
        # The scanned file is untrusted, and both engines must behave the
        # same whatever is installed around them:
        #   --disable-nosem   inline "# nosemgrep" comments would let the
        #                     author of a workflow or third-party action.yml
        #                     suppress its own findings (and pass the gate)
        #   --no-git-ignore   target selection must not depend on a git
        #                     repository that happens to contain the temp dir
        #   --disable-version-check
        #                     real Semgrep otherwise asks semgrep.dev for its
        #                     latest version, even with only local rules
        #                     (OpenGrep accepts the flag and ignores it)
        #   --quiet           no progress output; only the JSON document
        # There is deliberately no --metrics=off: OpenGrep removed that
        # option and rejects it. Metrics are disabled through the
        # environment instead (see _engine_env).
        cmd = [self._opengrep_path, "scan", "--json", "--error", "--quiet",
               "--disable-nosem", "--no-git-ignore", "--disable-version-check",
               "--config", self._bundled_config]
        for rule_path in self.extra_rules:
            cmd.extend(["--config", rule_path])
        if self.use_registry:
            cmd.extend(["--config", REGISTRY_RULESET])
        cmd.append(file_path)
        return cmd

    @staticmethod
    def _engine_env() -> Dict[str, str]:
        """
        Environment for the engine: no credentials, none of the engine's own
        ambient settings (SEMGREP_RULES, SEMGREP_URL, ... must not change
        what is scanned or where the engine connects), metrics and version
        check off, no colour.
        """
        return SystemUtils.scanner_subprocess_env(
            drop_prefixes=('SEMGREP_', 'OPENGREP_'),
            extra={
                'SEMGREP_SEND_METRICS': 'off',
                'SEMGREP_ENABLE_VERSION_CHECK': '0',
                'NO_COLOR': '1',
            },
        )

    def _run_opengrep_scan(self, file_path: str, original_path: str, staging_root: Optional[str] = None
                           ) -> Tuple[List[Dict[str, Any]], Optional[str]]:
        """
        Run the engine on one staged file.

        Args:
            file_path: Absolute path of the staged temp copy.
            original_path: The real path, used in findings and messages.
            staging_root: The private temp directory holding the copy
                (default: the directory of ``file_path``).

        Returns:
            The findings, and an error message when the file was not fully
            analysed (``None`` when it was).

        Raises:
            ScannerError: If the engine could not run, was killed, exited
                abnormally or printed something that is not its JSON format,
                so failures surface in reports instead of reading as a clean
                scan.
        """
        logger.info(f"Scanning with OpenGrep: {original_path}")
        staging_root = staging_root or str(Path(file_path).parent)
        scrub = _path_scrubber([
            (file_path, str(original_path)),
            (staging_root, '<scan directory>'),
            (self._bundled_config, '<bundled rules>'),
            (str(Path(self._bundled_config).parent), '<bundled rules>'),
        ])

        try:
            # Read through bounded pipes: the engine is stopped as soon as
            # it has printed more than is accepted.
            result = run_bounded(
                self._build_command(file_path),
                timeout=SCANNER_TIMEOUT,
                max_stdout=_MAX_OUTPUT_BYTES,
                keep_stderr=_MAX_STDERR_BYTES,
                # Not the caller's directory, which is often a checkout of
                # the repository under audit: nothing in it (.semgrepignore,
                # .semgrep/ settings) may steer the scan.
                cwd=staging_root,
                env=self._engine_env(),
            )
        except subprocess.TimeoutExpired as e:
            raise ScannerError(f"OpenGrep scan timed out for {original_path}") from e
        except (OSError, subprocess.SubprocessError) as e:
            raise ScannerError(f"OpenGrep process error: {e}") from e

        if result.overflow == 'stderr':
            raise ScannerError(
                f"OpenGrep printed an excessive amount of diagnostics for {original_path}; "
                f"the engine was stopped and the file was NOT analysed."
            )
        if result.overflow or len(result.stdout) > _MAX_OUTPUT_BYTES:
            raise ScannerError(
                f"OpenGrep printed more than {_MAX_OUTPUT_BYTES} bytes for {original_path}; "
                f"the engine was stopped and the file was NOT analysed."
            )

        # Decoded here rather than by subprocess: on Windows text mode uses
        # the ANSI code page and fails on the engine's UTF-8 output.
        stderr_text = _clean(scrub(result.stderr.decode('utf-8', errors='replace')).strip(), 500)
        output = result.stdout.decode('utf-8', errors='replace')

        # 0 = no findings, 1 = findings (because of --error). Anything else -
        # a fatal error (2), an invalid rule file (7), a signal (negative) -
        # is a failure and must never read as a clean scan, even when the
        # engine still printed (partial) JSON.
        if result.returncode not in (0, 1):
            # With --quiet the engine says nothing at all when it cannot
            # fetch a registry ruleset; every other fatal error prints
            # something.
            if self.use_registry and result.returncode == 2 and not output.strip() and (
                    not stderr_text or 'semgrep.dev' in stderr_text):
                self._registry_failure = (
                    f"OpenGrep could not download the registry ruleset {REGISTRY_RULESET} from semgrep.dev "
                    f"(the engine gave up and exited with code 2). Check the network connection and proxy "
                    f"settings, or scan without --opengrep-registry."
                )
                raise ScannerError(self._registry_failure)
            detail = self._describe_failure(output, scrub) or f"stderr: {stderr_text}"
            raise ScannerError(f"OpenGrep exited with code {result.returncode}. {detail}")

        findings, problems = self._parse_opengrep_output(output, str(original_path), scrub)

        # Checked against what the engine reported, before the severity
        # filter (which may legitimately drop every finding).
        if result.returncode == 1 and not findings and not problems:
            problems.append("the engine reported findings (exit code 1) but none were present in its output")

        findings = [f for f in findings if self.should_include_finding(f["severity"])]
        logger.info(f"Found {len(findings)} OpenGrep findings")

        if not problems:
            return findings, None
        return findings, (
            f"OpenGrep did not fully analyse {original_path}: " + "; ".join(problems)
        )[:_MAX_TEXT]

    def _describe_failure(self, output: str, scrub: Callable[[str], str]) -> str:
        """Best-effort summary of the ``errors`` array of a failed run ("" if none)."""
        try:
            data = json.loads(output)
        except (ValueError, RecursionError):
            return ""
        errors = data.get("errors") if isinstance(data, dict) else None
        if not isinstance(errors, list) or not errors:
            return ""
        return self._summarize_errors(errors, scrub)

    @staticmethod
    def _summarize_errors(errors: List[Any], scrub: Callable[[str], str]) -> str:
        """One bounded, sanitized sentence about the engine's ``errors`` entries."""
        quoted = []
        for entry in errors[:_MAX_ERRORS_QUOTED]:
            if isinstance(entry, dict):
                kind = _error_kind(entry)
                texts = [entry.get(key) for key in ("message", "long_msg", "short_msg")]
                text = next((t for t in texts if isinstance(t, str) and t.strip()), "")
                quoted.append(_clean(scrub(f"{kind}: {text}" if text else kind), _MAX_ERROR_TEXT))
            else:
                quoted.append(_clean(scrub(str(entry)[:_MAX_ERROR_TEXT * 4]), _MAX_ERROR_TEXT))
        return f"the engine reported {len(errors)} error(s); first: " + " | ".join(quoted)

    def _parse_opengrep_output(self, output: str, path: str,
                               scrub: Optional[Callable[[str], str]] = None
                               ) -> Tuple[List[Dict[str, Any]], List[str]]:
        """
        Parse the engine's JSON document into findings.

        The severity filter is NOT applied here.

        Args:
            output: The engine's standard output.
            path: The real path to report findings under.
            scrub: Replaces local temp paths in engine-provided error text.

        Returns:
            The findings (one per rule and line, ordered as the engine
            reported them) and a list of reasons why the file does not
            count as fully analysed (empty when it does). A registry rule
            that was not applied is one of those reasons.

        Raises:
            ScannerError: If the output is not the engine's JSON format.
        """
        scrub = scrub or (lambda text: text)

        if not output or not output.strip():
            raise ScannerError(f"OpenGrep produced no output for {path}; refusing to treat it as clean.")
        try:
            data = json.loads(output)
        except (ValueError, RecursionError) as e:
            raise ScannerError(
                f"OpenGrep output for {path} is not valid JSON ({type(e).__name__}); "
                f"refusing to treat it as clean."
            ) from e

        if not isinstance(data, dict):
            raise ScannerError(f"OpenGrep output for {path} is not a JSON object; refusing to treat it as clean.")
        results = data.get("results")
        errors = data.get("errors")
        if not isinstance(results, list) or not isinstance(errors, list):
            raise ScannerError(
                f"OpenGrep output for {path} lacks the 'results' and 'errors' arrays; "
                f"refusing to treat it as clean."
            )

        problems: List[str] = []

        # Every entry counts, whatever its level. The engine reports rule
        # timeouts and files it could only partly parse at level "warn"
        # while exiting 0; both mean a rule did not see the whole file. A
        # registry rule that could not parse a script is collected
        # separately only to be described in its own words (see the module
        # docstring); it is a problem like the others.
        unparsed: Dict[str, List[int]] = {}
        blocking = []
        for entry in errors:
            noted = self._registry_snippet_warning(entry)
            if noted is None:
                blocking.append(entry)
                continue
            lines = unparsed.setdefault(noted[0], [])
            if noted[1] is not None and noted[1] not in lines and len(lines) <= _MAX_NOTED_LINES:
                lines.append(noted[1])
        if blocking:
            problems.append(self._summarize_errors(blocking, scrub))

        # A rule the engine loaded but did not run. Engines that do not
        # report this leave the key out.
        skipped = data.get("skipped_rules")
        skipped_registry_rules: Dict[str, None] = {}
        if skipped is not None and not isinstance(skipped, list):
            problems.append("the engine's list of skipped rules could not be read")
        elif skipped:
            not_run = []
            for entry in skipped:
                rule = entry.get("rule_id") if isinstance(entry, dict) else None
                if isinstance(rule, str) and _ENGINE_RULE_ID.fullmatch(rule) and self._is_registry_rule(rule):
                    skipped_registry_rules[rule] = None
                else:
                    not_run.append(_clean(scrub(str(rule)[:_MAX_ERROR_TEXT * 4]), _MAX_ERROR_TEXT))
            if not_run:
                problems.append(f"the engine skipped {len(not_run)} rule(s); first: "
                                + " | ".join(not_run[:_MAX_ERRORS_QUOTED]))

        paths = data.get("paths")
        scanned = paths.get("scanned") if isinstance(paths, dict) else None
        if not isinstance(scanned, list) or len(scanned) != 1:
            problems.append("the engine did not report the file as scanned")

        if len(results) > MAX_FINDINGS:
            problems.append(
                f"the engine reported {len(results)} results; only the first {MAX_FINDINGS} were read")

        names = self._rule_names(results[:MAX_FINDINGS])
        findings: List[Dict[str, Any]] = []
        seen: Dict[Tuple[str, int], Dict[str, Any]] = {}
        unreadable = 0
        for result in results[:MAX_FINDINGS]:
            try:
                finding = self._finding_from_result(result, path, names)
            except _Unreadable as e:
                logger.error(f"Unreadable OpenGrep result: {e}")
                unreadable += 1
                continue
            # Several matches of one rule starting on the same line are one
            # finding (the built-in engine reports them the same way). "One
            # rule" is the engine's full rule id: the short name shown in a
            # finding can be shared by rules from different sources, and a
            # rule must never absorb another rule's finding.
            key = (result["check_id"], finding["location"]["line"])
            kept = seen.get(key)
            if kept is None:
                seen[key] = finding
                findings.append(finding)
                continue
            # Two rule files can define the same id; the stricter one wins.
            if SEVERITY_LEVELS.get(finding["severity"], 0) > SEVERITY_LEVELS.get(kept["severity"], 0):
                kept["severity"] = finding["severity"]
            if finding.get("malicious"):
                kept["malicious"] = True

        if unreadable:
            # A finding that cannot be read is a finding the user never sees.
            problems.append(f"{unreadable} result(s) could not be read")

        if unparsed or skipped_registry_rules:
            # The findings above are kept: what other rules (and this rule,
            # elsewhere in the file) found is still true.
            problems.append(self._registry_problem(
                {self._scrub_rule_id(rule): lines for rule, lines in unparsed.items()},
                [self._scrub_rule_id(rule) for rule in skipped_registry_rules]))
        return findings, problems

    def _registry_snippet_warning(self, entry: Any) -> Optional[Tuple[str, Optional[int]]]:
        """
        Recognise the ``errors`` entry that says a registry rule could not
        parse a script taken from the file (see the module docstring).

        Returns:
            The registry rule's id and the line of the snippet it could not
            parse, or None when the entry is anything else.
        """
        if not self.use_registry or not isinstance(entry, dict) or entry.get("level") != "warn":
            return None
        if _error_kind(entry) != "PartialParsing":
            return None
        message = entry.get("message")
        match = _SNIPPET_WARNING.match(message) if isinstance(message, str) else None
        if match is None or not self._is_registry_rule(match.group(2)):
            return None
        return match.group(2), _position(int(match.group(1)))

    @staticmethod
    def _registry_problem(unparsed: Dict[str, List[int]], skipped: List[str]) -> str:
        """Why a file is not fully analysed when registry rules were not applied to it."""
        parts = []
        for rule, lines in unparsed.items():
            where = ", ".join(str(line) for line in sorted(lines)[:_MAX_NOTED_LINES])
            more = " and more" if len(lines) > _MAX_NOTED_LINES else ""
            parts.append(f"{rule} (the file's content at line {where}{more} prevented parsing the script)" if where
                         else f"{rule} (the file's content prevented parsing a script)")
        parts.extend(f"{rule} (not run by the engine)" for rule in skipped)
        listed = "; ".join(parts[:_MAX_NOTED_RULES])
        if len(parts) > _MAX_NOTED_RULES:
            listed += f"; and {len(parts) - _MAX_NOTED_RULES} more"
        return _clean(
            f"{len(parts)} rule(s) of the registry ruleset {REGISTRY_RULESET} could not be applied to this "
            f"file: {listed}. Rules from --opengrep-registry are best-effort: text in the scanned file (a "
            f"GitHub expression inside a run step, or text written to that end) can stop them from matching, "
            f"so these rules may have missed something. The findings that were produced are kept, and "
            f"ActChain's bundled rule pack is not affected", _MAX_TEXT)

    def _rule_name(self, check_id: Any) -> _RuleName:
        """
        The short name of an engine rule id.

        Raises:
            _Unreadable: If the id is not a string or has no rule name.
        """
        if not isinstance(check_id, str):
            raise _Unreadable("check_id is not a string")
        # The engine prefixes the rule id with the dotted path of its
        # configuration; the rule's own id is the last segment.
        prefix, _, last_segment = check_id.rpartition(".")
        rule_id = _clean(last_segment, _MAX_RULE_ID).strip()
        if not rule_id:
            raise _Unreadable("check_id has no rule name")
        bundled = self._bundled_marker in prefix
        if not bundled and rule_id.startswith(ACTCHAIN_RULE_PREFIX):
            # ActChain's rule namespace is reserved for the bundled pack: the
            # pipeline merges findings by these ids, so a user or registry
            # rule that borrowed one could absorb a bundled rule's finding.
            rule_id = (_FOREIGN_PREFIX + rule_id)[:_MAX_RULE_ID]
        return _RuleName(rule_id, bundled)

    def _rule_names(self, results: List[Any]) -> Dict[str, _RuleName]:
        """
        Decide how every rule in one engine run is named.

        A rule is shown under its short name. When rules from different
        sources share a short name in this run (the same id in two user
        rule directories, a user rule named like a registry rule, dotted
        ids with the same last part), each of them is shown under a longer
        name that says where it comes from, so that no two rules read as
        one. Bundled rules always keep their own id.

        Returns:
            Engine rule id -> name, for every readable id in ``results``.
        """
        names: Dict[str, _RuleName] = {}
        for result in results:
            check_id = result.get("check_id") if isinstance(result, dict) else None
            if isinstance(check_id, str) and check_id not in names:
                try:
                    names[check_id] = self._rule_name(check_id)
                except _Unreadable:
                    continue
        users: Dict[str, int] = {}
        for name in names.values():
            users[name.rule_id] = users.get(name.rule_id, 0) + 1
        for check_id, name in list(names.items()):
            if users[name.rule_id] > 1 and not name.bundled:
                names[check_id] = _RuleName(self._qualified_rule_id(check_id), False)
        return names

    def _qualified_rule_id(self, check_id: str) -> str:
        """
        A name for a foreign rule that includes its source: the label of
        the user rule directory, or the engine's full id (a registry id is
        already fully qualified) with local paths removed.
        """
        found = self._user_rule(check_id)
        qualified = f"{found[0].label}.{found[1]}" if found else self._scrub_rule_id(check_id)
        qualified = _clean(qualified, _MAX_RULE_ID)
        if qualified.rpartition(".")[2].startswith(ACTCHAIN_RULE_PREFIX) or qualified.startswith(ACTCHAIN_RULE_PREFIX):
            qualified = (_FOREIGN_PREFIX + qualified)[:_MAX_RULE_ID]
        return qualified

    def _finding_from_result(self, result: Any, path: str,
                             names: Optional[Dict[str, _RuleName]] = None) -> Dict[str, Any]:
        """
        Turn one entry of the engine's ``results`` array into a finding.

        Args:
            result: The entry.
            path: The real path to report the finding under.
            names: The names decided for this run (see ``_rule_names``);
                without them the rule gets its short name.

        Raises:
            _Unreadable: If the entry lacks a usable rule id or position.
        """
        if not isinstance(result, dict):
            raise _Unreadable("result is not an object")

        check_id = result.get("check_id")
        name = names.get(check_id) if names and isinstance(check_id, str) else None
        rule_id, from_bundled_pack = name or self._rule_name(check_id)

        start = result.get("start")
        if not isinstance(start, dict):
            raise _Unreadable("start is not an object")
        line = _position(start.get("line"))
        column = _position(start.get("col"))
        if line is None or column is None:
            raise _Unreadable("start has no valid line/col")

        extra = result.get("extra")
        extra = extra if isinstance(extra, dict) else {}
        metadata = extra.get("metadata")
        metadata = metadata if isinstance(metadata, dict) else {}

        severity = _first_choice(metadata, _SEVERITY_KEYS, _SEVERITIES)
        if severity is None:
            severity = self._map_opengrep_severity(extra.get("severity"))

        # extra.message is the rule's message with text from the scanned
        # file filled in for its metavariables, and the engine does not say
        # where. Only the bundled pack's messages have nothing to fill in.
        # (Rule metadata is passed through as written.)
        if from_bundled_pack:
            message = extra.get("message")
            description = (_clean(message, _MAX_TEXT) if isinstance(message, str) else "") \
                or f"Rule {rule_id} matched."
        else:
            description = _clean(self._static_message(check_id) or "", _MAX_TEXT) or (
                f"Rule {rule_id} matched. Its own message is not shown here: the engine fills it in with "
                f"text from the scanned file."
            )
        title = _first_text(metadata, _TITLE_KEYS, _MAX_TITLE) or _title_from_rule_id(rule_id)

        finding: Dict[str, Any] = {
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "description": description,
            # The scan ran on a temp copy: always the real path. The path
            # the engine reports would leak the local username.
            "location": {"path": path, "line": line, "column": column},
            "recommendation": (
                _first_text(metadata, _RECOMMENDATION_KEYS, _MAX_TEXT)
                or f"Review the code matched by rule {rule_id} and fix it, or document why it is safe."
            ),
        }

        confidence = _first_choice(metadata, ('confidence',), _CONFIDENCES)
        if confidence:
            finding["confidence"] = confidence
        references = _references(metadata.get("references"))
        # Registry rules name their documentation page here; with the
        # message withheld it is where the rule is explained.
        source = metadata.get("source")
        if isinstance(source, str) and source.startswith("https://semgrep.dev/") and len(references) < _MAX_REFERENCES:
            references.extend(url for url in _references(source) if url not in references)
        if references:
            finding["references"] = references
        # Only the bundled pack may raise the "malicious" alert (and with it
        # exit code 2). A registry ruleset is third-party content that
        # changes without notice, and user rule files are frequently copied
        # from elsewhere; either can still block the pinning gate through
        # its severity, but neither can make ActChain assert a compromise.
        if from_bundled_pack and metadata.get("malicious") is True:
            finding["malicious"] = True
        return finding

    @staticmethod
    def _map_opengrep_severity(severity_str: Any) -> str:
        """Map the engine's rule severity to ActChain's levels (missing or unknown: high)."""
        if not isinstance(severity_str, str):
            return _UNKNOWN_SEVERITY
        return _ENGINE_SEVERITY.get(severity_str.strip().upper(), _UNKNOWN_SEVERITY)


# What the engines accept as a rule id.
_ENGINE_RULE_ID = re.compile(r'[A-Za-z0-9._-]{1,300}')
_NOT_IN_RULE_ID = re.compile(r'[^A-Za-z0-9._-]')


def _clean(text: Any, limit: int) -> str:
    """Single-line, control-character-free, truncated text."""
    cleaned = SecurityUtils.strip_control_chars(str(text)[:limit * 4])
    return " ".join(cleaned.split())[:limit]


def _error_kind(entry: Dict[str, Any]) -> str:
    """The type of an ``errors`` entry: a string, or the first item of a list."""
    kind = entry.get("type")
    if isinstance(kind, list) and kind:
        kind = kind[0]
    return kind if isinstance(kind, str) else "error"


def _dotted_path(path: str) -> str:
    """
    How the engine spells a directory inside a rule id: separators become
    dots and every character a rule id may not contain is dropped
    ("/home/jo doe/rules" -> "home.jodoe.rules").
    """
    return _NOT_IN_RULE_ID.sub('', re.sub(r'[\\/:]+', '.', path)).strip('.')


def _rule_files_below(directory: Path, budget: Dict[str, int]) -> List[Path]:
    """The rule files in a directory tree, until the shared ``budget`` runs out."""
    found: List[Path] = []
    for root, folders, files in os.walk(directory):
        folders.sort()
        for name in sorted(files):
            budget['entries'] -= 1
            if budget['entries'] < 0 or budget['files'] <= 0:
                return found
            if name.endswith(('.yaml', '.yml')):
                budget['files'] -= 1
                found.append(Path(root) / name)
    return found


def _messages_in_rule_file(rule_file: Path) -> List[Tuple[str, str]]:
    """``(rule id, message)`` for every rule in a rule file that states both ([] if unreadable)."""
    try:
        if rule_file.stat().st_size > _MAX_RULE_FILE_BYTES:
            return []
        data = yaml.safe_load(rule_file.read_text(encoding='utf-8'))
    except (OSError, ValueError, RecursionError, yaml.YAMLError):
        return []
    rules = data.get('rules') if isinstance(data, dict) else None
    if not isinstance(rules, list):
        return []
    return [(rule['id'], rule['message'][:_MAX_TEXT * 4]) for rule in rules
            if isinstance(rule, dict) and isinstance(rule.get('id'), str) and isinstance(rule.get('message'), str)]


def _position(value: Any) -> Optional[int]:
    """A 1-based line or column number, or None when the value is not one."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 1 <= value <= _MAX_LINE else None


def _first_text(metadata: Dict[str, Any], keys: Sequence[str], limit: int) -> str:
    """The first non-empty string stored under one of ``keys``, cleaned ("" if none)."""
    for key in keys:
        value = metadata.get(key)
        if isinstance(value, str):
            cleaned = _clean(value, limit)
            if cleaned:
                return cleaned
    return ""


def _first_choice(metadata: Dict[str, Any], keys: Sequence[str], allowed: Sequence[str]) -> Optional[str]:
    """The first value under one of ``keys`` that is one of ``allowed`` (case-insensitive)."""
    for key in keys:
        value = metadata.get(key)
        if isinstance(value, str) and value.strip().lower() in allowed:
            return value.strip().lower()
    return None


def _references(value: Any) -> List[str]:
    """Up to ``_MAX_REFERENCES`` http(s) URLs from a rule's ``references`` metadata."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    urls: List[str] = []
    for item in value[:_MAX_REFERENCES * 4]:
        if not isinstance(item, str) or len(item) > _MAX_REFERENCE_LENGTH:
            continue
        url = _clean(item, _MAX_REFERENCE_LENGTH)
        if url.startswith(('https://', 'http://')) and ' ' not in url:
            urls.append(url)
            if len(urls) == _MAX_REFERENCES:
                break
    return urls


def _title_from_rule_id(rule_id: str) -> str:
    """A readable headline for a rule without a title: "run-shell-injection" -> "Run shell injection"."""
    words = rule_id.replace('-', ' ').replace('_', ' ').split()
    if not words:
        return rule_id[:_MAX_TITLE]
    return (words[0][:1].upper() + words[0][1:] + ''.join(' ' + word for word in words[1:]))[:_MAX_TITLE]


def _path_scrubber(replacements: Sequence[Tuple[str, str]]) -> Callable[[str], str]:
    """
    Build a function that replaces local paths in engine-provided text.

    Temp paths (and anything else below the home directory) contain the
    local username, and engine error messages quote them.

    Args:
        replacements: ``(path, replacement)`` pairs; longer paths win.

    Returns:
        A function mapping text to text with those paths replaced, in every
        spelling the engine may print them in.
    """
    pairs = [(needle, replacement) for needle, replacement in replacements if needle]
    try:
        home = Path.home()
        # A home directory that is a filesystem root would match every path.
        if len(home.parts) >= 2:
            pairs.append((str(home), '~'))
    except (OSError, RuntimeError):
        pass
    pairs.sort(key=lambda pair: len(pair[0]), reverse=True)

    flags = re.IGNORECASE if sys.platform == 'win32' else 0
    compiled = []
    for needle, replacement in pairs:
        # The last two forms are how engines spell a configuration path
        # inside a rule id ("C.Users.name.rules.my-rule").
        variants = {needle, needle.replace('\\', '/'), needle.replace('\\', '\\\\'),
                    re.sub(r'[\\/:]+', '.', needle).strip('.'), _dotted_path(needle)}
        variants.discard('')
        for variant in sorted(variants, key=len, reverse=True):
            compiled.append((re.compile(re.escape(variant), flags), replacement))

    def scrub(text: str) -> str:
        for pattern, replacement in compiled:
            text = pattern.sub(lambda _match, value=replacement: value, text)
        return text

    return scrub
