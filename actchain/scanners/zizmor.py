# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Zizmor scanner implementation for ActChain.

Also home of :func:`run_bounded`, the way every external scanner process is
run: with a deadline and with hard limits on how much output is accepted.
"""

import json
import logging
import os
import re
import selectors
import signal
import subprocess
import sys
import threading
import time
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

from .base import BaseScanner, ScannerError
from ..constants import SCANNER_TIMEOUT
from ..utils.security_utils import SecurityUtils
from ..utils.system_utils import (
    POLICY_BLOCK_HINT, PROBE_BLOCKED, PROBE_FAILED, PROBE_OK, SystemUtils
)

logger = logging.getLogger('actchain.scanners.zizmor')


# Oldest zizmor that understands every flag passed below (--no-ignores).
_MIN_ZIZMOR_VERSION = "1.25.0"

# zizmor's determinations.severity values, lower-cased. zizmor has no
# "critical", and its "Informational" has no ActChain counterpart below "low".
_SEVERITY_MAP = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "informational": "low",
}
# Severity for a value this version does not know. It must not slip under a
# severity threshold, and the policy gate's default threshold is "high".
_UNKNOWN_SEVERITY = "high"

_CONFIDENCE_VALUES = frozenset({"high", "medium", "low"})

# Only documentation links on zizmor's own site are repeated in reports.
_DOCS_URL = re.compile(r'https://docs\.zizmor\.sh/[A-Za-z0-9/_.#-]{0,200}')

# Bounds on what one scan may produce. Exceeding either is an error (missing
# coverage), never a silently shortened result. The output bound is enforced
# while reading: zizmor repeats the enclosing block in every finding, so a
# file of a few hundred kilobytes can make it print gigabytes.
_MAX_OUTPUT_BYTES = 64 * 1024 * 1024
_MAX_FINDINGS = 5000

_MAX_RULE_ID_LENGTH = 100
_MAX_TITLE_LENGTH = 200
_MAX_DESCRIPTION_LENGTH = 2000
_MAX_STDERR_LENGTH = 500
_MAX_REF_LENGTH = 300
# Row/column values beyond this are treated as unusable, not reported.
_MAX_POSITION = 100_000_000

# Diagnostics beyond what a caller keeps are read and thrown away, up to this
# many bytes; a child that writes more is stopped.
_MAX_DISCARDED_STDERR_BYTES = 16 * 1024 * 1024
_READ_CHUNK_BYTES = 64 * 1024
# How long a stopped or finished child gets to close its output pipes.
_PIPE_CLOSE_GRACE_SECONDS = 10
# After that: how often an abandoned reader thread checks that it is no
# longer wanted, and how long it is given to return.
_ABANDON_POLL_SECONDS = 0.25
_READER_RELEASE_SECONDS = 3
_BOM = '\ufeff'


class BoundedRun(NamedTuple):
    """Outcome of :func:`run_bounded`.

    Attributes:
        returncode: Exit status of the process (meaningless when ``overflow``
            is set: the process was killed).
        stdout: Standard output, complete unless ``overflow`` is set.
        stderr: The first ``keep_stderr`` bytes of standard error.
        overflow: ``'stdout'`` or ``'stderr'`` when that stream exceeded its
            limit and the process was stopped, else ``None``.
    """

    returncode: int
    stdout: bytes
    stderr: bytes
    overflow: Optional[str] = None


def _kill_process_tree(proc: 'subprocess.Popen') -> None:
    """Stop ``proc`` and, where the platform allows, everything it started."""
    try:
        if sys.platform == 'win32':
            # Scanner launchers installed by pip start the real engine as a
            # child; terminating only the launcher would leave it running.
            taskkill = os.path.join(os.environ.get('SystemRoot', r'C:\Windows'), 'System32', 'taskkill.exe')
            subprocess.run([taskkill, '/F', '/T', '/PID', str(proc.pid)], stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc.kill()
    except OSError:
        pass


def _cancel_pending_read(stream: Any) -> None:
    """Windows: make a read of ``stream`` that is blocked in another thread return with an error."""
    try:
        import ctypes
        import msvcrt
        kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)  # type: ignore[attr-defined]
        kernel32.CancelIoEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.CancelIoEx.restype = ctypes.c_int
        kernel32.CancelIoEx(msvcrt.get_osfhandle(stream.fileno()), None)  # type: ignore[attr-defined]
    except (OSError, ValueError, AttributeError, ImportError):
        pass


def _release_readers(readers: Sequence[threading.Thread], streams: Sequence[Any],
                     abandoned: threading.Event) -> None:
    """
    Make reader threads that are still waiting on a pipe return.

    Called once nothing more will be read: the process has ended or been
    killed, and the grace period for its pipes has passed. On POSIX the
    readers poll ``abandoned``; on Windows their blocked read is cancelled
    (repeatedly, because a reader may be between two reads at the moment of
    a cancellation).
    """
    abandoned.set()
    deadline = time.monotonic() + _READER_RELEASE_SECONDS
    while any(reader.is_alive() for reader in readers) and time.monotonic() < deadline:
        if sys.platform == 'win32':
            for reader, stream in zip(readers, streams):
                if reader.is_alive():
                    _cancel_pending_read(stream)
        for reader in readers:
            reader.join(0.05)


def run_bounded(cmd: Sequence[str], *, timeout: float, max_stdout: int, keep_stderr: int,
                cwd: Optional[str] = None, env: Optional[Dict[str, str]] = None) -> BoundedRun:
    """
    Run a scanner process with a deadline and hard limits on its output.

    Both streams are read as the process writes them, each by its own thread,
    so the process can neither block on a full pipe nor make this process
    hold more than the limits in memory. The process (with its children) is
    killed as soon as it has written more than ``max_stdout`` bytes to
    standard output, or more than ``keep_stderr`` plus a fixed allowance to
    standard error.

    Args:
        cmd: Command line; the first item is the executable.
        timeout: Seconds the process may run.
        max_stdout: Bytes of standard output accepted.
        keep_stderr: Bytes of standard error kept (the rest is discarded).
        cwd: Working directory of the process.
        env: Environment of the process.

    Returns:
        The exit status and the captured output. ``overflow`` is set when a
        limit was exceeded; the output is then incomplete and must not be
        interpreted.

    Raises:
        subprocess.TimeoutExpired: If the deadline passed (the process was
            killed).
        subprocess.SubprocessError: If an output pipe stayed open after the
            process ended, so its output cannot be known to be complete.
        OSError: If the process could not be started.
    """
    deadline = time.monotonic() + timeout
    proc = subprocess.Popen(
        list(cmd), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=cwd, env=env,
        # Its own process group, so that the whole tree can be signalled.
        start_new_session=(sys.platform != 'win32'),
    )

    captured = {'stdout': bytearray(), 'stderr': bytearray()}
    overflow: List[str] = []
    kill_lock = threading.Lock()
    # Set when the readers are no longer wanted (see _release_readers).
    abandoned = threading.Event()

    def stop(reason: Optional[str] = None) -> None:
        with kill_lock:
            if reason and not overflow:
                overflow.append(reason)
            _kill_process_tree(proc)

    def pump(name: str, stream: Any, keep: int, limit: int) -> None:
        total = 0
        stopped = False
        buffer = captured[name]
        selector = None
        try:
            if sys.platform != 'win32':
                # Wait for data with a timeout, so that the thread notices
                # when it has been abandoned. (Windows cannot wait on a pipe
                # this way; there the blocked read is cancelled instead.)
                selector = selectors.DefaultSelector()
                selector.register(stream, selectors.EVENT_READ)
            while not abandoned.is_set():
                if selector is not None and not selector.select(_ABANDON_POLL_SECONDS):
                    continue
                chunk = stream.read1(_READ_CHUNK_BYTES)
                if not chunk:
                    return
                total += len(chunk)
                if total > limit:
                    if not stopped:
                        stopped = True
                        stop(name)
                    # Keep reading (and discarding) so that whatever is still
                    # writing cannot block on the pipe.
                    continue
                if len(buffer) < keep:
                    buffer.extend(chunk[:keep - len(buffer)])
        except (OSError, ValueError):
            return
        finally:
            if selector is not None:
                selector.close()

    streams = [proc.stdout, proc.stderr]
    readers = [
        threading.Thread(target=pump, args=('stdout', proc.stdout, max_stdout, max_stdout), daemon=True),
        threading.Thread(target=pump, args=('stderr', proc.stderr, keep_stderr,
                                            keep_stderr + _MAX_DISCARDED_STDERR_BYTES), daemon=True),
    ]
    for reader in readers:
        reader.start()

    try:
        try:
            proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise subprocess.TimeoutExpired(list(cmd), timeout) from None
        pipes_deadline = time.monotonic() + _PIPE_CLOSE_GRACE_SECONDS
        for reader in readers:
            reader.join(max(0.0, pipes_deadline - time.monotonic()))
        if any(reader.is_alive() for reader in readers) and not overflow:
            # Something the process started still holds a pipe: more output
            # may follow, so what was read is not known to be everything.
            raise subprocess.SubprocessError("the scanner's output pipes were not closed when it exited")
    except BaseException:
        stop()
        raise
    finally:
        if any(reader.is_alive() for reader in readers):
            stop()
            # Whatever still holds a pipe (something the scanner started
            # that outlived it and could not be killed) must not keep two
            # threads of this process reading for as long as it lives.
            _release_readers(readers, streams, abandoned)
        for reader, stream in zip(readers, streams):
            # A stream whose reader is somehow still inside a read is left
            # alone: closing it would wait for that read.
            if not reader.is_alive():
                try:
                    stream.close()
                except (OSError, ValueError):
                    pass
        try:
            proc.wait(timeout=_PIPE_CLOSE_GRACE_SECONDS)
        except (subprocess.TimeoutExpired, OSError):
            pass

    return BoundedRun(proc.returncode if proc.returncode is not None else -1,
                      bytes(captured['stdout']), bytes(captured['stderr']),
                      overflow[0] if overflow else None)


def strip_bom(text: Any) -> Any:
    """
    Remove one leading UTF-8 byte order mark from a file's text.

    GitHub's YAML loader and the parser used for discovery both skip it, but
    scanners reject or misread a file that starts with one. The mark is not
    a line break, so line numbers are unchanged. Anything that is not text
    is returned as it is.
    """
    return text[1:] if isinstance(text, str) and text.startswith(_BOM) else text


def display_ref(ref: Any) -> str:
    """An action reference (repository-controlled text) as one bounded, printable line."""
    cleaned = SecurityUtils.strip_control_chars(str(ref)[:_MAX_REF_LENGTH * 4])
    return ' '.join(cleaned.split())[:_MAX_REF_LENGTH] or 'unknown'


class ZizmorScanner(BaseScanner):
    """Scanner implementation using Zizmor for GitHub Actions security scanning."""

    def __init__(self, min_severity: str = "low", honor_ignores: bool = False):
        """
        Initialize the Zizmor scanner.

        Args:
            min_severity: Minimum severity level to report.
            honor_ignores: Honour inline ``# zizmor: ignore[...]`` comments in
                the scanned repository's OWN workflow files. Never applies to
                fetched third-party actions.
        """
        super().__init__(min_severity)
        self.scanner_name = "Zizmor Scanner"
        self.honor_ignores = honor_ignores
        self._zizmor_path = self._ensure_zizmor_available()

    @staticmethod
    def _ensure_zizmor_available() -> str:
        """
        Locate the zizmor executable.

        Deliberately does NOT install anything: mutating the user's Python
        environment with an unpinned package as a side effect of running a
        scan would be a consent and supply-chain problem. Users can install
        zizmor explicitly (``pip install zizmor`` or ``actchain setup
        --install-all``).

        Returns:
            Absolute path to the zizmor executable

        Raises:
            ScannerError: If zizmor is not available
        """
        probe = SystemUtils.probe_command("zizmor")
        if probe['status'] == PROBE_OK:
            logger.info(f"Found zizmor at {probe['path']}")
            return probe['path']

        if probe['status'] == PROBE_BLOCKED:
            raise ScannerError(
                f"Zizmor is installed at {probe['path']} but your OS blocked "
                f"it from running ({probe['detail']}). {POLICY_BLOCK_HINT}"
            )

        if probe['status'] == PROBE_FAILED:
            raise ScannerError(
                f"Zizmor was found at {probe['path']} but failed to run "
                f"({probe['detail']}). Try reinstalling it: pip install --force-reinstall zizmor"
            )

        raise ScannerError(
            "Zizmor is required but not available. "
            "Install it with 'pip install zizmor' (or 'actchain setup --install-all') "
            "and make sure it is on your PATH."
        )

    def scan_workflow(self, content: str, path: str) -> Dict[str, Any]:
        """Scan a workflow file using Zizmor."""
        scan_id = self.generate_scan_id()

        try:
            # Zizmor infers the file kind from its name: any .yml that is not
            # action.yml/action.yaml is treated as a workflow.
            # The same checks as the other scanners make: bytes are decoded,
            # anything that is not text, not valid Unicode or has nothing
            # visible in it is an error with the same wording everywhere.
            text = SecurityUtils.text_to_scan(content)
            with SecurityUtils.secure_temp_dir_file('workflow.yml', text) as temp_file_path:
                findings = self._run_zizmor_scan(
                    temp_file_path, path, honor_ignores=self.honor_ignores)

            report = self.create_base_report(scan_id, path)
            report["results"]["findings"] = findings
            return report

        except Exception as e:
            logger.error(f"Error scanning workflow with Zizmor: {e}")
            return self.create_error_report(scan_id, path, str(e))

    def scan_action(self, action_data: Dict[str, Any]) -> Dict[str, Any]:
        """Scan an action using Zizmor."""
        scan_id = self.generate_scan_id()
        ref = action_data.get("ref", "unknown") if isinstance(action_data, dict) else "unknown"
        # The reference is whatever a workflow puts after "uses:" (a
        # repository, a local "./path", an image) and only labels the
        # result; the staged file name never depends on it.
        path = f"action_{display_ref(ref)}"
        if not isinstance(action_data, dict) or 'content' not in action_data:
            return self.create_error_report(scan_id, path, "No content available")

        try:
            # Zizmor only audits files literally named action.yml/action.yaml
            # as actions, so the temp file must carry that name. Only the
            # original file text is scanned: a re-serialized copy of the
            # parsed content is a different document, so without the text
            # the action is reported as not scanned.
            raw_content = action_data.get('raw_content')
            if raw_content is None or (isinstance(raw_content, str) and not raw_content.strip()):
                return self.create_error_report(
                    scan_id, path, "No content available (the action definition text is missing)")

            text = SecurityUtils.text_to_scan(raw_content)
            with SecurityUtils.secure_temp_dir_file('action.yml', text) as temp_file_path:
                # Third-party content: its ignore comments are never
                # honoured, whatever the scanner was configured with.
                findings = self._run_zizmor_scan(temp_file_path, path, honor_ignores=False)

            report = self.create_base_report(scan_id, path)
            report["action"] = ref
            report["type"] = action_data.get("type", "unknown")
            report["results"]["findings"] = findings
            return report

        except Exception as e:
            logger.error(f"Error scanning action with Zizmor: {e}")
            return self.create_error_report(scan_id, path, str(e))

    def _run_zizmor_scan(self, file_path: str, original_path: str,
                         honor_ignores: bool = False) -> List[Dict[str, Any]]:
        """
        Run Zizmor on a file and return its findings.

        Args:
            file_path: Path of the file to scan (a temporary copy).
            original_path: Path to report in findings and messages.
            honor_ignores: Let inline ``# zizmor: ignore[...]`` comments in
                this file suppress findings. Only ever true for the scanned
                repository's own workflows.

        Returns:
            Findings at or above the minimum severity.

        Raises:
            ScannerError: If zizmor fails to run, reports a fatal error, or
                prints output that cannot be fully interpreted, so failures
                surface in reports instead of reading as a clean scan with
                zero findings.
        """
        logger.info(f"Scanning with Zizmor: {original_path}")
        # The scanned file is untrusted, so nothing in it or around it may
        # steer the scanner:
        #   --format=json-v1  the versioned format; plain "json" is an alias
        #                 that may point at a different format in the future
        #   --color=never zizmor forces ANSI colours when the CI variable is
        #                 set (as in every CI system)
        #   --no-config   zizmor otherwise loads any zizmor.yml found in the
        #                 parent directories of the temp file
        #   --offline     zizmor switches to online audits whenever it sees a
        #                 GitHub token in its environment; results must not
        #                 depend on how the user supplied the token
        #   --no-ignores  inline "# zizmor: ignore[...]" comments would let
        #                 the author of a workflow or third-party action.yml
        #                 suppress its own findings (and pass the policy gate)
        cmd = [self._zizmor_path, "--format=json-v1", "--color=never", "--no-config", "--offline"]
        if not honor_ignores:
            cmd.append("--no-ignores")
        cmd.append(file_path)

        try:
            # Bytes, not text: zizmor writes UTF-8 whatever the locale is,
            # and the locale codec would corrupt or reject non-ASCII output.
            result = run_bounded(
                cmd,
                timeout=SCANNER_TIMEOUT,
                max_stdout=_MAX_OUTPUT_BYTES,
                keep_stderr=_MAX_STDERR_LENGTH * 16,
                env=SystemUtils.scanner_subprocess_env(
                    drop_prefixes=('ZIZMOR_',), extra={'NO_COLOR': '1'}),
            )
        except subprocess.TimeoutExpired as e:
            raise ScannerError(f"Zizmor scan timed out for {original_path}") from e
        except (OSError, subprocess.SubprocessError) as e:
            raise ScannerError(f"Zizmor process error: {e}") from e

        if result.overflow == 'stdout':
            raise ScannerError(
                f"Zizmor output for {original_path} exceeds {_MAX_OUTPUT_BYTES} bytes; "
                f"zizmor was stopped and the file was NOT analysed."
            )
        if result.overflow:
            raise ScannerError(
                f"Zizmor printed an excessive amount of diagnostics for {original_path}; "
                f"zizmor was stopped and the file was NOT analysed."
            )

        # zizmor exit codes: 0 = no findings, 10-14 = findings (by highest
        # severity). Everything else is a failure - 1 audit error, 2 bad
        # arguments (zizmor older than 1.25 lacks --no-ignores), 3 no inputs
        # (the file is not valid YAML, or not a workflow/action) - and must
        # never read as a clean scan, whatever was printed.
        returncode = result.returncode
        if returncode != 0 and not 10 <= returncode <= 14:
            hint = (f" (zizmor {_MIN_ZIZMOR_VERSION} or newer is required: pip install --upgrade zizmor)"
                    if returncode == 2 else "")
            raise ScannerError(
                f"Zizmor failed with exit code {returncode}{hint}. "
                f"stderr: {self._stderr_snippet(result.stderr, file_path)}"
            )

        raw_findings = self._load_findings(result.stdout, original_path)

        # The exit code and the findings array must tell the same story. A
        # disagreement means the output is not what this parser understands;
        # refuse to guess which side is right. Checked on the unfiltered
        # array: the severity filter may legitimately drop every finding.
        if returncode != 0 and not raw_findings:
            raise ScannerError(
                f"Zizmor reported findings (exit code {returncode}) but none could be "
                f"parsed from its output; refusing to treat {original_path} as clean."
            )
        if returncode == 0 and raw_findings:
            raise ScannerError(
                f"Zizmor reported no findings (exit code 0) but its output lists "
                f"{len(raw_findings)}; refusing to trust the scan of {original_path}."
            )

        findings = []
        for index, raw in enumerate(raw_findings):
            finding = self._convert_finding(raw, index, original_path)
            if self.should_include_finding(finding["severity"]):
                findings.append(finding)
        return findings

    @staticmethod
    def _stderr_snippet(stderr: Any, file_path: str) -> str:
        """
        Reduce zizmor's stderr to a short, printable excerpt.

        Args:
            stderr: Raw stderr of the zizmor process.
            file_path: Temporary path that was scanned; removed from the
                excerpt because it contains the local username.

        Returns:
            At most ``_MAX_STDERR_LENGTH`` characters.
        """
        if isinstance(stderr, bytes):
            # zizmor quotes hostile YAML in its parse errors: only a bounded
            # prefix is looked at.
            text = stderr[:_MAX_STDERR_LENGTH * 16].decode('utf-8', errors='replace')
        else:
            text = str(stderr or '')[:_MAX_STDERR_LENGTH * 16]
        for variant in (file_path, file_path.replace('\\', '/')):
            if variant:
                text = text.replace(variant, '<scanned file>')
        text = SecurityUtils.strip_control_chars(text)
        return text.strip()[:_MAX_STDERR_LENGTH]

    @staticmethod
    def _load_findings(stdout: Any, original_path: str) -> List[Any]:
        """
        Decode zizmor's stdout into the top-level findings array.

        Args:
            stdout: Raw stdout (bytes) of the zizmor process.
            original_path: Path to name in error messages.

        Returns:
            The finding objects, not yet validated.

        Raises:
            ScannerError: If stdout is not a UTF-8 JSON array within bounds.
        """
        if not isinstance(stdout, bytes):
            raise ScannerError(f"Zizmor output for {original_path} was not captured as bytes.")
        if len(stdout) > _MAX_OUTPUT_BYTES:
            raise ScannerError(
                f"Zizmor output for {original_path} exceeds {_MAX_OUTPUT_BYTES} bytes; "
                f"refusing to process it."
            )
        try:
            parsed = json.loads(stdout.decode('utf-8'))
        except (ValueError, RecursionError) as e:
            # ValueError covers invalid UTF-8 as well as invalid JSON. The
            # output itself is not quoted: it embeds scanned content.
            raise ScannerError(
                f"Zizmor output for {original_path} is not valid JSON "
                f"({type(e).__name__}); refusing to treat the file as clean."
            ) from e
        if not isinstance(parsed, list):
            raise ScannerError(
                f"Zizmor output for {original_path} is not a JSON array of findings "
                f"(got {type(parsed).__name__})."
            )
        if len(parsed) > _MAX_FINDINGS:
            raise ScannerError(
                f"Zizmor reported {len(parsed)} findings for {original_path}, more than "
                f"the limit of {_MAX_FINDINGS}; refusing to process a partial result."
            )
        return parsed

    @staticmethod
    def _clean_text(value: str, max_length: int, single_line: bool = False) -> str:
        """
        Strip control characters from ``value`` and truncate it.

        Args:
            value: Text that may quote scanned content.
            max_length: Maximum length of the result.
            single_line: Collapse all whitespace runs (including newlines)
                into single spaces.

        Returns:
            The cleaned text.
        """
        # Cut before cleaning as well, so oversized input costs little.
        text = SecurityUtils.strip_control_chars(value[:max_length * 4])
        if single_line:
            text = ' '.join(text.split())
        return text.strip()[:max_length]

    def _convert_finding(self, raw: Any, index: int, path: str) -> Dict[str, Any]:
        """
        Convert one zizmor finding object into an ActChain finding.

        Every entry in zizmor's array becomes a finding. That includes an
        entry whose ``persona`` is not the default one and an entry marked
        ``ignored``: zizmor runs with its default persona and removes ignored
        findings itself when asked to honour them, so anything it still
        lists is something it decided to report (with --no-ignores it lists
        suppressed findings with ``ignored: true``). Dropping entries here
        because of those fields would be a second, unverified filter.

        Args:
            raw: The decoded finding object.
            index: Position in zizmor's array, for error messages.
            path: Real path of the scanned file.

        Returns:
            The finding dict.

        Raises:
            ScannerError: If the object cannot be interpreted. One
                unreadable finding fails the whole file: skipping it could
                hide the finding that matters.
        """
        def malformed(reason: str) -> ScannerError:
            return ScannerError(
                f"Zizmor finding #{index + 1} for {path} could not be interpreted "
                f"({reason}); refusing to report a partial result."
            )

        if not isinstance(raw, dict):
            raise malformed("not an object")

        ident = raw.get("ident")
        if not isinstance(ident, str):
            raise malformed("missing ident")
        rule_id = self._clean_text(ident, _MAX_RULE_ID_LENGTH, single_line=True)
        if not rule_id:
            raise malformed("empty ident")

        desc = raw.get("desc")
        if not isinstance(desc, str):
            raise malformed("missing desc")
        title = self._clean_text(desc, _MAX_TITLE_LENGTH, single_line=True) or f"{rule_id} issue"

        determinations = raw.get("determinations")
        if not isinstance(determinations, dict):
            raise malformed("missing determinations")
        raw_severity = determinations.get("severity")
        if not isinstance(raw_severity, str):
            raise malformed("missing severity")
        severity = _SEVERITY_MAP.get(raw_severity.strip().lower(), _UNKNOWN_SEVERITY)

        location, annotation = self._primary_location(raw.get("locations"), path)
        description = f"{title}: {annotation}" if annotation else title

        url = raw.get("url")
        if isinstance(url, str) and _DOCS_URL.fullmatch(url):
            recommendation = f"See the zizmor documentation for the {rule_id} audit: {url}"
        else:
            recommendation = (f"Review the {rule_id} finding and fix it as described in the "
                              f"zizmor audit documentation (https://docs.zizmor.sh/audits/).")

        finding: Dict[str, Any] = {
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "description": description[:_MAX_DESCRIPTION_LENGTH],
            "location": location,
            "recommendation": recommendation,
        }
        confidence = determinations.get("confidence")
        if isinstance(confidence, str) and confidence.lower() in _CONFIDENCE_VALUES:
            finding["confidence"] = confidence.lower()
        return finding

    def _primary_location(self, locations: Any, path: str) -> Tuple[Dict[str, Any], Optional[str]]:
        """
        Extract the first Primary location of a finding.

        Deliberately tolerant: a finding whose location cannot be read is
        still reported, at line 0.

        Args:
            locations: The finding's ``locations`` value.
            path: Real path of the scanned file. The scan ran on a temporary
                copy whose path (which contains the local username) is never
                reported.

        Returns:
            ``(location, annotation)``: the 1-based location, and the
            sanitized annotation of the primary location (None if absent).
        """
        unknown = {"path": path, "line": 0, "column": 0}
        if not isinstance(locations, list):
            return unknown, None

        for entry in locations:
            if not isinstance(entry, dict):
                continue
            symbolic = entry.get("symbolic")
            if not isinstance(symbolic, dict) or symbolic.get("kind") != "Primary":
                continue

            annotation = symbolic.get("annotation")
            if isinstance(annotation, str):
                annotation = self._clean_text(annotation, _MAX_DESCRIPTION_LENGTH) or None
            else:
                annotation = None

            concrete = entry.get("concrete")
            span = concrete.get("location") if isinstance(concrete, dict) else None
            start = span.get("start_point") if isinstance(span, dict) else None
            row = start.get("row") if isinstance(start, dict) else None
            column = start.get("column") if isinstance(start, dict) else None
            if not self._is_position(row):
                return unknown, annotation
            # zizmor counts rows and columns from 0.
            return {
                "path": path,
                "line": row + 1,
                "column": column + 1 if self._is_position(column) else 0,
            }, annotation

        return unknown, None

    @staticmethod
    def _is_position(value: Any) -> bool:
        """Whether ``value`` is a plausible 0-based row or column."""
        return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _MAX_POSITION
