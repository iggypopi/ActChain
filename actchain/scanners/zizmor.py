# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Zizmor scanner implementation for ActChain.
"""

import logging
import re
import subprocess
from typing import Any, Dict, List, Optional

import yaml

from .base import BaseScanner, ScannerError
from ..constants import SCANNER_TIMEOUT
from ..utils.security_utils import SecurityUtils
from ..utils.system_utils import (
    POLICY_BLOCK_HINT, PROBE_BLOCKED, PROBE_FAILED, PROBE_OK, SystemUtils
)

logger = logging.getLogger('actchain.scanners.zizmor')


# Start of a finding in zizmor's plain output, e.g. "error[template-injection]:".
# Anchored to the line start so echoed (untrusted) source lines cannot match.
_FINDING_HEADER = re.compile(r'^(error|warning|help|note)\[[^\]]+\]:', re.MULTILINE)


class ZizmorScanner(BaseScanner):
    """Scanner implementation using Zizmor for GitHub Actions security scanning."""

    def __init__(self, min_severity: str = "low"):
        """Initialize the Zizmor scanner."""
        super().__init__(min_severity)
        self.scanner_name = "Zizmor Scanner"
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
            with SecurityUtils.secure_temp_dir_file('workflow.yml', content) as temp_file_path:
                findings = self._run_zizmor_scan(temp_file_path, path)

            report = self.create_base_report(scan_id, path)
            report["results"]["findings"] = findings
            return report

        except Exception as e:
            logger.error(f"Error scanning workflow with Zizmor: {e}")
            return self.create_error_report(scan_id, path, str(e))

    def scan_action(self, action_data: Dict[str, Any]) -> Dict[str, Any]:
        """Scan an action using Zizmor."""
        if not action_data or 'content' not in action_data:
            scan_id = self.generate_scan_id()
            ref = action_data.get("ref", "unknown") if action_data else "unknown"
            return self.create_error_report(scan_id, f"action_{ref}", "No content available")

        scan_id = self.generate_scan_id()
        ref = action_data.get("ref", "unknown")
        path = f"action_{ref}"

        try:
            # Zizmor only audits files literally named action.yml/action.yaml
            # as actions, so the temp file must carry that name. Prefer the
            # original file text so audited line numbers match the real file;
            # fall back to re-serializing the parsed content.
            raw_content = action_data.get('raw_content')
            if not raw_content:
                raw_content = yaml.dump(action_data['content'])

            with SecurityUtils.secure_temp_dir_file('action.yml', raw_content) as temp_file_path:
                findings = self._run_zizmor_scan(temp_file_path, path)

            report = self.create_base_report(scan_id, path)
            report["action"] = ref
            report["type"] = action_data.get("type", "unknown")
            report["results"]["findings"] = findings
            return report

        except Exception as e:
            logger.error(f"Error scanning action with Zizmor: {e}")
            return self.create_error_report(scan_id, path, str(e))

    def _run_zizmor_scan(self, file_path: str, original_path: str) -> List[Dict[str, Any]]:
        """
        Run Zizmor scan on a file.

        Raises:
            ScannerError: If zizmor fails to run or reports a fatal error,
                so failures surface in reports instead of reading as a clean
                scan with zero findings.
        """
        logger.info(f"Scanning with Zizmor: {original_path}")
        # The scanned file is untrusted, so nothing in it or around it may
        # steer the scanner:
        #   --no-ignores  inline "# zizmor: ignore[...]" comments would let
        #                 the author of a workflow or third-party action.yml
        #                 suppress its own findings (and pass the policy gate)
        #   --no-config   zizmor otherwise loads any zizmor.yml found in the
        #                 parent directories of the temp file
        #   --offline     zizmor switches to online audits whenever it sees a
        #                 GitHub token in its environment; results must not
        #                 depend on how the user supplied the token
        #   --color=never zizmor forces ANSI colours when the CI variable is
        #                 set (as in every CI system); colour codes wrap the
        #                 finding headers and make them unparseable
        cmd = [self._zizmor_path, "--format=plain", "--color=never", "--no-ignores",
               "--no-config", "--offline", file_path]

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                check=False,
                timeout=SCANNER_TIMEOUT,
                env=SystemUtils.scanner_subprocess_env(
                    drop_prefixes=('ZIZMOR_',), extra={'NO_COLOR': '1'}),
            )
        except subprocess.TimeoutExpired as e:
            raise ScannerError(f"Zizmor scan timed out for {original_path}") from e
        except (OSError, subprocess.SubprocessError) as e:
            raise ScannerError(f"Zizmor process error: {e}") from e

        # zizmor exit codes: 0 = no findings, 10-14 = findings (by highest
        # severity). Everything else is a failure - 1 audit error, 2 bad
        # arguments (zizmor older than 1.25 lacks --no-ignores), 3 no inputs
        # - and must never read as a clean scan, whatever was printed.
        if result.returncode != 0 and not 10 <= result.returncode <= 14:
            stderr_snippet = (result.stderr or '').strip()[:500]
            hint = (" (zizmor 1.25.0 or newer is required: pip install --upgrade zizmor)"
                    if result.returncode == 2 else "")
            raise ScannerError(
                f"Zizmor failed with exit code {result.returncode}{hint}. "
                f"stderr: {stderr_snippet}"
            )

        # Exit codes 10-14 mean zizmor found something. If no finding header
        # can be recognised in the output, the output format is not what this
        # parser understands (colour codes, a future format change): refuse
        # to report the file as clean. Checked before the severity filter,
        # which may legitimately drop every finding.
        if result.returncode != 0 and not _FINDING_HEADER.search(result.stdout or ''):
            raise ScannerError(
                f"Zizmor reported findings (exit code {result.returncode}) but none could be "
                f"parsed from its output; refusing to treat {original_path} as clean."
            )

        return self._parse_zizmor_output(result.stdout, original_path)

    def _parse_zizmor_output(self, output: str, path: str) -> List[Dict[str, Any]]:
        """Parse Zizmor plain output into structured findings."""
        findings = []

        if not output or not output.strip():
            return findings

        # Pattern to match Zizmor finding headers. Anchored to the start of a
        # line: zizmor's plain output echoes lines of the scanned (untrusted)
        # file inside gutter-prefixed snippets ("  12 | ..."), so an
        # unanchored pattern would let a scanned file forge findings by
        # containing text like "error[fake-rule]: ...".
        finding_pattern = r'^(error|warning|help|note)\[([^\]]+)\]:[ \t]+(.*?)(?=(?:\n\s*-->|\n\n|\Z))'
        # Non-greedy path match so Windows drive letters (C:\...) parse too.
        location_pattern = r'-->\s+(.+?):(\d+):(\d+)'

        matches = re.finditer(finding_pattern, output, re.DOTALL | re.MULTILINE)

        for match in matches:
            try:
                finding_type, audit_id, description = match.groups()
                # Bound attacker-influenced text (the description quotes
                # scanned content).
                description = description.strip()[:2000]

                # Extract location information
                location = self._extract_location(output, match.end(), location_pattern)
                if location:
                    # The scan ran on a temp copy; report the real path.
                    location["path"] = path
                else:
                    location = {"path": path, "line": 0, "column": 0}

                # Map to severity
                severity = self._map_zizmor_severity(finding_type)

                # Only include findings that meet the minimum severity level
                if self.should_include_finding(severity):
                    findings.append({
                        "rule_id": audit_id,
                        "title": f"{audit_id} issue",
                        "severity": severity,
                        "description": description,
                        "location": location,
                        "recommendation": f"Review the {audit_id} usage and fix according to Zizmor recommendations."
                    })
            except Exception as e:
                logger.error(f"Error parsing Zizmor finding: {e}")
                continue

        return findings

    def _extract_location(self, output: str, start_pos: int, pattern: str) -> Optional[Dict[str, Any]]:
        """Extract location information from Zizmor output."""
        location_text = output[start_pos:start_pos + 200]
        location_match = re.search(pattern, location_text)

        if location_match:
            try:
                file_path, line, col = location_match.groups()
                return {
                    "path": file_path.strip(),
                    "line": int(line),
                    "column": int(col)
                }
            except ValueError:
                return None
        return None

    @staticmethod
    def _map_zizmor_severity(finding_type: str) -> str:
        """
        Map Zizmor finding types to severity levels.

        Mapping is based only on the finding type. The finding message is
        attacker-influenced (it quotes scanned content), so it must not be
        allowed to change the reported severity.
        """
        type_mapping = {
            "error": "high",
            "warning": "medium",
            "help": "low",
            "note": "low"
        }
        return type_mapping.get(finding_type, "medium")
