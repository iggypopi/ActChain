# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
System utilities for ActChain.
"""

import logging
import os
import platform
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger('actchain.utils.system')

# Windows error codes raised when an OS application-control policy refuses
# to execute a binary that exists on disk:
#   1260 = ERROR_ACCESS_DISABLED_BY_POLICY (AppLocker / Group Policy)
#   4551 = "An Application Control policy has blocked this file"
#          (Smart App Control / WDAC)
_POLICY_BLOCK_WINERRORS = (1260, 4551)

# Command probe statuses (see SystemUtils.probe_command)
PROBE_OK = 'ok'            # found and runs
PROBE_MISSING = 'missing'  # not found on PATH
PROBE_BLOCKED = 'blocked'  # found, but the OS refused to execute it
PROBE_FAILED = 'failed'    # found, but running it failed for another reason

POLICY_BLOCK_HINT = (
    "The executable is installed, but your operating system refused to run it "
    "(on Windows this is typically Smart App Control or an App Control/WDAC "
    "policy — unsigned binaries, such as scanner tools installed from pip, "
    "are a common casualty). Options: allow the binary in your policy, turn "
    "off Smart App Control (Settings > Privacy & security > Windows Security "
    "> App & browser control), or run the affected tool inside WSL."
)


class SystemUtils:
    """Utilities for system operations."""

    @staticmethod
    def resolve_command(command: str) -> Optional[str]:
        """
        Resolve a command name to an absolute executable path using PATH,
        explicitly excluding the current working directory.

        On Windows, CreateProcess resolves bare executable names against the
        current directory before PATH. ActChain is routinely run from inside
        a checkout of the (untrusted) repository being audited, so a
        malicious repo could plant e.g. ``zizmor.exe`` at its root and have
        it executed. Resolving against PATH only closes that hole.

        One exemption: the directory of the running Python interpreter
        (``sys.executable``) is trusted even when it sits beneath the CWD.
        The common layout puts the virtualenv inside the project directory
        (``project/.venv/Scripts``), and pip installs console scripts like
        ``zizmor`` next to the interpreter; anyone who could plant a binary
        there already controls the interpreter executing this code, so no
        trust is added by honoring it.

        Args:
            command: Bare command name (e.g. "zizmor")

        Returns:
            Absolute path to the executable, or None if not found on PATH
        """
        cwd = Path.cwd()
        try:
            interpreter_dir = Path(sys.executable).resolve().parent
        except OSError:
            interpreter_dir = None
        if sys.platform == 'win32':
            pathext = os.environ.get('PATHEXT', '.COM;.EXE;.BAT;.CMD')
            extensions = [e.lower() for e in pathext.split(os.pathsep) if e]
        else:
            extensions = ['']

        try:
            cwd_resolved = cwd.resolve()
        except OSError:
            cwd_resolved = cwd

        for entry in os.environ.get('PATH', os.defpath).split(os.pathsep):
            # Skip empty entries (which mean CWD), relative entries (which
            # resolve against the CWD), and anything at or beneath the CWD:
            # all of those would let the scanned checkout supply the binary.
            if not entry:
                continue
            try:
                directory = Path(entry)
                if not directory.is_absolute():
                    continue
                resolved_dir = directory.resolve()
                if resolved_dir != interpreter_dir and (
                        resolved_dir == cwd_resolved or cwd_resolved in resolved_dir.parents):
                    continue
            except OSError:
                continue

            for ext in extensions:
                candidate = directory / (
                    command if command.lower().endswith(ext.lower()) or not ext
                    else command + ext
                )
                if candidate.is_file() and os.access(candidate, os.X_OK):
                    return str(candidate.resolve())

        return None

    @staticmethod
    def probe_command(command: str) -> Dict[str, Optional[str]]:
        """
        Locate a command and check that it actually executes.

        Distinguishes "not installed" from "installed but the OS refuses to
        run it" (e.g. Windows Smart App Control / WDAC blocking an unsigned
        scanner binary), so callers can give an actionable message instead
        of a misleading "not found".

        Args:
            command: Bare command name (e.g. "zizmor")

        Returns:
            Dict with keys:
              - 'status': one of PROBE_OK, PROBE_MISSING, PROBE_BLOCKED,
                PROBE_FAILED
              - 'path': resolved absolute path, or None when missing
              - 'detail': short human-readable failure detail, or None
        """
        resolved = SystemUtils.resolve_command(command)
        if not resolved:
            return {'status': PROBE_MISSING, 'path': None, 'detail': None}

        try:
            result = subprocess.run(
                [resolved, "--version"],
                capture_output=True,
                text=True,
                timeout=10
            )
            if result.returncode == 0:
                return {'status': PROBE_OK, 'path': resolved, 'detail': None}
            detail = f"exited with code {result.returncode}"
            stderr_snippet = (result.stderr or '').strip()
            if stderr_snippet:
                detail += f": {stderr_snippet[:200]}"
            return {'status': PROBE_FAILED, 'path': resolved, 'detail': detail}
        except OSError as e:
            if getattr(e, 'winerror', None) in _POLICY_BLOCK_WINERRORS:
                return {
                    'status': PROBE_BLOCKED,
                    'path': resolved,
                    'detail': str(e),
                }
            return {'status': PROBE_FAILED, 'path': resolved, 'detail': str(e)}
        except (subprocess.TimeoutExpired, subprocess.SubprocessError) as e:
            return {'status': PROBE_FAILED, 'path': resolved, 'detail': str(e)}

    @staticmethod
    def is_command_available(command: str) -> bool:
        """
        Check if a command is available on PATH and runs.

        Args:
            command: Command to check

        Returns:
            True if command is available, False otherwise
        """
        return SystemUtils.probe_command(command)['status'] == PROBE_OK

    @staticmethod
    def is_docker_available() -> bool:
        """Check if Docker is available on the system."""
        return SystemUtils.is_command_available("docker")

    @staticmethod
    def get_platform_info() -> Dict[str, str]:
        """Get information about the current platform."""
        return {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "python_version": f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
        }

    @staticmethod
    def check_dependencies() -> bool:
        """
        Check if all required dependencies are installed.

        Returns:
            True if all dependencies are available, False otherwise
        """
        if sys.version_info < (3, 10):
            logger.error("Python 3.10 or higher is required")
            return False

        if not SystemUtils.is_command_available("git"):
            logger.error("Git is required but not found")
            return False

        return True

    @staticmethod
    def get_env_var(name: str, default: Optional[str] = None) -> Optional[str]:
        """Get environment variable value."""
        return os.environ.get(name, default)

    @staticmethod
    def create_environment_report() -> Dict[str, Any]:
        """Create a comprehensive environment report.

        Each entry under ``dependencies`` is a probe result dict (see
        :meth:`probe_command`) so callers can distinguish a missing tool
        from one the OS refused to execute.
        """
        # Mirror OpenGrepScanner's selection: a working semgrep serves as the
        # OpenGrep-compatible binary, so a broken/blocked opengrep must not be
        # reported as the scanner's state when semgrep works. When opengrep is
        # absent entirely, show whatever state semgrep is in.
        opengrep_probe = SystemUtils.probe_command("opengrep")
        if opengrep_probe['status'] != PROBE_OK:
            semgrep_probe = SystemUtils.probe_command("semgrep")
            if semgrep_probe['status'] == PROBE_OK or (
                    opengrep_probe['status'] == PROBE_MISSING
                    and semgrep_probe['status'] != PROBE_MISSING):
                opengrep_probe = semgrep_probe

        return {
            "platform": SystemUtils.get_platform_info(),
            "dependencies": {
                "git": SystemUtils.probe_command("git"),
                "docker": SystemUtils.probe_command("docker"),
                "zizmor": SystemUtils.probe_command("zizmor"),
                "opengrep": opengrep_probe,
            },
            "environment_variables": {
                "GITHUB_TOKEN": bool(SystemUtils.get_env_var("GITHUB_TOKEN")),
                "ACTCHAIN_LOG_LEVEL": SystemUtils.get_env_var("ACTCHAIN_LOG_LEVEL", "INFO"),
            }
        }
