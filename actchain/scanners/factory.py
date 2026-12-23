# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
Scanner factory for ActChain.
"""

import logging
from typing import Any, Dict, List, Optional, Union

from .base import BaseScanner, ScannerError
from .builtin import BuiltinRulesScanner
from .zizmor import ZizmorScanner
from .opengrep import OpenGrepScanner

logger = logging.getLogger('actchain.scanners.factory')

# Order in which 'all' runs the scanners. The built-in rules need no external
# binary, so 'all' always has at least one scanner.
_ALL_SCANNERS = ('zizmor', 'builtin', 'opengrep')
_DISPLAY_NAMES = {'zizmor': 'Zizmor', 'builtin': 'Built-in rules', 'opengrep': 'OpenGrep'}


class ScannerFactory:
    """Factory for creating scanner instances."""

    @staticmethod
    def create_scanner(scanner_type: str, min_severity: str = "low",
                       options: Optional[Dict[str, Any]] = None) -> BaseScanner:
        """
        Create a scanner instance.

        Args:
            scanner_type: Type of scanner to create
            min_severity: Minimum severity level
            options: Scanner options from the scan configuration:
                ``honor_ignores`` (zizmor: honour ignore comments in the
                scanned repository's own workflows), ``opengrep_rules``
                (extra rule directories/files for OpenGrep) and
                ``opengrep_registry`` (also run the semgrep.dev registry
                ruleset).

        Returns:
            Scanner instance

        Raises:
            ScannerError: If scanner cannot be created
        """
        options = options or {}
        if scanner_type == "zizmor":
            return ZizmorScanner(min_severity, honor_ignores=bool(options.get('honor_ignores')))
        elif scanner_type == "builtin":
            return BuiltinRulesScanner(min_severity)
        elif scanner_type == "opengrep":
            return OpenGrepScanner(
                min_severity,
                extra_rules=list(options.get('opengrep_rules') or ()),
                use_registry=bool(options.get('opengrep_registry')),
            )
        else:
            raise ScannerError(f"Unknown scanner type: {scanner_type}")


def get_scanner(scanner_type: str = "zizmor", min_severity: str = "low",
                options: Optional[Dict[str, Any]] = None) -> Union[BaseScanner, List[BaseScanner]]:
    """
    Get scanner instance(s) based on the requested type.

    Args:
        scanner_type: Type of scanner ("zizmor", "opengrep", "builtin", "all")
        min_severity: Minimum severity level
        options: Scanner options (see :meth:`ScannerFactory.create_scanner`)

    Returns:
        Scanner instance or list of scanner instances

    Raises:
        ScannerError: If no scanners could be initialized
    """
    wanted = _ALL_SCANNERS if scanner_type == 'all' else (scanner_type,)
    scanners: List[BaseScanner] = []
    unavailable = []

    for name in wanted:
        try:
            scanners.append(ScannerFactory.create_scanner(name, min_severity, options))
            logger.info(f"Successfully initialized {_DISPLAY_NAMES.get(name, name)} scanner")
        except ScannerError as e:
            unavailable.append((_DISPLAY_NAMES.get(name, name), e))

    # With 'all', a missing external scanner is expected on many machines:
    # say so in one line when other scanners carry the scan, and in full
    # when the scan cannot run at all (the error below).
    for name, error in unavailable:
        if scanners:
            logger.warning(f"{name} scanner unavailable - continuing without it. {error}")
        else:
            logger.warning(f"Could not initialize {name} scanner: {error}")

    if not scanners:
        # Never silently substitute a different scanner than the one the
        # user asked for: a scan that ran with the wrong tool looks like a
        # clean result.
        raise ScannerError(
            f"No scanners could be initialized for '{scanner_type}'. "
            "Check the installation instructions above."
        )

    # Return single scanner if only one, otherwise return list
    return scanners[0] if len(scanners) == 1 else scanners
