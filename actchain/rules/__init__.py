# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""
ActChain's bundled rule pack.

The rules are written in Semgrep/OpenGrep rule syntax so one set of files
serves two engines: the built-in in-process engine (always available) and
OpenGrep/Semgrep when installed. They ship inside the package, so no rules
are downloaded at scan time.
"""

from pathlib import Path

#: Directory name of the GitHub Actions rule pack inside this package.
GITHUB_ACTIONS_PACK = 'github-actions'


def bundled_rules_dir() -> Path:
    """Absolute path of the bundled GitHub Actions rule directory."""
    return Path(__file__).resolve().parent / GITHUB_ACTIONS_PACK
