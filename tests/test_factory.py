# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

import pytest

from actchain.scanners import factory
from actchain.scanners.base import ScannerError


class TestGetScanner:
    def test_unknown_type_raises(self):
        with pytest.raises(ScannerError, match="Unknown scanner type"):
            factory.ScannerFactory.create_scanner("nonexistent")

    def test_explicit_scanner_failure_does_not_fall_back(self, monkeypatch):
        # Requesting opengrep and silently getting zizmor would make a scan
        # look clean while the requested tool never ran.
        def failing_create(scanner_type, min_severity="low", options=None):
            raise ScannerError(f"{scanner_type} unavailable")

        monkeypatch.setattr(factory.ScannerFactory, "create_scanner", staticmethod(failing_create))
        with pytest.raises(ScannerError, match="No scanners could be initialized"):
            factory.get_scanner("opengrep")

    def test_all_always_includes_the_builtin_scanner(self, monkeypatch):
        # The built-in rules need no binary, so 'all' never comes back empty
        # even when both external scanners are unavailable.
        real_create = factory.ScannerFactory.create_scanner

        def create(scanner_type, min_severity="low", options=None):
            if scanner_type in ("zizmor", "opengrep"):
                raise ScannerError(f"{scanner_type} unavailable")
            return real_create(scanner_type, min_severity, options)

        monkeypatch.setattr(factory.ScannerFactory, "create_scanner", staticmethod(create))
        scanner = factory.get_scanner("all")
        assert scanner.scanner_name == "ActChain Rules"

    def test_options_reach_the_scanners(self, monkeypatch):
        seen = {}

        class FakeZizmor:
            def __init__(self, min_severity, honor_ignores=False):
                seen["honor_ignores"] = honor_ignores

        class FakeOpenGrep:
            def __init__(self, min_severity, extra_rules=None, use_registry=False):
                seen["extra_rules"] = extra_rules
                seen["use_registry"] = use_registry

        monkeypatch.setattr(factory, "ZizmorScanner", FakeZizmor)
        monkeypatch.setattr(factory, "OpenGrepScanner", FakeOpenGrep)
        options = {"honor_ignores": True, "opengrep_rules": ["/r"], "opengrep_registry": True}
        factory.ScannerFactory.create_scanner("zizmor", "low", options)
        factory.ScannerFactory.create_scanner("opengrep", "low", options)
        assert seen == {"honor_ignores": True, "extra_rules": ["/r"], "use_registry": True}
