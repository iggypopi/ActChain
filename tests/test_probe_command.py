# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

"""Tests for SystemUtils.probe_command and the blocked-binary diagnostics."""

import subprocess
from unittest import mock

import pytest

from actchain.scanners.base import ScannerError
from actchain.utils.system_utils import (
    PROBE_BLOCKED, PROBE_FAILED, PROBE_MISSING, PROBE_OK, SystemUtils
)


def _policy_error(winerror):
    err = OSError(22, "An Application Control policy has blocked this file")
    err.winerror = winerror
    return err


class TestProbeCommand:
    def test_missing_when_not_on_path(self):
        with mock.patch.object(SystemUtils, 'resolve_command', return_value=None):
            probe = SystemUtils.probe_command('zizmor')
        assert probe == {'status': PROBE_MISSING, 'path': None, 'detail': None}

    def test_ok_when_version_succeeds(self):
        completed = subprocess.CompletedProcess(['x'], 0, stdout='1.0', stderr='')
        with mock.patch.object(SystemUtils, 'resolve_command', return_value='C:/t/zizmor.exe'), \
                mock.patch('actchain.utils.system_utils.subprocess.run', return_value=completed):
            probe = SystemUtils.probe_command('zizmor')
        assert probe['status'] == PROBE_OK
        assert probe['path'] == 'C:/t/zizmor.exe'

    @pytest.mark.parametrize('winerror', [1260, 4551])
    def test_blocked_on_policy_winerror(self, winerror):
        with mock.patch.object(SystemUtils, 'resolve_command', return_value='C:/t/zizmor.exe'), \
                mock.patch('actchain.utils.system_utils.subprocess.run',
                           side_effect=_policy_error(winerror)):
            probe = SystemUtils.probe_command('zizmor')
        assert probe['status'] == PROBE_BLOCKED
        assert probe['path'] == 'C:/t/zizmor.exe'
        assert 'Application Control' in probe['detail']

    def test_failed_on_plain_oserror(self):
        with mock.patch.object(SystemUtils, 'resolve_command', return_value='/usr/bin/zizmor'), \
                mock.patch('actchain.utils.system_utils.subprocess.run',
                           side_effect=OSError(13, 'Permission denied')):
            probe = SystemUtils.probe_command('zizmor')
        assert probe['status'] == PROBE_FAILED

    def test_failed_on_nonzero_exit(self):
        completed = subprocess.CompletedProcess(['x'], 3, stdout='', stderr='boom')
        with mock.patch.object(SystemUtils, 'resolve_command', return_value='/usr/bin/zizmor'), \
                mock.patch('actchain.utils.system_utils.subprocess.run', return_value=completed):
            probe = SystemUtils.probe_command('zizmor')
        assert probe['status'] == PROBE_FAILED
        assert 'code 3' in probe['detail']

    def test_failed_on_timeout(self):
        with mock.patch.object(SystemUtils, 'resolve_command', return_value='/usr/bin/zizmor'), \
                mock.patch('actchain.utils.system_utils.subprocess.run',
                           side_effect=subprocess.TimeoutExpired(['x'], 10)):
            probe = SystemUtils.probe_command('zizmor')
        assert probe['status'] == PROBE_FAILED

    def test_is_command_available_delegates(self):
        with mock.patch.object(SystemUtils, 'probe_command',
                               return_value={'status': PROBE_OK, 'path': 'p', 'detail': None}):
            assert SystemUtils.is_command_available('git') is True
        with mock.patch.object(SystemUtils, 'probe_command',
                               return_value={'status': PROBE_BLOCKED, 'path': 'p', 'detail': 'x'}):
            assert SystemUtils.is_command_available('git') is False


class TestEnvironmentReport:
    def test_dependencies_are_probe_dicts(self):
        with mock.patch.object(SystemUtils, 'probe_command',
                               return_value={'status': PROBE_MISSING, 'path': None, 'detail': None}):
            report = SystemUtils.create_environment_report()
        for name in ('git', 'docker', 'zizmor', 'opengrep'):
            assert report['dependencies'][name]['status'] == PROBE_MISSING

    def test_opengrep_report_prefers_working_semgrep_over_blocked_opengrep(self):
        def fake_probe(command):
            if command == 'opengrep':
                return {'status': PROBE_BLOCKED, 'path': 'C:/t/opengrep.exe',
                        'detail': 'WinError 4551'}
            if command == 'semgrep':
                return {'status': PROBE_OK, 'path': '/usr/bin/semgrep', 'detail': None}
            return {'status': PROBE_MISSING, 'path': None, 'detail': None}

        with mock.patch.object(SystemUtils, 'probe_command', side_effect=fake_probe):
            report = SystemUtils.create_environment_report()
        # The scanner would run fine via semgrep, so the report must not
        # claim the OpenGrep scanner is blocked.
        assert report['dependencies']['opengrep']['status'] == PROBE_OK

    def test_opengrep_falls_back_to_semgrep_probe(self):
        def fake_probe(command):
            if command == 'semgrep':
                return {'status': PROBE_OK, 'path': '/usr/bin/semgrep', 'detail': None}
            return {'status': PROBE_MISSING, 'path': None, 'detail': None}

        with mock.patch.object(SystemUtils, 'probe_command', side_effect=fake_probe):
            report = SystemUtils.create_environment_report()
        assert report['dependencies']['opengrep']['status'] == PROBE_OK


class TestScannerBlockedErrors:
    def test_zizmor_blocked_message(self):
        from actchain.scanners.zizmor import ZizmorScanner
        with mock.patch.object(SystemUtils, 'probe_command',
                               return_value={'status': PROBE_BLOCKED,
                                             'path': 'C:/t/zizmor.exe',
                                             'detail': 'WinError 4551'}):
            with pytest.raises(ScannerError, match='blocked'):
                ZizmorScanner._ensure_zizmor_available()

    def test_zizmor_missing_message(self):
        from actchain.scanners.zizmor import ZizmorScanner
        with mock.patch.object(SystemUtils, 'probe_command',
                               return_value={'status': PROBE_MISSING, 'path': None, 'detail': None}):
            with pytest.raises(ScannerError, match='pip install zizmor'):
                ZizmorScanner._ensure_zizmor_available()

    def test_zizmor_failed_message(self):
        from actchain.scanners.zizmor import ZizmorScanner
        with mock.patch.object(SystemUtils, 'probe_command',
                               return_value={'status': PROBE_FAILED,
                                             'path': '/usr/bin/zizmor',
                                             'detail': 'exited with code 3'}):
            with pytest.raises(ScannerError, match='failed to run'):
                ZizmorScanner._ensure_zizmor_available()

    def test_opengrep_blocked_preferred_over_missing(self):
        from actchain.scanners.opengrep import OpenGrepScanner

        def fake_probe(command):
            if command == 'semgrep':
                return {'status': PROBE_BLOCKED, 'path': 'C:/t/semgrep.exe',
                        'detail': 'WinError 1260'}
            return {'status': PROBE_MISSING, 'path': None, 'detail': None}

        with mock.patch.object(SystemUtils, 'probe_command', side_effect=fake_probe):
            with pytest.raises(ScannerError, match='blocked'):
                OpenGrepScanner._ensure_opengrep_available()

    def test_opengrep_both_blocked_names_preferred_tool(self):
        from actchain.scanners.opengrep import OpenGrepScanner

        def fake_probe(command):
            return {'status': PROBE_BLOCKED, 'path': f'C:/t/{command}.exe',
                    'detail': 'WinError 4551'}

        with mock.patch.object(SystemUtils, 'probe_command', side_effect=fake_probe):
            with pytest.raises(ScannerError, match='opengrep is installed'):
                OpenGrepScanner._ensure_opengrep_available()

    def test_opengrep_failed_message(self):
        from actchain.scanners.opengrep import OpenGrepScanner

        def fake_probe(command):
            if command == 'opengrep':
                return {'status': PROBE_FAILED, 'path': '/usr/bin/opengrep',
                        'detail': 'exited with code 3: missing libssl'}
            return {'status': PROBE_MISSING, 'path': None, 'detail': None}

        with mock.patch.object(SystemUtils, 'probe_command', side_effect=fake_probe):
            with pytest.raises(ScannerError, match='failed to run'):
                OpenGrepScanner._ensure_opengrep_available()

    def test_probe_failed_detail_includes_stderr(self):
        completed = subprocess.CompletedProcess(['x'], 2, stdout='', stderr='missing libssl\n')
        with mock.patch.object(SystemUtils, 'resolve_command', return_value='/usr/bin/semgrep'), \
                mock.patch('actchain.utils.system_utils.subprocess.run', return_value=completed):
            probe = SystemUtils.probe_command('semgrep')
        assert probe['status'] == PROBE_FAILED
        assert 'missing libssl' in probe['detail']

    def test_opengrep_both_missing(self):
        from actchain.scanners.opengrep import OpenGrepScanner
        with mock.patch.object(SystemUtils, 'probe_command',
                               return_value={'status': PROBE_MISSING, 'path': None, 'detail': None}):
            with pytest.raises(ScannerError, match='not installed'):
                OpenGrepScanner._ensure_opengrep_available()
