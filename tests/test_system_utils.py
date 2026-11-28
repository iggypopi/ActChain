# Copyright (c) 2025 Igor Stepansky
# SPDX-License-Identifier: MIT

import sys

import pytest

from actchain.utils.system_utils import SystemUtils

TOOL = "actchain_test_tool"


def _make_executable(directory, name):
    if sys.platform == "win32":
        exe = directory / f"{name}.exe"
        exe.write_bytes(b"MZ")
    else:
        exe = directory / name
        exe.write_text("#!/bin/sh\nexit 0\n")
        exe.chmod(0o755)
    return exe


class TestResolveCommand:
    def test_resolves_from_path(self, tmp_path, monkeypatch):
        bindir = tmp_path / "bin"
        bindir.mkdir()
        exe = _make_executable(bindir, TOOL)
        monkeypatch.setenv("PATH", str(bindir))
        assert SystemUtils.resolve_command(TOOL) == str(exe)

    def test_never_resolves_from_cwd(self, tmp_path, monkeypatch):
        # A malicious scanned repo could plant a binary named like a scanner
        # in the directory the user runs actchain from; it must be ignored
        # even if that directory is on PATH.
        workdir = tmp_path / "work"
        workdir.mkdir()
        _make_executable(workdir, TOOL)
        monkeypatch.chdir(workdir)
        monkeypatch.setenv("PATH", str(workdir))
        assert SystemUtils.resolve_command(TOOL) is None

    def test_missing_command(self, tmp_path, monkeypatch):
        monkeypatch.setenv("PATH", str(tmp_path))
        assert SystemUtils.resolve_command("definitely-not-a-real-tool") is None

    def test_relative_path_entries_are_ignored(self, tmp_path, monkeypatch):
        # A relative PATH entry (e.g. "bin") resolves against the CWD, which
        # may be the untrusted checkout being scanned.
        workdir = tmp_path / "work"
        bindir = workdir / "bin"
        bindir.mkdir(parents=True)
        _make_executable(bindir, TOOL)
        monkeypatch.chdir(workdir)
        monkeypatch.setenv("PATH", "bin")
        assert SystemUtils.resolve_command(TOOL) is None

    def test_path_entries_under_cwd_are_ignored(self, tmp_path, monkeypatch):
        workdir = tmp_path / "work"
        bindir = workdir / "tools"
        bindir.mkdir(parents=True)
        _make_executable(bindir, TOOL)
        monkeypatch.chdir(workdir)
        monkeypatch.setenv("PATH", str(bindir))  # absolute, but inside CWD
        assert SystemUtils.resolve_command(TOOL) is None

    def test_interpreter_dir_under_cwd_is_trusted(self, tmp_path, monkeypatch):
        # Standard layout: the venv lives inside the project directory the
        # user runs from (project/.venv/Scripts). Console scripts installed
        # next to the running interpreter must resolve even beneath the CWD —
        # whoever could plant a binary there already owns the interpreter.
        workdir = tmp_path / "work"
        scripts = workdir / ".venv" / "Scripts"
        scripts.mkdir(parents=True)
        fake_python = _make_executable(scripts, "python")
        exe = _make_executable(scripts, TOOL)
        monkeypatch.chdir(workdir)
        monkeypatch.setattr(sys, "executable", str(fake_python))
        monkeypatch.setenv("PATH", str(scripts))
        assert SystemUtils.resolve_command(TOOL) == str(exe)

    def test_environment_dir_is_searched_even_when_not_on_path(self, tmp_path, monkeypatch):
        # A virtualenv used without activation (".venv/Scripts/actchain") has
        # its scripts directory nowhere on PATH; the scanners pip installed
        # next to the interpreter must still be found.
        scripts = tmp_path / "env" / "Scripts"
        scripts.mkdir(parents=True)
        fake_python = _make_executable(scripts, "python")
        exe = _make_executable(scripts, TOOL)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        monkeypatch.setattr(sys, "executable", str(fake_python))
        monkeypatch.setenv("PATH", str(elsewhere))
        assert SystemUtils.resolve_command(TOOL) == str(exe)

    def test_path_order_wins_over_environment_dir(self, tmp_path, monkeypatch):
        # The environment directory is only a fallback: a copy the user put
        # on PATH (for example a newer zizmor) must not be shadowed by one
        # that happens to sit next to the interpreter.
        scripts = tmp_path / "env" / "Scripts"
        scripts.mkdir(parents=True)
        fake_python = _make_executable(scripts, "python")
        _make_executable(scripts, TOOL)
        other = tmp_path / "other"
        other.mkdir()
        path_exe = _make_executable(other, TOOL)
        monkeypatch.setattr(sys, "executable", str(fake_python))
        monkeypatch.setenv("PATH", str(other))
        assert SystemUtils.resolve_command(TOOL) == str(path_exe)

    def test_other_dirs_under_cwd_still_ignored_with_venv_interpreter(self, tmp_path, monkeypatch):
        # The exemption is only the interpreter's own directory; a sibling
        # directory inside the CWD (e.g. planted by a scanned checkout)
        # stays excluded.
        workdir = tmp_path / "work"
        scripts = workdir / ".venv" / "Scripts"
        scripts.mkdir(parents=True)
        fake_python = _make_executable(scripts, "python")
        planted = workdir / "tools"
        planted.mkdir()
        _make_executable(planted, TOOL)
        monkeypatch.chdir(workdir)
        monkeypatch.setattr(sys, "executable", str(fake_python))
        monkeypatch.setenv("PATH", str(planted))
        assert SystemUtils.resolve_command(TOOL) is None


class TestScannerSubprocessEnv:
    SECRETS = {
        "GITHUB_TOKEN": "ghp_" + "a" * 36,
        "GH_TOKEN": "ghp_" + "b" * 36,
        "GH_ENTERPRISE_TOKEN": "ghp_" + "c" * 36,
        "ANTHROPIC_API_KEY": "sk-ant-" + "d" * 30,
        "ANTHROPIC_AUTH_TOKEN": "token",
        "SEMGREP_APP_TOKEN": "semgrep-token",
        "GH_HOST": "ghe.example.com",
    }

    def test_credentials_are_removed(self, monkeypatch):
        for name, value in self.SECRETS.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setenv("ACTCHAIN_KEEP_ME", "yes")
        env = SystemUtils.scanner_subprocess_env()
        upper = {name.upper() for name in env}
        assert not upper & set(self.SECRETS)
        assert not set(self.SECRETS.values()) & set(env.values())
        assert env["ACTCHAIN_KEEP_ME"] == "yes"
        # PATH and friends must survive or the scanner could not start.
        assert "PATH" in upper

    def test_scanner_namespace_prefix_is_removed(self, monkeypatch):
        monkeypatch.setenv("ZIZMOR_GITHUB_TOKEN", "ghp_" + "e" * 36)
        monkeypatch.setenv("ZIZMOR_CONFIG", "/x/zizmor.yml")
        monkeypatch.setenv("NOT_ZIZMOR_RELATED", "kept")
        env = SystemUtils.scanner_subprocess_env(drop_prefixes=("zizmor_",))
        assert not any(name.upper().startswith("ZIZMOR_") for name in env)
        assert env["NOT_ZIZMOR_RELATED"] == "kept"

    def test_extra_variables_are_set(self, monkeypatch):
        monkeypatch.setenv("SEMGREP_SEND_METRICS", "on")
        env = SystemUtils.scanner_subprocess_env(extra={"SEMGREP_SEND_METRICS": "off"})
        assert env["SEMGREP_SEND_METRICS"] == "off"

    @pytest.mark.parametrize("name", [
        "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "GITHUB_PAT", "MY_PAT",
        "NPM_TOKEN", "AWS_SECRET_ACCESS_KEY", "AWS_ACCESS_KEY_ID", "DB_PASSWORD",
        "SOME_API_KEY", "OPENAI_APIKEY", "SSH_PRIVATE_KEY", "ANTHROPIC_PROFILE",
        "GOOGLE_APPLICATION_CREDENTIALS",
    ])
    def test_credential_shaped_names_are_removed(self, monkeypatch, name):
        # CI systems inject credentials under many names; anything that
        # looks like one must not reach a scanner parsing untrusted content.
        monkeypatch.setenv(name, "sensitive-value")
        env = SystemUtils.scanner_subprocess_env()
        assert name not in {key.upper() for key in env}

    @pytest.mark.parametrize("name", [
        "PATH", "HOME", "TEMP", "LANG", "HTTPS_PROXY", "PATHEXT", "COMPUTERNAME",
        "PYTHONPATH", "SEMGREP_RULES_CACHE",
    ])
    def test_ordinary_variables_are_kept(self, monkeypatch, name):
        monkeypatch.setenv(name, "ordinary-value")
        env = SystemUtils.scanner_subprocess_env()
        assert env[name] == "ordinary-value"

    def test_version_probe_does_not_receive_credentials(self, tmp_path, monkeypatch):
        import subprocess
        from types import SimpleNamespace
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["env"] = kwargs.get("env")
            return SimpleNamespace(returncode=0, stdout="1.0", stderr="")

        monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "g" * 36)
        monkeypatch.setattr(SystemUtils, "resolve_command", staticmethod(lambda c: "/x/tool"))
        monkeypatch.setattr(subprocess, "run", fake_run)
        assert SystemUtils.probe_command("tool")["status"] == "ok"
        assert seen["env"] is not None
        assert "GITHUB_TOKEN" not in {key.upper() for key in seen["env"]}

    def test_current_process_environment_is_untouched(self, monkeypatch):
        import os
        monkeypatch.setenv("GITHUB_TOKEN", "ghp_" + "f" * 36)
        SystemUtils.scanner_subprocess_env()
        assert os.environ["GITHUB_TOKEN"].startswith("ghp_")
