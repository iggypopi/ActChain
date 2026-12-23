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
        # Generic key, password and login spellings.
        "OPENAI_KEY", "SIGNING_KEY", "SSH_KEY", "DEPLOY_KEY", "ENCRYPTION_KEY", "STRIPE_KEY",
        "SSH_KEY_FILE", "KEY", "PYPI_PASS", "DB_PASS", "KEYSTORE_PASS", "MYSQL_PWD",
        "BITBUCKET_APP_PW", "GPG_PASSPHRASE", "SONAR_LOGIN", "TWINE_USERNAME",
        "PATS", "GHPAT", "GITHUB_PATS",
        # Tokens under other names, and files or sockets that hold credentials.
        "JWT", "CI_JOB_JWT", "CI_JOB_JWT_V2", "BEARER", "SESSION_COOKIE",
        "DOCKER_AUTH_CONFIG", "COMPOSER_AUTH", "NPM_AUTH", "SSH_AUTH_SOCK",
        "NETRC", "KUBECONFIG", "CERT_PFX", "SIGNING_P12",
        # Addresses that embed or stand in for a credential.
        "DATABASE_URL", "REDIS_URL", "MONGODB_URI", "SAS_URL", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL",
        "SLACK_WEBHOOK_URL", "SENTRY_DSN", "AZURE_STORAGE_CONNECTION_STRING", "VAULT_ADDR",
        "ACTIONS_RUNTIME_URL", "ACTIONS_RESULTS_URL", "ACTIONS_CACHE_URL",
        # Any case.
        "openai_key", "Database_Url",
    ])
    def test_credential_shaped_names_are_removed(self, monkeypatch, name):
        # CI systems inject credentials under many names; anything that
        # looks like one must not reach a scanner parsing untrusted content.
        monkeypatch.setenv(name, "sensitive-value")
        env = SystemUtils.scanner_subprocess_env()
        assert name.upper() not in {key.upper() for key in env}

    @pytest.mark.parametrize("name", [
        "PATH", "HOME", "TEMP", "LANG", "HTTPS_PROXY", "PATHEXT", "COMPUTERNAME",
        "PYTHONPATH", "SEMGREP_RULES_CACHE",
        # Starting a process and finding its files.
        "SYSTEMROOT", "WINDIR", "COMSPEC", "TMP", "TMPDIR", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
        "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH",
        "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR",
        "USER", "USERNAME", "LOGNAME", "SHELL", "TERM", "PWD", "OLDPWD", "NUMBER_OF_PROCESSORS",
        # Network settings the registry download honours.
        "HTTP_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
        # Interpreter and locale.
        "PYTHONHOME", "PYTHONUTF8", "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE", "PYTHON_KEYRING_BACKEND",
        "VIRTUAL_ENV", "LANGUAGE", "LC_ALL", "LC_CTYPE", "LC_MESSAGES", "TZ",
        # Names that merely contain a credential word.
        "KEYBOARD_LAYOUT", "__COMPAT_LAYER", "DISPATCH_QUEUE", "XAUTHORITY", "GNOME_KEYRING_CONTROL",
        "GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_KEY_12",
        "GITHUB_PATH", "GITHUB_WORKSPACE", "RUNNER_TEMP", "CI", "NO_COLOR",
    ])
    def test_ordinary_variables_are_kept(self, monkeypatch, name):
        monkeypatch.setenv(name, "ordinary-value")
        env = SystemUtils.scanner_subprocess_env()
        assert env[name] == "ordinary-value"

    def test_this_machines_essential_variables_survive(self):
        import os
        essential = {
            "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME",
            "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA",
            "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR",
            "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "LANG", "LANGUAGE", "TZ", "VIRTUAL_ENV",
        }
        env = SystemUtils.scanner_subprocess_env()
        for name, value in os.environ.items():
            upper = name.upper()
            if upper in essential or upper.startswith(("XDG_", "LC_", "PYTHON")):
                # XDG_SESSION_COOKIE is a login-session identifier, not a base directory.
                if upper == "XDG_SESSION_COOKIE":
                    continue
                assert env.get(name) == value, name

    def test_a_process_starts_with_the_scrubbed_environment(self, tmp_path):
        # Without SYSTEMROOT (Windows) or a usable temp/home setting the
        # interpreter cannot initialise sockets, TLS or temp files.
        import subprocess
        code = ("import os, socket, ssl, tempfile\n"
                "ssl.create_default_context()\n"
                "handle, name = tempfile.mkstemp(); os.close(handle); os.unlink(name)\n"
                "print('started')\n")
        result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=60,
                                cwd=str(tmp_path), env=SystemUtils.scanner_subprocess_env())
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "started"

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
