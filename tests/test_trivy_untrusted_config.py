"""Trivy must not load configuration from the repository it scans.

Trivy reads ``trivy.yaml``, ``.trivyignore`` and ``trivy-secret.yaml`` from its
working directory by default, which is the scanned checkout. A repository
could use them to suppress findings or redirect the cache. Every invocation
disables those files and names its cache directory explicitly.

The end-to-end test runs the real binary and is skipped when ``trivy`` is not
on PATH.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from socket_basics.core.connector.trivy import trivy as trivy_module
from socket_basics.core.connector.trivy.trivy import TrivyScanner

DOCKERFILE = """\
FROM alpine:latest
RUN apk add curl
"""


def _scanner(workspace: Path, **values) -> TrivyScanner:
    config = SimpleNamespace(workspace=workspace, _config=values)
    config.get = lambda key, default=None: values.get(key, default)
    config.get_action_for_severity = lambda severity: "warn"
    scanner = TrivyScanner.__new__(TrivyScanner)
    scanner.config = config
    return scanner


def _record_commands(monkeypatch) -> list[list[str]]:
    commands: list[list[str]] = []

    def fake_run(cmd, *args, **kwargs):
        commands.append(cmd)
        with open(cmd[cmd.index('--output') + 1], 'w') as fh:
            json.dump({"Results": []}, fh)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(trivy_module.subprocess, "run", fake_run)
    return commands


def _flag_value(cmd: list[str], flag: str) -> str:
    assert cmd.count(flag) == 1, f"{flag} missing or repeated in {cmd}"
    return cmd[cmd.index(flag) + 1]


def _assert_repo_config_disabled(cmd: list[str], workspace: Path, secret: bool) -> None:
    assert _flag_value(cmd, '--config') == ''
    assert _flag_value(cmd, '--ignorefile') == ''
    if secret:
        assert _flag_value(cmd, '--secret-config') == ''
    else:
        assert '--secret-config' not in cmd
    cache_dir = Path(_flag_value(cmd, '--cache-dir'))
    assert cache_dir.is_absolute()
    assert workspace.resolve() not in cache_dir.resolve().parents


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CACHE_HOME", raising=False)
    return home


@pytest.fixture
def workspace(tmp_path) -> Path:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    return workspace


def test_dockerfile_scan_disables_repo_config(workspace, home, monkeypatch):
    (workspace / "Dockerfile").write_text(DOCKERFILE)
    commands = _record_commands(monkeypatch)

    _scanner(
        workspace, dockerfiles="Dockerfile", dockerfile_scanning_enabled=True, scan_all=True
    ).scan_dockerfiles()

    assert len(commands) == 1
    assert commands[0][:2] == ['trivy', 'config']
    _assert_repo_config_disabled(commands[0], workspace, secret=False)
    assert _flag_value(commands[0], '--cache-dir') == str(home / '.cache' / 'trivy')


def test_image_scan_disables_repo_config(workspace, home, monkeypatch):
    commands = _record_commands(monkeypatch)

    _scanner(workspace, container_images="alpine:3.20").scan_images()

    assert len(commands) == 1
    assert commands[0][:2] == ['trivy', 'image']
    _assert_repo_config_disabled(commands[0], workspace, secret=True)


def test_fs_scan_disables_repo_config(workspace, home, monkeypatch):
    commands = _record_commands(monkeypatch)

    _scanner(
        workspace, trivy_vuln_enabled=True, scan_all=True, changed_files=[]
    ).scan_vulnerabilities()

    assert len(commands) == 1
    assert commands[0][:2] == ['trivy', 'fs']
    _assert_repo_config_disabled(commands[0], workspace, secret=True)


def test_cache_dir_follows_xdg_cache_home(workspace, tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    commands = _record_commands(monkeypatch)

    _scanner(workspace, container_images="alpine:3.20").scan_images()

    assert _flag_value(commands[0], '--cache-dir') == str(tmp_path / "xdg" / "trivy")


requires_trivy = pytest.mark.skipif(
    shutil.which("trivy") is None, reason="trivy is not installed"
)


def _scan_dockerfile_rule_ids(workspace: Path) -> list[str]:
    results = _scanner(
        workspace,
        dockerfiles="Dockerfile",
        dockerfile_scanning_enabled=True,
        scan_all=True,
    ).scan_dockerfiles()
    return sorted(
        alert["props"]["ruleId"]
        for component in results.values()
        for alert in component["alerts"]
    )


@pytest.fixture
def trivy_workspace(workspace, tmp_path, monkeypatch) -> Path:
    (workspace / "Dockerfile").write_text(DOCKERFILE)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.chdir(workspace)
    return workspace


@requires_trivy
def test_repo_trivyignore_does_not_suppress_dockerfile_findings(trivy_workspace):
    baseline = _scan_dockerfile_rule_ids(trivy_workspace)
    assert baseline, "expected Trivy to report misconfigurations in the test Dockerfile"

    (trivy_workspace / ".trivyignore").write_text("\n".join(baseline) + "\n")

    assert _scan_dockerfile_rule_ids(trivy_workspace) == baseline


@requires_trivy
def test_repo_trivy_yaml_is_not_loaded(trivy_workspace, tmp_path):
    baseline = _scan_dockerfile_rule_ids(trivy_workspace)
    redirected_cache = tmp_path / "redirected-cache"
    (trivy_workspace / "trivy.yaml").write_text(
        f"cache:\n  dir: {redirected_cache}\n"
        "misconfiguration:\n  include-non-failures: true\n"
    )

    assert _scan_dockerfile_rule_ids(trivy_workspace) == baseline
    assert not redirected_cache.exists()
