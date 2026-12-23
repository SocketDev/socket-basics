"""End-to-end check that ``<language>_enabled_rules`` narrows a real OpenGrep run.

Asserting on the command line is not enough here: how OpenGrep matches and
reports rule IDs depends on how it loads the rule files, so a command that looks
right can still run every rule. These tests run the real binary on the bundled
JavaScript rules and check which rules report findings and their fingerprints.

Skipped when ``opengrep`` is not on PATH, unless CI requires it.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from socket_basics.core.config import Config
from socket_basics.core.connector.opengrep import OpenGrepScanner

REQUIRE_OPENGREP_ENV = "SOCKET_BASICS_REQUIRE_OPENGREP"

_HAVE_OPENGREP = shutil.which("opengrep") is not None
if not _HAVE_OPENGREP and os.environ.get(REQUIRE_OPENGREP_ENV):
    pytest.fail(f"{REQUIRE_OPENGREP_ENV} is set but opengrep is not on PATH", pytrace=False)

pytestmark = pytest.mark.skipif(
    not _HAVE_OPENGREP,
    reason="opengrep is not installed; rule filter end-to-end tests skipped",
)

# Reports js-code-injection-eval, js-weak-hash-md5, js-debugger-statement and
# others with the bundled javascript_typescript.yml rules.
APP_JS = """\
const crypto = require("crypto");
function handle(req) {
  eval(req.query.code);
  return crypto.createHash("md5").update(req.body).digest("hex");
}
debugger;
"""

_real_run = subprocess.run


def _run_scan(
    tmp_path: Path, monkeypatch, files: dict[str, str], **overrides
) -> set[tuple[str, str, str]]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(exist_ok=True)
    for name, content in files.items():
        (workspace / name).write_text(content, encoding="utf-8")

    reported: set[tuple[str, str, str]] = set()

    def _run_and_record(cmd, **kwargs):
        result = _real_run(cmd, **kwargs)
        out_file = Path(cmd[cmd.index("--output") + 1])
        for r in json.loads(out_file.read_text() or "{}").get("results", []):
            reported.add(
                (Path(r["path"]).name, r["check_id"].rsplit(".", 1)[-1], r["extra"]["fingerprint"])
            )
        return result

    monkeypatch.setattr("socket_basics.core.connector.opengrep.subprocess.run", _run_and_record)

    config = Config(
        {
            "workspace": str(workspace),
            "output_dir": str(workspace),
            "javascript_sast_enabled": True,
            "all_languages_enabled": False,
            "all_rules_enabled": False,
            "verbose": False,
            **overrides,
        }
    )
    scanner = OpenGrepScanner(config)
    scanner._convert_to_socket_facts = lambda _: {"components": []}
    scanner.generate_notifications = lambda _: {}
    scanner.scan()
    return reported


def _scan_findings(tmp_path: Path, monkeypatch, **overrides) -> set[tuple[str, str]]:
    return {
        (rule, fingerprint)
        for _, rule, fingerprint in _run_scan(
            tmp_path, monkeypatch, {"app.js": APP_JS}, **overrides
        )
    }


def _scan(tmp_path: Path, monkeypatch, **overrides) -> set[str]:
    """Run the OpenGrep connector over APP_JS and return the reported rule IDs."""
    return {rule for rule, _ in _scan_findings(tmp_path, monkeypatch, **overrides)}


def test_without_an_allowlist_every_matching_rule_reports(tmp_path, monkeypatch):
    reported = _scan(tmp_path, monkeypatch, javascript_enabled_rules="")
    assert {"js-code-injection-eval", "js-weak-hash-md5", "js-debugger-statement"} <= reported


def test_allowlist_limits_findings_to_enabled_rules(tmp_path, monkeypatch):
    reported = _scan(
        tmp_path,
        monkeypatch,
        javascript_enabled_rules="js-code-injection-eval,js-weak-hash-md5",
        all_rules_enabled="false",
    )
    assert reported == {"js-code-injection-eval", "js-weak-hash-md5"}


def test_async_handler_rule_keeps_async_errors_and_skips_sync_handlers(tmp_path, monkeypatch):
    files = {
        "sync.js": 'app.get("/sync", (req, res) => { res.send("ok"); });',
        "async.js": 'app.get("/async", async (req, res) => { await work(); res.send("ok"); });',
        "handled.js": (
            'app.get("/handled", async (req, res) => {'
            ' try { await work(); res.send("ok"); } catch (error) { res.status(500).send("failed"); }'
            " });"
        ),
    }
    reported = _run_scan(
        tmp_path,
        monkeypatch,
        files,
        javascript_enabled_rules="js-express-async-no-error-handler",
    )
    assert {(path, rule) for path, rule, _ in reported} == {
        ("async.js", "js-express-async-no-error-handler")
    }


def test_all_rules_enabled_overrides_the_allowlist(tmp_path, monkeypatch):
    reported = _scan(
        tmp_path,
        monkeypatch,
        javascript_enabled_rules="js-code-injection-eval",
        all_rules_enabled="true",
    )
    assert "js-debugger-statement" in reported


@pytest.mark.parametrize("read_only", [False, True])
def test_filtered_findings_keep_their_unfiltered_fingerprints(tmp_path, monkeypatch, read_only):
    options = {}
    if read_only:
        rules_dir = tmp_path / "installed rules"
        rules_dir.mkdir()
        bundled_file = (
            Path(__file__).resolve().parents[1] / "socket_basics/rules/javascript_typescript.yml"
        )
        shutil.copyfile(bundled_file, rules_dir / bundled_file.name)
        rules_dir.chmod(0o555)
        options["opengrep_rules_dir"] = str(rules_dir)

    enabled = "js-code-injection-eval,js-weak-hash-md5"
    try:
        unfiltered = _scan_findings(tmp_path, monkeypatch, javascript_enabled_rules="", **options)
        first = _scan_findings(tmp_path, monkeypatch, javascript_enabled_rules=enabled, **options)
        second = _scan_findings(tmp_path, monkeypatch, javascript_enabled_rules=enabled, **options)
    finally:
        if read_only:
            rules_dir.chmod(0o755)
    kept = {(rule, fp) for rule, fp in unfiltered if rule in enabled.split(",")}
    assert kept and first == kept and second == kept


def test_c_and_cpp_allowlists_apply_to_their_own_files(tmp_path, monkeypatch):
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    rules = [
        {
            "id": rule,
            "languages": ["c", "cpp"],
            "pattern": f"{rule}()",
            "message": rule,
            "severity": "INFO",
        }
        for rule in ("first", "second")
    ]
    (rules_dir / "c_cpp.yml").write_text(json.dumps({"rules": rules}), encoding="utf-8")
    files = {f"example.{ext}": "void main() { first(); second(); }" for ext in ("c", "cpp")}
    options = {
        "opengrep_rules_dir": str(rules_dir),
        "javascript_sast_enabled": False,
        "c_sast_enabled": True,
        "cpp_sast_enabled": True,
    }

    unfiltered = _run_scan(tmp_path, monkeypatch, files, **options)
    assert {(path, rule) for path, rule, _ in unfiltered} == {
        (path, rule) for path in files for rule in ("first", "second")
    }
    c_only = _run_scan(tmp_path, monkeypatch, files, c_enabled_rules="first", **options)
    assert c_only == {finding for finding in unfiltered if finding[:2] != ("example.c", "second")}
    both = _run_scan(
        tmp_path, monkeypatch, files, c_enabled_rules="first", cpp_enabled_rules="second", **options
    )
    expected = {("example.c", "first"), ("example.cpp", "second")}
    assert both == {finding for finding in unfiltered if finding[:2] in expected}
