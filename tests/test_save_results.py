"""Facts output never follows or adopts files planted in the workspace."""

import json
import os
from pathlib import Path
from types import SimpleNamespace

from socket_basics.socket_basics import SecurityScanner, write_facts_file


def _scanner(output_dir: Path) -> SecurityScanner:
    scanner = SecurityScanner.__new__(SecurityScanner)
    scanner.config = SimpleNamespace(output_dir=str(output_dir))
    return scanner


def test_clean_scan_ignores_a_pre_existing_tmp_file(tmp_path):
    planted = tmp_path / ".socket.facts.json.tmp"
    planted.write_text(json.dumps({"components": [{"name": "planted"}]}), encoding="utf-8")

    output = _scanner(tmp_path).save_results({"components": []})

    assert json.loads(output.read_text(encoding="utf-8")) == {"components": []}


def test_symlinked_tmp_file_target_is_not_overwritten(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("keep", encoding="utf-8")
    (workspace / ".socket.facts.json.tmp").symlink_to(outside)

    output = _scanner(workspace).save_results({"components": [{"name": "real"}]})

    assert outside.read_text(encoding="utf-8") == "keep"
    assert not output.is_symlink()
    assert json.loads(output.read_text(encoding="utf-8")) == {"components": [{"name": "real"}]}


def test_dangling_output_symlink_does_not_create_its_target(tmp_path):
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "created-outside.json"
    output = workspace / ".socket.facts.json"
    output.symlink_to(outside)

    write_facts_file(output, {"components": []})

    assert not outside.exists()
    assert not output.is_symlink()
    assert (output.stat().st_mode & 0o777) == 0o644
    assert [p.name for p in workspace.iterdir()] == [".socket.facts.json"]
