from scripts import sync_release_version as sync


def test_action_digest_only_applies_to_its_release(tmp_path, monkeypatch):
    action = tmp_path / "action.yml"
    monkeypatch.setattr(sync, "ACTION_YML_PATH", action)
    prefix = '  image: "docker://ghcr.io/socketdev/socket-basics:'
    pinned = f'{prefix}3.5.0@sha256:{"a" * 64}"\n'
    action.write_text(pinned)

    assert sync.build_expected_files("3.5.0")[action] == pinned
    assert sync.build_expected_files("3.5.1")[action] == f'{prefix}3.5.1"\n'
