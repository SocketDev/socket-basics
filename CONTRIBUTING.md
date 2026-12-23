# Contributing

Use Python 3.10 or newer and [uv](https://docs.astral.sh/uv/). Install the
locked development dependencies and optional Git hooks from the repository root:

```bash
uv sync --locked --extra dev
make hooks
```

Before opening a pull request, run:

```bash
make lint
make test
uv run python scripts/sync_release_version.py --check
uv run python scripts/check_release_docs.py --check
```

The Java rule tests need OpenGrep on PATH. CI installs the release pinned in the
Dockerfile and sets `SOCKET_BASICS_REQUIRE_OPENGREP=1` so those tests cannot
silently skip. See [tests/README.md](tests/README.md) for scanner prerequisites.

Git hooks are shared by all worktrees of a clone. `make hooks` installs
pre-commit in uv's persistent tool environment, outside the project
`.venv`, and skips worktrees without `.pre-commit-config.yaml`.

## Linting and formatting

Ruff replaces Black and Flake8. `pyproject.toml` defines local policy and a
100-character line length. CI, Make targets, and pre-commit use the Ruff version
resolved in `uv.lock`.

`make lint` checks the full maintained Python tree. `make lint-fix` applies safe
lint fixes, and `make format` formats files. Pre-commit applies both to staged
Python files; review and stage any resulting edits before committing again.
The `Lint` workflow runs on every pull request and every push to `main`.

The intentionally vulnerable scanner targets in `app_tests/` and
`tests/fixtures/` are excluded, along with the generated CWE catalog. Keep these
inputs intact: changing them can change what the scanner regression tests cover.
The generator script itself is linted.

Functions are limited to cyclomatic complexity 12 and eight arguments. Existing
functions over those limits have explicit suppressions; split new functions that
exceed the limits. `RUF100` rejects markers that become unnecessary. Run
`make lint-fix` with the full configured rule set; a narrow `--select` including
`RUF100` can remove suppressions for rules outside that selection.

The [pre-commit scanner guide](docs/pre-commit-hook.md) covers using Socket Basics
to scan another project before commit. The hooks described here lint this
repository's own implementation.

## Release notes

Document user-visible changes under `[Unreleased]` in `CHANGELOG.md`. Release
preparation uses `scripts/prep_release.py` to synchronize version metadata and
current-release documentation.
