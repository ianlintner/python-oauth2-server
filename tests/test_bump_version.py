"""Tests for scripts/release/bump_version.py.

The bump script edits four files (pyproject.toml, __init__.py, uv.lock,
CHANGELOG.md).  Every test runs it against a disposable copy of the real
files from the repository root so no network access and no test fixture
duplication is needed.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "release" / "bump_version.py"


@pytest.fixture
def bump(tmp_path: Path):
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import bump_version
    finally:
        sys.path.pop(0)

    root = tmp_path / "repo"
    root.mkdir()
    (root / "pyproject.toml").write_text((REPO_ROOT / "pyproject.toml").read_text())
    (root / "uv.lock").write_text((REPO_ROOT / "uv.lock").read_text())
    (root / "src" / "oauth2_server").mkdir(parents=True)
    shutil.copy(
        REPO_ROOT / "src" / "oauth2_server" / "__init__.py",
        root / "src" / "oauth2_server" / "__init__.py",
    )

    class Runner:
        """Stand-in for `uv lock`: rewrites only the project's own version."""

        def __init__(self, mode: str = "ok"):
            self.mode = mode
            self.calls: list[list[str]] = []

        def __call__(self, args: list[str], cwd: Path) -> subprocess.CompletedProcess:
            self.calls.append(args)
            if self.mode == "lock_other_change":
                lines = (root / "uv.lock").read_text().splitlines(keepends=True)
                for i, line in enumerate(lines):
                    if line.strip() == 'version = "1.0.0"':
                        lines[i] = 'version = "1.0.1"\n'
                        break
                (root / "uv.lock").write_text("".join(lines))
            elif self.mode == "ok":
                lines = (root / "uv.lock").read_text().splitlines(keepends=True)
                for i, line in enumerate(lines):
                    if line.strip() == 'version = "0.1.0"':
                        lines[i] = 'version = "NEW"\n'
                        break
                (root / "uv.lock").write_text("".join(lines))
            return subprocess.CompletedProcess(args, 0, "", "")

    runner = Runner()
    tags: set[str] = set()
    return bump_version, root, runner, tags


def test_version_validation_rejects_garbage_and_accepts_pre(bump):
    module, root, runner, tags = bump
    for bad in ["", "1.2", "v", "1.2.3.4", "01.2.3", "1.2.x", "1.2.3+meta", "-1.2.3"]:
        with pytest.raises(module.BumpError):
            module.normalize_version(bad)
    assert module.normalize_version("v1.2.3") == "1.2.3"
    assert module.normalize_version("1.2.3-rc.1") == "1.2.3-rc.1"


def test_rejects_not_strictly_greater(bump):
    module, root, runner, tags = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    for version in ["0.1.0", "0.0.9"]:
        with pytest.raises(module.BumpError, match="greater"):
            module.bump(root, version, uv_runner=runner, existing_tags=tags)


def test_rejects_existing_tag(bump):
    module, root, runner, tags = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    tags.add("v0.2.0")
    with pytest.raises(module.BumpError, match="tag"):
        module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags)
    assert "0.2.0" not in (root / "pyproject.toml").read_text()


def test_updates_version_sources_and_runs_uv_lock(bump):
    module, root, runner, tags = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    module.bump(root, "v0.2.0", uv_runner=runner, existing_tags=tags)
    assert 'version = "0.2.0"' in (root / "pyproject.toml").read_text()
    assert '__version__ = "0.2.0"' in (root / "src/oauth2_server/__init__.py").read_text()
    assert runner.calls == [["uv", "lock"]]


def test_promotes_changelog_and_reseeds_unreleased(bump):
    module, root, runner, tags = bump
    changelog = root / "CHANGELOG.md"
    changelog.write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Added\n- Something\n\n"
        "## [0.1.0] — 2026-01-01\n\n- Old\n"
    )
    module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags, today="2026-12-10")
    text = changelog.read_text()
    assert "## [Unreleased]\n\n## [0.2.0] — 2026-12-10\n\n### Added\n- Something" in text
    assert text.index("## [Unreleased]") < text.index("## [0.2.0]")
    assert "## [0.1.0] — 2026-01-01" in text


def test_requires_changelog_unreleased_section(bump):
    module, root, runner, tags = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\nNothing here\n")
    with pytest.raises(module.BumpError, match="Unreleased"):
        module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags)


def test_fails_when_lock_diff_touches_other_dependencies(bump):
    module, root, runner, tags = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    runner.mode = "lock_other_change"
    with pytest.raises(module.BumpError, match="uv.lock"):
        module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags)


def test_version_sync_test_would_pass_after_bump(bump):
    """Guard D8: the two version sources must agree after the script runs."""
    import re

    module, root, runner, tags = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags)
    pyproject_version = re.search(
        r'^version = "([^"]+)"', (root / "pyproject.toml").read_text(), re.M
    ).group(1)
    init_version = re.search(
        r'__version__ = "([^"]+)"', (root / "src/oauth2_server/__init__.py").read_text()
    ).group(1)
    assert pyproject_version == init_version == "0.2.0"
