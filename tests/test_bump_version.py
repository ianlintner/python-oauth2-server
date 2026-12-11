"""Tests for scripts/release/bump_version.py.

The bump script edits four files (pyproject.toml, __init__.py, uv.lock,
CHANGELOG.md).  Every test runs it against a disposable copy with a FIXED
baseline (0.1.0), independent of the checkout's current version, so a real
release bump does not break the tests on the release branch.  No network
access is needed.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "release" / "bump_version.py"
BASELINE = "0.1.0"


@pytest.fixture
def bump(tmp_path: Path):
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import bump_version
    finally:
        sys.path.pop(0)

    root = tmp_path / "repo"
    root.mkdir()

    def fixed_version(text: str) -> str:
        import re

        text = re.sub(r'(?m)^(version\s*=\s*)"[^"]+"', rf'\g<1>"{BASELINE}"', text, count=1)
        return re.sub(
            r'(?m)^__version__\s*=\s*"[^"]+"\s*$',
            f'__version__ = "{BASELINE}"',
            text,
            count=1,
        )

    (root / "pyproject.toml").write_text(fixed_version((REPO_ROOT / "pyproject.toml").read_text()))
    (root / "src" / "oauth2_server").mkdir(parents=True)
    (root / "src" / "oauth2_server" / "__init__.py").write_text(
        fixed_version((REPO_ROOT / "src" / "oauth2_server" / "__init__.py").read_text())
    )
    lock_text = (REPO_ROOT / "uv.lock").read_text()
    in_project = False
    lines = lock_text.splitlines(keepends=True)
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped == 'name = "oauth2-server"':
            in_project = True
            continue
        if in_project and stripped.startswith("version = "):
            lines[i] = f'version = "{BASELINE}"\n'
            break
    lock_text = "".join(lines)
    # Realistic dependency line pinned at the same version string as the
    # project, to exercise the index-based lock guard's actual error path.
    # Injected explicitly so the fixture stays valid when the min-deps CI
    # job re-resolves uv.lock at lowest-direct versions.
    lock_text += (
        '\n[[package]]\nname = "baseline-pinned-dep"\n'
        f'version = "{BASELINE}"\nsource = {{ registry = "https://pypi.org/simple" }}\n'
    )
    (root / "uv.lock").write_text(lock_text)

    def set_lock_version(text: str, new: str) -> None:
        """Rewrite only the project's own version line in uv.lock."""
        lines = text.splitlines(keepends=True)
        in_project = False
        for i, line in enumerate(lines):
            stripped = line.strip()
            if stripped == 'name = "oauth2-server"':
                in_project = True
                continue
            if in_project and stripped.startswith("version = "):
                lines[i] = f'version = "{new}"\n'
                break
        (root / "uv.lock").write_text("".join(lines))

    class Runner:
        """Stand-in for `uv lock`: rewrites only the project's own version."""

        def __init__(self, mode: str = "ok"):
            self.mode = mode
            self.calls: list[list[str]] = []

        def __call__(self, args: list[str], cwd: Path) -> subprocess.CompletedProcess:
            self.calls.append(args)
            text = (root / "uv.lock").read_text()
            if self.mode == "lock_other_change":
                lines = text.splitlines(keepends=True)
                for i, line in enumerate(lines):
                    if (
                        i > 10
                        and line.strip().startswith("version = ")
                        and line.strip() != f'version = "{BASELINE}"'
                    ):
                        lines[i] = f'version = "{BASELINE}"\n'
                        break
                (root / "uv.lock").write_text("".join(lines))
            return subprocess.CompletedProcess(args, 0, "", "")

    runner = Runner()
    tags: set[str] = set()
    return bump_version, root, runner, tags, set_lock_version


def test_version_validation_rejects_garbage_and_accepts_pep440_prerelease(bump):
    module, *_ = bump
    for bad in [
        "",
        "1.2",
        "v",
        "1.2.3.4",
        "01.2.3",
        "1.2.x",
        "1.2.3+meta",
        "-1.2.3",
        "1.2.3-rc.1",  # non-PEP-440 form that uv canonicalizes differently
        "1.2.3rc01",  # non-canonical prerelease: uv writes rc1 in uv.lock
        "1.2.3rc\u0661",  # Unicode digit: must be rejected, not KeyError
        "1.2.3\u0661.4",
        "1.2.3\n",  # fullmatch must reject trailing newline
        "1.2.3rc",  # suffix needs a number
    ]:
        with pytest.raises(module.BumpError):
            module.normalize_version(bad)
    assert module.normalize_version("v1.2.3") == "1.2.3"
    assert module.normalize_version("1.2.3rc1") == "1.2.3rc1"
    assert module.normalize_version("0.2.0b2") == "0.2.0b2"
    assert module.normalize_version("0.2.0a1") == "0.2.0a1"


def test_rejects_not_strictly_greater(bump):
    module, root, runner, tags, _ = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    for version in [BASELINE, "0.0.9", "0.1.0rc1"]:
        with pytest.raises(module.BumpError, match="greater"):
            module.bump(root, version, uv_runner=runner, existing_tags=tags)


def test_rejects_existing_tag(bump):
    module, root, runner, tags, _ = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    tags.add("v0.2.0")
    with pytest.raises(module.BumpError, match="tag"):
        module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags)
    assert "0.2.0" not in (root / "pyproject.toml").read_text()


def test_updates_version_sources_and_runs_uv_lock(bump):
    module, root, runner, tags, set_lock_version = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")

    def runner_with_lock(args, cwd):
        runner.calls.append(args)
        set_lock_version((root / "uv.lock").read_text(), "0.2.0")
        return subprocess.CompletedProcess(args, 0, "", "")

    module.bump(root, "v0.2.0", uv_runner=runner_with_lock, existing_tags=tags)
    assert 'version = "0.2.0"' in (root / "pyproject.toml").read_text()
    assert '__version__ = "0.2.0"' in (root / "src/oauth2_server/__init__.py").read_text()
    assert runner.calls == [["uv", "lock"]]


def test_prerelease_bump_uses_pep440_form_everywhere(bump):
    """Regression: uv canonicalizes prereleases; all sources must agree."""
    module, root, runner, tags, set_lock_version = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")

    def prerelease_runner(args, cwd):
        runner.calls.append(args)
        set_lock_version((root / "uv.lock").read_text(), "0.2.0rc1")
        return subprocess.CompletedProcess(args, 0, "", "")

    version = module.bump(root, "0.2.0rc1", uv_runner=prerelease_runner, existing_tags=tags)
    assert version == "0.2.0rc1"
    assert 'version = "0.2.0rc1"' in (root / "pyproject.toml").read_text()
    assert '__version__ = "0.2.0rc1"' in (root / "src/oauth2_server/__init__.py").read_text()
    assert 'version = "0.2.0rc1"' in (root / "uv.lock").read_text()


def test_promotes_changelog_and_reseeds_unreleased(bump):
    module, root, runner, tags, set_lock_version = bump
    changelog = root / "CHANGELOG.md"
    changelog.write_text(
        "# Changelog\n\n## [Unreleased]\n\n### Added\n- Something\n\n"
        "## [0.1.0] — 2026-01-01\n\n- Old\n"
    )

    def runner_with_lock(args, cwd):
        set_lock_version((root / "uv.lock").read_text(), "0.2.0")
        return subprocess.CompletedProcess(args, 0, "", "")

    module.bump(
        root,
        "0.2.0",
        uv_runner=runner_with_lock,
        existing_tags=tags,
        today="2026-12-10",
    )
    text = changelog.read_text()
    assert "## [Unreleased]\n\n## [0.2.0] — 2026-12-10\n\n### Added\n- Something" in text
    assert text.index("## [Unreleased]") < text.index("## [0.2.0]")
    assert "## [0.1.0] — 2026-01-01" in text


def test_requires_changelog_unreleased_section(bump):
    module, root, runner, tags, _ = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\nNothing here\n")
    with pytest.raises(module.BumpError, match="Unreleased"):
        module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags)


def test_fails_when_lock_diff_touches_other_dependencies(bump):
    """The dependency line is pinned at the project's old version string."""
    module, root, runner, tags, _ = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    lock = (root / "uv.lock").read_text()
    assert f'version = "{BASELINE}"' in lock
    assert lock.count(f'version = "{BASELINE}"') >= 2
    runner.mode = "lock_other_change"
    with pytest.raises(module.BumpError, match="dependency line"):
        module.bump(root, "0.2.0", uv_runner=runner, existing_tags=tags)


def test_lock_guard_rejects_same_version_string_on_dependency_line(bump):
    """Regression: guard must check line INDEX, not just text equality."""
    module, root, runner, tags, set_lock_version = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")

    def same_text_other_line(args, cwd):
        runner.calls.append(args)
        # Change a dependency pinned at the project's old version; the
        # index-based guard must reject it while allowing the project line.
        text = (root / "uv.lock").read_text()
        set_lock_version(text, "0.2.0")
        lines = (root / "uv.lock").read_text().splitlines(keepends=True)
        found_dep = False
        for i, line in enumerate(lines):
            if i > 10 and line.strip() == f'version = "{BASELINE}"':
                lines[i] = 'version = "0.1.1"\n'
                found_dep = True
                break
        assert found_dep, "fixture must contain a dependency at the baseline version"
        (root / "uv.lock").write_text("".join(lines))
        return subprocess.CompletedProcess(args, 0, "", "")

    with pytest.raises(module.BumpError, match="dependency line"):
        module.bump(root, "0.2.0", uv_runner=same_text_other_line, existing_tags=tags)


def test_production_mode_runs_uv_lock_check(bump, monkeypatch):
    """Regression: `uv lock --check` must actually run in production mode."""
    module, root, runner, tags, set_lock_version = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")
    calls = []

    def fake_run(args, **kwargs):
        calls.append(args)
        if args[:2] == ["uv", "lock"] and "--check" not in args:
            set_lock_version((root / "uv.lock").read_text(), "0.2.0")
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(module.subprocess, "run", fake_run)
    module.bump(root, "0.2.0", existing_tags=tags)
    assert ["uv", "lock"] in calls
    assert ["uv", "lock", "--check"] in calls


def test_version_sync_test_would_pass_after_bump(bump):
    """Guard D8: the two version sources must agree after the script runs."""
    import re

    module, root, runner, tags, set_lock_version = bump
    (root / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n")

    def runner_with_lock(args, cwd):
        set_lock_version((root / "uv.lock").read_text(), "0.2.0")
        return subprocess.CompletedProcess(args, 0, "", "")

    module.bump(root, "0.2.0", uv_runner=runner_with_lock, existing_tags=tags)
    pyproject_version = re.search(
        r'^version = "([^"]+)"', (root / "pyproject.toml").read_text(), re.M
    ).group(1)
    init_version = re.search(
        r'__version__ = "([^"]+)"', (root / "src/oauth2_server/__init__.py").read_text()
    ).group(1)
    assert pyproject_version == init_version == "0.2.0"
