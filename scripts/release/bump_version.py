#!/usr/bin/env python3
"""Bump the python-oauth2-server version, PR-gate style.

Usage::

    uv run python scripts/release/bump_version.py X.Y.Z[rcN|aN|bN]

The script NEVER pushes to a branch, creates a tag or opens a PR.  It edits the
working tree only, so the release-pr workflow (or a human using the App
fallback) can review the diff, commit it to ``release/vX.Y.Z`` and open a PR.

It updates:

* ``pyproject.toml`` ``[project].version``
* ``src/oauth2_server/__init__.py`` ``__version__``
* ``uv.lock`` via ``uv lock`` (never ``uv lock --upgrade``: no dependency
  re-resolution; D7 fails the bump if anything except the project's own
  version line changed)
* ``CHANGELOG.md``: promotes ``## [Unreleased]`` to a dated release section and
  inserts a fresh empty ``## [Unreleased]`` at the top.

The version must be strictly greater than the current one (PEP 440 ordering
via a numeric-tuple key that orders prereleases below their final release),
must match ``X.Y.Z`` with an optional PEP 440 prerelease suffix (``rcN``,
``aN`` or ``bN``), and the tag ``v<version>`` must not exist in the local
clone.  A ``v`` prefix on the argument is accepted and stripped.  PEP 440
forms are required because uv canonicalizes the lockfile entry to them; using
``-rc.1`` would leave pyproject/__version__ and uv.lock disagreeing.

On failure after files are written, the working tree may be left dirty; the
caller should inspect/restore it.  Preflight failures (bad version, existing
tag, missing Unreleased heading) happen before any file is written.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

# PEP 440 release + optional prerelease: 1.2.3, 1.2.3rc1, 1.2.3a2, 1.2.3b4
VERSION_RE = re.compile(r"(?P<release>[0-9]+\.[0-9]+\.[0-9]+)(?P<pre>(?:rc|a|b)(?:0|[1-9][0-9]*))?")
PYPROJECT_VERSION_RE = re.compile(r'(?m)^(version\s*=\s*)"([^"]+)"')
INIT_VERSION_RE = re.compile(r'^__version__\s*=\s*"([^"]+)"\s*$', re.M)
UNRELEASED_RE = re.compile(r"(?m)^##\s+\[Unreleased\]\s*$")


class BumpError(RuntimeError):
    """Raised for preflight or post-bump validation failures."""


def normalize_version(raw: str) -> str:
    """Return a canonical ``X.Y.Z[rcN|aN|bN]`` string or raise ``BumpError``."""
    if raw.startswith("v"):
        raw = raw[1:]
    match = VERSION_RE.fullmatch(raw)
    if not match:
        raise BumpError(
            f"invalid version {raw!r}: expected X.Y.Z with optional PEP 440 "
            "prerelease suffix (rcN, aN, bN)"
        )
    # Reject leading zeros in the numeric components (e.g. 01.2.3).
    if any(part.startswith("0") and len(part) > 1 for part in match.group("release").split(".")):
        raise BumpError(f"invalid version {raw!r}: leading zeros in release numbers")
    return raw


def _version_key(version: str) -> tuple:
    """A sortable key that orders prereleases below their final release."""
    match = VERSION_RE.fullmatch(version)
    assert match is not None
    release = tuple(int(p) for p in match.group("release").split("."))
    pre = match.group("pre")
    if pre is None:
        return (release, 1, 0)
    kind = {"a": 0, "b": 1, "rc": 2}[pre.rstrip("0123456789")]
    number = int(pre[len(pre.rstrip("0123456789")) :])
    return (release, 0, kind, number)


def _read_current_version(root: Path) -> str:
    pyproject = (root / "pyproject.toml").read_text()
    matches = PYPROJECT_VERSION_RE.findall(pyproject)
    if not matches:
        raise BumpError("pyproject.toml has no [project] version")
    version = matches[0][1]
    init = (root / "src" / "oauth2_server" / "__init__.py").read_text()
    init_match = INIT_VERSION_RE.search(init)
    if not init_match or init_match.group(1) != version:
        raise BumpError("pyproject.toml and oauth2_server.__version__ disagree")
    return version


def _check_tag(tag: str, existing_tags: set[str]) -> None:
    if tag in existing_tags:
        raise BumpError(f"tag {tag} already exists")


def _rewrite_pyproject(root: Path, version: str) -> None:
    path = root / "pyproject.toml"
    text = path.read_text()
    count = 0

    def replace(match: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return f'{match.group(1)}"{version}"'

    text = PYPROJECT_VERSION_RE.sub(replace, text, count=1)
    # Only the FIRST version= in the file belongs to [project]; any later one
    # must be untouched.  Count how many were present before the substitution.
    if count != 1 or len(PYPROJECT_VERSION_RE.findall(path.read_text())) != 1:
        raise BumpError("pyproject.toml has more than one version field")
    path.write_text(text)


def _rewrite_init(root: Path, version: str) -> None:
    path = root / "src" / "oauth2_server" / "__init__.py"
    text = path.read_text()
    if not INIT_VERSION_RE.search(text):
        raise BumpError("__init__.py has no __version__ assignment")
    path.write_text(INIT_VERSION_RE.sub(f'__version__ = "{version}"', text, count=1))


def _lock_project_version_indices(text: str) -> set[int]:
    """Line indices (0-based) of the project's own version entries in uv.lock."""
    result: set[int] = set()
    in_project = False
    for index, line in enumerate(text.splitlines()):
        stripped = line.strip()
        if stripped == 'name = "oauth2-server"':
            in_project = True
            continue
        if in_project:
            if stripped.startswith("version = "):
                result.add(index)
            elif stripped.startswith("["):
                in_project = False
    return result


def _check_lock_diff(before: str, after: str) -> None:
    """D7: uv.lock may only change the oauth2-server project's version line."""
    before_lines = before.splitlines()
    after_lines = after.splitlines()
    if len(before_lines) != len(after_lines):
        raise BumpError("uv.lock line count changed: unexpected dependency re-resolution")
    allowed_indices = _lock_project_version_indices(before)
    changed = [i for i, (old, new) in enumerate(zip(before_lines, after_lines)) if old != new]
    for i in changed:
        if i not in allowed_indices:
            raise BumpError(
                "uv.lock changed a dependency line, not just the project version: "
                f"line {i + 1}: {before_lines[i]!r} -> {after_lines[i]!r}"
            )
    if not changed:
        raise BumpError("uv.lock did not update the project version")


def _promote_changelog(root: Path, version: str, today: str) -> None:
    path = root / "CHANGELOG.md"
    text = path.read_text()
    matches = list(UNRELEASED_RE.finditer(text))
    if len(matches) != 1:
        raise BumpError(
            f"CHANGELOG.md must contain exactly one ## [Unreleased] heading (found {len(matches)})"
        )
    heading = matches[0]
    rest = text[heading.end() :]
    # Everything between Unreleased and the next version heading is this
    # release's notes; a fresh empty Unreleased section goes above it.
    next_release = re.search(r"(?m)^##\s+\[", rest)
    body = rest[: next_release.start()] if next_release else rest
    remainder = rest[next_release.start() :] if next_release else ""
    body = body.strip("\n")
    remainder = remainder.lstrip("\n")
    promoted = (
        f"## [Unreleased]\n\n"
        f"## [{version}] — {today}\n"
        + (f"\n{body}\n" if body else "\n")
        + (f"\n{remainder}" if remainder else "")
    )
    path.write_text(text[: heading.start()] + promoted)


def _default_uv_runner(args: list[str], cwd: Path):
    return subprocess.run(args, cwd=cwd, check=True)


def bump(
    root: Path,
    raw_version: str,
    *,
    uv_runner=None,
    existing_tags: set[str] | None = None,
    today: str | None = None,
) -> str:
    """Apply the bump to ``root`` and return the normalized version.

    ``uv_runner`` is injectable for tests; when None the real ``uv`` binary is
    used for both ``uv lock`` and the post-bump ``uv lock --check``.
    """
    version = normalize_version(raw_version)
    current = _read_current_version(root)
    if _version_key(version) <= _version_key(current):
        raise BumpError(f"new version {version} is not strictly greater than {current}")
    existing_tags = existing_tags if existing_tags is not None else set()
    _check_tag(f"v{version}", existing_tags)

    # Preflight the changelog before touching any files.
    changelog = (root / "CHANGELOG.md").read_text()
    if len(list(UNRELEASED_RE.finditer(changelog))) != 1:
        raise BumpError("CHANGELOG.md must contain exactly one ## [Unreleased] heading")
    lock_path = root / "uv.lock"
    lock_before = lock_path.read_text()

    _rewrite_pyproject(root, version)
    _rewrite_init(root, version)

    injected = uv_runner is not None
    runner = uv_runner if injected else _default_uv_runner
    result = runner(["uv", "lock"], cwd=root)
    if getattr(result, "returncode", 0) != 0:
        raise BumpError("uv lock failed")
    lock_after = lock_path.read_text()
    _check_lock_diff(lock_before, lock_after)

    # In production, `uv lock --check` must be a no-op after the bump.
    # Tests inject only the `uv lock` call; the lock-diff guard above proves
    # the same invariant without shelling out.
    if not injected:
        check = subprocess.run(
            ["uv", "lock", "--check"], cwd=root, check=True, capture_output=True, text=True
        )
        if check.returncode != 0:
            raise BumpError("uv lock --check failed after bump")

    _promote_changelog(root, version, today or date.today().isoformat())
    return version


def _local_tags(root: Path) -> set[str]:
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "tag", "--list"],
            check=True,
            capture_output=True,
            text=True,
        )
        return set(out.stdout.splitlines())
    except (OSError, subprocess.CalledProcessError):
        return set()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="X.Y.Z with optional PEP 440 prerelease (rcN, aN, bN)")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="repository root (defaults to the checkout containing this script)",
    )
    args = parser.parse_args(argv)
    try:
        version = bump(args.repo_root, args.version, existing_tags=_local_tags(args.repo_root))
    except (BumpError, OSError, subprocess.CalledProcessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"Bumped to {version}; review the diff, then commit to release/v{version}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
