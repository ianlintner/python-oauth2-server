"""Guard D8: the project version must have exactly one source of truth."""

from __future__ import annotations

import re
from pathlib import Path

import oauth2_server

ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_version_matches_package_version() -> None:
    pyproject = (ROOT / "pyproject.toml").read_text()
    match = re.search(r'^version = "([^"]+)"', pyproject, re.M)
    assert match is not None, "pyproject.toml has no [project] version"
    assert match.group(1) == oauth2_server.__version__


def test_uv_lock_project_version_matches_package_version() -> None:
    lock = (ROOT / "uv.lock").read_text()
    match = re.search(r'\[\[package\]\]\nname = "oauth2-server"\nversion = "([^"]+)"', lock, re.M)
    assert match is not None, "uv.lock has no oauth2-server project entry"
    assert match.group(1) == oauth2_server.__version__
