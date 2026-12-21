"""Round-2 review finding tests appended to the existing gate suite."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "release"))
import select_ci_run  # noqa: E402
import verify_gate  # noqa: E402


def test_select_security_rejects_stale_or_wrong_workflow():
    good = dict(_trusted_run(), path=".github/workflows/security.yml")
    newer = dict(good, id=2, status="queued", conclusion=None)
    assert select_ci_run.select([good, newer], SHA, "security.yml") is None
    assert select_ci_run.select([good], SHA, "ci.yml") is None
    assert select_ci_run.select([good], SHA, "security.yml") == good


SHA = "0123456789abcdef0123456789abcdef01234567"


def _gate():
    return verify_gate


def _files():
    return {
        "pyproject.toml": '[project]\nversion = "0.1.0"\n',
        "__init__.py": '__version__ = "0.1.0"\n',
        "CHANGELOG.md": "## [0.1.0]\n\n- first\n",
    }


def _runs():
    return {
        "check_runs": [
            {
                "name": name,
                "status": "completed",
                "conclusion": "success",
                "head_sha": SHA,
                "id": i + 1,
                "check_suite": {"id": 2 if name in ("gitleaks", "pip-audit") else 1},
                "completed_at": f"2026-12-11T05:00:0{i}Z",
            }
            for i, name in enumerate(verify_gate.REQUIRED_CHECKS)
        ]
    }


def _security():
    return [dict(_trusted_run(), path=".github/workflows/security.yml", check_suite_id=2)]


def _trusted_run():
    return {
        "path": ".github/workflows/ci.yml",
        "check_suite_id": 1,
        "name": "CI",
        "event": "push",
        "head_branch": "main",
        "head_sha": SHA,
        "status": "completed",
        "conclusion": "success",
        "id": 1,
        "created_at": "2026-12-11T05:00:00Z",
        "updated_at": "2026-12-11T05:10:00Z",
        "html_url": "https://example/run/1",
    }


@pytest.mark.parametrize(
    ("status", "started"), [("queued", None), ("in_progress", "2026-12-11T07:00:00Z")]
)
def test_unfinished_latest_attempt_blocks_even_with_older_success(status, started):
    """Round 2: newest attempt must be selected before filtering by status."""
    runs = _runs()
    runs["check_runs"].append(
        {
            "name": "gate",
            "check_suite": {"id": 1},
            "status": status,
            "conclusion": None,
            "head_sha": SHA,
            "id": 999,
            "completed_at": None,
            "started_at": started,
        }
    )
    with pytest.raises(verify_gate.VerifyError, match="gate"):
        verify_gate.verify(
            version="0.1.0",
            sha=SHA,
            pyproject=_files()["pyproject.toml"],
            init=_files()["__init__.py"],
            changelog=_files()["CHANGELOG.md"],
            check_runs=runs,
            workflow_runs=[_trusted_run()],
            sha_is_ancestor_of_main=True,
            security_workflow_runs=_security(),
        )


def test_missing_workflow_run_evidence_fails_closed():
    """Round 2: check runs alone cannot prove they came from CI on main."""
    with pytest.raises(verify_gate.VerifyError, match="workflow run"):
        verify_gate.verify(
            version="0.1.0",
            sha=SHA,
            pyproject=_files()["pyproject.toml"],
            init=_files()["__init__.py"],
            changelog=_files()["CHANGELOG.md"],
            check_runs=_runs(),
            sha_is_ancestor_of_main=True,
            security_workflow_runs=_security(),
            workflow_runs=[],
        )


def test_pull_request_workflow_run_does_not_satisfy_gate():
    """Round 2: pull_request CI cannot substitute for a push on merged main."""
    run = _trusted_run()
    run["event"] = "pull_request"
    with pytest.raises(verify_gate.VerifyError, match="push"):
        verify_gate.verify(
            version="0.1.0",
            sha=SHA,
            pyproject=_files()["pyproject.toml"],
            init=_files()["__init__.py"],
            changelog=_files()["CHANGELOG.md"],
            check_runs=_runs(),
            sha_is_ancestor_of_main=True,
            security_workflow_runs=_security(),
            workflow_runs=[run],
        )


def test_workflow_run_on_other_sha_does_not_satisfy_gate():
    run = _trusted_run()
    run["head_sha"] = "f" * 40
    with pytest.raises(verify_gate.VerifyError, match="workflow run"):
        verify_gate.verify(
            version="0.1.0",
            sha=SHA,
            pyproject=_files()["pyproject.toml"],
            init=_files()["__init__.py"],
            changelog=_files()["CHANGELOG.md"],
            check_runs=_runs(),
            sha_is_ancestor_of_main=True,
            security_workflow_runs=_security(),
            workflow_runs=[run],
        )


def test_success_with_trusted_push_run_is_accepted():
    ctx = verify_gate.verify(
        version="0.1.0",
        sha=SHA,
        pyproject=_files()["pyproject.toml"],
        init=_files()["__init__.py"],
        changelog=_files()["CHANGELOG.md"],
        check_runs=_runs(),
        sha_is_ancestor_of_main=True,
        security_workflow_runs=_security(),
        workflow_runs=[_trusted_run()],
    )
    assert ctx.tag == "v0.1.0"


def test_failed_workflow_run_blocks():
    run = _trusted_run()
    run["conclusion"] = "failure"
    with pytest.raises(verify_gate.VerifyError, match="CI"):
        verify_gate.verify(
            version="0.1.0",
            sha=SHA,
            pyproject=_files()["pyproject.toml"],
            init=_files()["__init__.py"],
            changelog=_files()["CHANGELOG.md"],
            check_runs=_runs(),
            sha_is_ancestor_of_main=True,
            security_workflow_runs=_security(),
            workflow_runs=[run],
        )
