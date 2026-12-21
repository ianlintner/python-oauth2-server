"""Tests for scripts/release/verify_gate.py.

The gate is pure: it receives check-run JSON, checkout files and optional
tag/release facts, and either returns a verified release context or raises
``VerifyError``.  No network, git or GitHub calls occur in the module itself;
the workflow supplies the facts.  Every D4 failure mode has a RED test.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "release" / "verify_gate.py"
SHA = "0123456789abcdef0123456789abcdef01234567"
REQUIRED_CHECKS = ("gate", "db-tests", "conformance", "container-smoke", "gitleaks", "pip-audit")
TRUSTED_RUN = {
    "path": ".github/workflows/ci.yml",
    "check_suite_id": 1,
    "name": "CI",
    "event": "push",
    "head_branch": "main",
    "head_sha": SHA,
    "status": "completed",
    "conclusion": "success",
    "id": 1,
}


def workflow_runs(**overrides):
    run = dict(TRUSTED_RUN)
    run.update(overrides)
    return [run]


SECURITY = workflow_runs(path=".github/workflows/security.yml", check_suite_id=2)


@pytest.fixture(scope="module")
def gate():
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import verify_gate
    finally:
        sys.path.pop(0)
    return verify_gate


def check_runs(
    names_success=REQUIRED_CHECKS, *, failing=(), other_sha=(), extra=(), completion_ids=()
):
    """Build a paginated-shaped check-runs payload.

    ``names_success`` are successful checks on ``SHA``. ``failing`` are checks
    on SHA with ``conclusion: failure``. ``other_sha`` are successful checks
    whose ``head_sha`` is a DIFFERENT commit (must not satisfy the gate).
    ``extra`` are unrelated successful checks on the exact SHA.
    """
    items = []
    for index, name in enumerate(names_success):
        items.append(
            {
                "name": name,
                "status": "completed",
                "conclusion": "success",
                "head_sha": SHA,
                "id": completion_ids[index] if completion_ids else index + 1,
                "completed_at": f"2026-12-11T05:00:{index:02d}Z",
            }
        )
    for name in failing:
        items.append(
            {"name": name, "status": "completed", "conclusion": "failure", "head_sha": SHA}
        )
    for name in other_sha:
        items.append(
            {
                "name": name,
                "status": "completed",
                "conclusion": "success",
                "head_sha": "f" * 40,
            }
        )
    for name in extra:
        items.append(
            {"name": name, "status": "completed", "conclusion": "success", "head_sha": SHA}
        )
    for item in items:
        item["check_suite"] = {"id": 2 if item["name"] in ("gitleaks", "pip-audit") else 1}
    return {"total_count": len(items), "check_runs": items}


@pytest.fixture
def files():
    return {
        "pyproject.toml": '[project]\nname = "oauth2-server"\nversion = "0.1.0"\n',
        "__init__.py": '__version__ = "0.1.0"\nfoo = 1\n',
        "CHANGELOG.md": (
            "# Changelog\n\n"
            "## [Unreleased]\n\n"
            "## [0.1.0] — 2026-12-11\n\n"
            "### Added\n\n"
            "- First release.\n\n"
            "## [0.0.1] — 2026-01-01\n\n"
            "- Older entry.\n"
        ),
    }


def verify(
    gate,
    files,
    version="0.1.0",
    *,
    runs=None,
    tags=(),
    releases=(),
    sha=SHA,
    ancestor=True,
    runs_evidence=None,
    security=SECURITY,
    **kwargs,
):
    return gate.verify(
        security_workflow_runs=security,
        **kwargs,
        version=version,
        sha=sha,
        pyproject=files["pyproject.toml"],
        init=files["__init__.py"],
        changelog=files["CHANGELOG.md"],
        check_runs=runs if runs is not None else check_runs(),
        workflow_runs=workflow_runs() if runs_evidence is None else runs_evidence,
        tags=tags,
        releases=releases,
        sha_is_ancestor_of_main=ancestor,
    )


def test_happy_path(gate, files):
    ctx = verify(gate, files)
    assert ctx.version == "0.1.0"
    assert ctx.sha == SHA
    assert ctx.tag == "v0.1.0"
    assert "First release." in ctx.notes


def test_missing_required_check_fails(gate, files):
    runs = check_runs(names_success=("gate", "db-tests"))
    with pytest.raises(gate.VerifyError, match="conformance"):
        verify(gate, files, runs=runs)


def test_failed_check_fails(gate, files):
    runs = check_runs(names_success=("gate",), failing=("db-tests", "conformance"))
    with pytest.raises(gate.VerifyError) as excinfo:
        verify(gate, files, runs=runs)
    assert "db-tests" in str(excinfo.value)
    assert "conformance" in str(excinfo.value)


def test_success_on_other_sha_does_not_count(gate, files):
    runs = check_runs(names_success=("gate",), other_sha=("db-tests", "conformance"))
    with pytest.raises(gate.VerifyError, match="db-tests|conformance"):
        verify(gate, files, runs=runs)


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_newer_success_in_another_suite_cannot_shadow_push(gate, files, name):
    runs = check_runs()
    push = next(run for run in runs["check_runs"] if run["name"] == name)
    runs["check_runs"].append(
        dict(
            push,
            id=999,
            check_suite={"id": 3},
            started_at="2026-12-11T06:00:00Z",
            completed_at="2026-12-11T06:01:00Z",
        )
    )
    assert verify(gate, files, runs=runs).sha == SHA
    push["conclusion"] = "failure"
    with pytest.raises(gate.VerifyError, match=name):
        verify(gate, files, runs=runs)


@pytest.mark.parametrize("suite_id", [True, 1.0])
def test_check_suite_id_must_be_an_integer(gate, files, suite_id):
    runs = check_runs()
    runs["check_runs"][0]["check_suite"] = {"id": suite_id}
    with pytest.raises(gate.VerifyError, match="gate"):
        verify(gate, files, runs=runs)


def test_success_then_later_failure_on_same_sha_fails(gate, files):
    """A stale success must never authorize a release after a re-run fails."""
    runs = check_runs(names_success=REQUIRED_CHECKS)
    runs["check_runs"].append(
        dict(
            runs["check_runs"][0], conclusion="failure", id=999, completed_at="2026-12-11T06:00:00Z"
        )
    )
    with pytest.raises(gate.VerifyError, match="gate"):
        verify(gate, files, runs=runs)


def test_latest_run_per_name_wins(gate, files):
    """A later green re-run clears an earlier failure on the same SHA."""
    runs = check_runs(names_success=REQUIRED_CHECKS)
    runs["check_runs"].append(
        dict(
            runs["check_runs"][0], conclusion="failure", id=10, completed_at="2026-12-11T04:00:00Z"
        )
    )
    ctx = verify(gate, files, runs=runs)
    assert ctx.tag == "v0.1.0"


def test_pending_check_fails(gate, files):
    runs = check_runs()
    pending = next(run for run in runs["check_runs"] if run["name"] == "conformance")
    pending.update(status="in_progress", conclusion=None, completed_at=None)
    with pytest.raises(gate.VerifyError, match="conformance"):
        verify(gate, files, runs=runs)


def test_paginated_success_is_accepted(gate, files):
    runs = check_runs(names_success=("gate",), extra=REQUIRED_CHECKS[1:])
    ctx = verify(gate, files, runs=runs)
    assert ctx.version == "0.1.0"


def test_version_mismatch_fails(gate, files):
    with pytest.raises(gate.VerifyError, match="version"):
        verify(gate, files, version="0.2.0")


def test_version_sync_drift_fails(gate, files):
    files["__init__.py"] = '__version__ = "0.1.1"\n'
    with pytest.raises(gate.VerifyError, match="__version__|disagree"):
        verify(gate, files)


def test_missing_version_in_pyproject_fails(gate, files):
    files["pyproject.toml"] = '[project]\nname = "oauth2-server"\n'
    with pytest.raises(gate.VerifyError, match="version"):
        verify(gate, files)


def test_existing_tag_fails(gate, files):
    with pytest.raises(gate.VerifyError, match="tag"):
        verify(gate, files, tags=("v0.1.0",))


def test_existing_release_fails(gate, files):
    with pytest.raises(gate.VerifyError, match="release"):
        verify(gate, files, releases=("v0.1.0",))


def test_missing_changelog_section_fails(gate, files):
    files["CHANGELOG.md"] = (
        "# Changelog\n\n## [Unreleased]\n\n## [0.0.1] — 2026-01-01\n\n- Older.\n"
    )
    with pytest.raises(gate.VerifyError, match="CHANGELOG"):
        verify(gate, files)


def test_non_ancestor_sha_fails(gate, files):
    with pytest.raises(gate.VerifyError, match="ancestor"):
        verify(gate, files, ancestor=False)


def test_invalid_version_format_fails(gate, files):
    with pytest.raises(gate.VerifyError, match="version"):
        verify(gate, files, version="not-a-version")


def test_v_prefix_is_normalized(gate, files):
    ctx = verify(gate, files, version="v0.1.0")
    assert ctx.version == "0.1.0"
    assert ctx.tag == "v0.1.0"


def test_prerelease_version(gate, files):
    files["pyproject.toml"] = '[project]\nversion = "0.1.0rc1"\n'
    files["__init__.py"] = '__version__ = "0.1.0rc1"\n'
    files["CHANGELOG.md"] = (
        "# Changelog\n\n## [Unreleased]\n\n## [0.1.0rc1] — 2026-12-11\n\n- RC.\n"
    )
    ctx = verify(gate, files, version="0.1.0rc1")
    assert ctx.version == "0.1.0rc1"
    assert ctx.prerelease is True
    assert "RC." in ctx.notes


def test_final_version_is_not_prerelease(gate, files):
    assert verify(gate, files).prerelease is False


@pytest.mark.parametrize("name", REQUIRED_CHECKS)
def test_check_requires_correct_workflow_suite(gate, files, name):
    runs = check_runs()
    next(r for r in runs["check_runs"] if r["name"] == name)["check_suite"] = {"id": 3}
    with pytest.raises(gate.VerifyError, match=name):
        verify(gate, files, runs=runs)


@pytest.mark.parametrize(
    "override",
    [
        {"head_sha": "b" * 40},
        {"event": "pull_request"},
        {"head_branch": "dev"},
        {"conclusion": "failure"},
    ],
)
def test_security_must_be_green_push_on_main(gate, files, override):
    with pytest.raises(gate.VerifyError, match="security.yml"):
        verify(gate, files, security=[dict(SECURITY[0], **override)])


def test_existing_tag_must_resolve_to_sha_without_release(gate, files):
    args = dict(tags=["v0.1.0"], tag_mode="existing", tag_sha=SHA)
    assert verify(gate, files, **args).tag == "v0.1.0"
    for invalid in (dict(tags=[]), dict(tag_sha="f" * 40), dict(releases=args["tags"])):
        with pytest.raises(gate.VerifyError, match="v0.1.0"):
            verify(gate, files, **(args | invalid))


def test_rehearsal_requires_unreleased_instead_of_version_and_tag(gate, files):
    args = dict(dry_run=True, tags=["v0.1.0"], releases=["v0.1.0"])
    with pytest.raises(gate.VerifyError, match="Unreleased"):
        verify(gate, files, **args)
    files["CHANGELOG.md"] = "## [Unreleased]\n- new\n"
    assert "- new" in verify(gate, files, **args).notes
    assert verify(gate, files, dry_run=True, tag_mode="existing").tag == "v0.1.0"
    for change in (
        dict(ancestor=False),
        dict(sha="bad"),
        dict(security=[]),
        dict(runs_evidence=[]),
    ):
        with pytest.raises(gate.VerifyError):
            verify(gate, files, dry_run=True, **change)
    for name in REQUIRED_CHECKS:
        runs = check_runs(names_success=set(REQUIRED_CHECKS) - {name})
        with pytest.raises(gate.VerifyError, match=name):
            verify(gate, files, dry_run=True, runs=runs)
    files["__init__.py"] = '__version__ = "0.0.1"'
    with pytest.raises(gate.VerifyError, match="drift"):
        verify(gate, files, dry_run=True)


def test_prerelease_output_in_cli(tmp_path: Path, gate, files):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "pyproject.toml").write_text('[project]\nversion = "0.1.0a1"\n')
    (root / "src" / "oauth2_server").mkdir(parents=True)
    (root / "src" / "oauth2_server" / "__init__.py").write_text('__version__ = "0.1.0a1"\n')
    (root / "CHANGELOG.md").write_text("## [0.1.0a1]\n\n- alpha\n")
    (root / "checks.json").write_text(json.dumps(check_runs()))
    (root / "workflow-runs.json").write_text(json.dumps({"workflow_runs": workflow_runs()}))
    (root / "security.json").write_text(json.dumps({"workflow_runs": SECURITY}))
    (tmp_path / "tags.txt").touch()
    (tmp_path / "releases.txt").touch()
    out = tmp_path / "out.txt"
    rc = gate.main(
        [
            "--repo-root",
            str(root),
            "--version",
            "0.1.0a1",
            "--sha",
            SHA,
            "--check-runs",
            str(root / "checks.json"),
            "--workflow-runs",
            str(root / "workflow-runs.json"),
            "--security-workflow-runs",
            str(root / "security.json"),
            "--tags-file",
            str(tmp_path / "tags.txt"),
            "--releases-file",
            str(tmp_path / "releases.txt"),
            "--ancestor",
            "true",
            "--github-output",
            str(out),
            "--notes-file",
            str(tmp_path / "notes.md"),
        ]
    )
    assert rc == 0
    assert "prerelease=true" in out.read_text()


def test_notes_include_artifacts_table(gate, files):
    ctx = verify(gate, files)
    assert "## Artifacts" in ctx.notes
    assert "ghcr.io/ianlintner/python-oauth2-server:0.1.0" in ctx.notes
    assert "ghcr.io/ianlintner/python-oauth2-server:sha-" + SHA in ctx.notes
    assert SHA in ctx.notes
    assert "sha256:" in ctx.notes
    assert "Run" in ctx.notes or "run" in ctx.notes


def test_notes_stop_at_next_release(gate, files):
    ctx = verify(gate, files)
    assert "First release." in ctx.notes
    assert "Older entry." not in ctx.notes


def test_notes_digest_placeholder_is_replaced(gate, files):
    ctx = gate.render_notes(
        ctx=verify(gate, files), digest="sha256:abc123", run_url="https://example/run"
    )
    assert "sha256:abc123" in ctx
    assert "https://example/run" in ctx
    assert "@sha256:DEPLOY_DIGEST" not in ctx


def test_cli_writes_outputs(tmp_path: Path, gate, files):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "pyproject.toml").write_text(files["pyproject.toml"])
    (root / "src" / "oauth2_server").mkdir(parents=True)
    (root / "src" / "oauth2_server" / "__init__.py").write_text(files["__init__.py"])
    (root / "CHANGELOG.md").write_text(files["CHANGELOG.md"])
    (root / "checks.json").write_text(json.dumps(check_runs()))
    (root / "workflow-runs.json").write_text(json.dumps({"workflow_runs": workflow_runs()}))
    (root / "security.json").write_text(json.dumps({"workflow_runs": SECURITY}))
    (tmp_path / "tags.txt").touch()
    (tmp_path / "releases.txt").touch()
    out = tmp_path / "outputs.txt"
    notes = tmp_path / "notes.md"
    rc = gate.main(
        [
            "--repo-root",
            str(root),
            "--version",
            "0.1.0",
            "--sha",
            SHA,
            "--check-runs",
            str(root / "checks.json"),
            "--workflow-runs",
            str(root / "workflow-runs.json"),
            "--security-workflow-runs",
            str(root / "security.json"),
            "--tags-file",
            str(tmp_path / "tags.txt"),
            "--releases-file",
            str(tmp_path / "releases.txt"),
            "--ancestor",
            "true",
            "--digest",
            "sha256:deadbeef",
            "--run-url",
            "https://example/run/1",
            "--github-output",
            str(out),
            "--notes-file",
            str(notes),
        ]
    )
    assert rc == 0
    outputs = out.read_text()
    assert "version=0.1.0" in outputs
    assert f"sha={SHA}" in outputs
    assert "tag=v0.1.0" in outputs
    assert "sha256:deadbeef" in notes.read_text()


def test_check_runs_collector_merges_pages(tmp_path: Path):
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import collect_check_runs
    finally:
        sys.path.pop(0)
    source = tmp_path / "pages.json"
    source.write_text(
        json.dumps({"name": "gate", "head_sha": SHA, "conclusion": "success"})
        + "\n\n"
        + json.dumps({"name": "db-tests", "head_sha": SHA, "conclusion": "success"})
        + "\n"
        + json.dumps({"name": "conformance", "head_sha": SHA, "conclusion": "success"})
        + "\n"
    )
    target = tmp_path / "merged.json"
    assert collect_check_runs.main([str(source), str(target)]) == 0
    merged = json.loads(target.read_text())
    assert [run["name"] for run in merged["check_runs"]] == ["gate", "db-tests", "conformance"]
    assert merged["total_count"] == 3


def test_check_runs_collector_rejects_invalid_page(tmp_path: Path):
    sys.path.insert(0, str(SCRIPT.parent))
    try:
        import collect_check_runs
    finally:
        sys.path.pop(0)
    source = tmp_path / "pages.json"
    source.write_text('{"name": "gate"}\nnot-json\n')
    assert collect_check_runs.main([str(source), str(tmp_path / "merged.json")]) == 1


def test_render_notes_only_cli_skips_gates(tmp_path: Path, gate, files):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "pyproject.toml").write_text(files["pyproject.toml"])
    (root / "src").mkdir()
    (root / "CHANGELOG.md").write_text(files["CHANGELOG.md"])
    # No check-runs file, no pyproject/__init__ version checks: the full gate
    # already ran in `verify`. This path must still render digest + run URL.
    out = tmp_path / "outputs.txt"
    notes = tmp_path / "notes.md"
    rc = gate.main(
        [
            "--repo-root",
            str(root),
            "--version",
            "0.1.0",
            "--sha",
            SHA,
            "--ancestor",
            "true",
            "--render-notes-only",
            "--digest",
            "sha256:abcdef",
            "--run-url",
            "https://example/run/2",
            "--github-output",
            str(out),
            "--notes-file",
            str(notes),
        ]
    )
    assert rc == 0
    rendered = notes.read_text()
    assert "sha256:abcdef" in rendered
    assert "https://example/run/2" in rendered
    assert "First release." in rendered


def test_full_gate_requires_check_runs(tmp_path: Path, gate, files):
    root = tmp_path / "repo"
    root.mkdir()
    (root / "pyproject.toml").write_text(files["pyproject.toml"])
    (root / "src" / "oauth2_server").mkdir(parents=True)
    (root / "src" / "oauth2_server" / "__init__.py").write_text(files["__init__.py"])
    (root / "CHANGELOG.md").write_text(files["CHANGELOG.md"])
    assert (
        gate.main(
            [
                "--repo-root",
                str(root),
                "--version",
                "0.1.0",
                "--sha",
                SHA,
                "--ancestor",
                "true",
                "--github-output",
                str(tmp_path / "out.txt"),
                "--notes-file",
                str(tmp_path / "notes.md"),
            ]
        )
        == 1
    )
