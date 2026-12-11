"""Round-2 helper unit tests: registry absence, tag digests, CI evidence."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "release"))
import check_tag_digests  # noqa: E402
import confirm_absent  # noqa: E402
import select_ci_run  # noqa: E402

SHA = "0123456789abcdef0123456789abcdef01234567"
DIGEST = "sha256:" + "a" * 64


def _run(**overrides):
    run = {
        "id": 1,
        "name": "CI",
        "event": "push",
        "head_sha": SHA,
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
        "created_at": "2026-12-11T05:00:00Z",
    }
    run.update(overrides)
    return run


def test_absent_confirmed_for_manifest_unknown():
    assert confirm_absent.is_absent("Error: manifest unknown\n") is True


def test_absent_not_confirmed_for_timeout():
    assert confirm_absent.is_absent("Error: context deadline exceeded\n") is False


def test_absent_not_confirmed_for_auth_error():
    assert confirm_absent.is_absent("Error: unauthorized: authentication required\n") is False


def test_absent_not_confirmed_for_success_text():
    assert confirm_absent.is_absent("Name: ghcr.io/x\nDigest: sha256:abc\n") is False


def test_check_tag_digests_accepts_matching_bare_tags(tmp_path: Path):
    text = f"Name: ghcr.io/x\nDigest: {DIGEST}\n"
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text(text)
    b.write_text(text)
    assert check_tag_digests.main([str(a), str(b), DIGEST]) == 0


def test_check_tag_digests_rejects_mismatched_tag(tmp_path: Path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text(f"Digest: {DIGEST}\n")
    b.write_text("Digest: sha256:" + "b" * 64 + "\n")
    assert check_tag_digests.main([str(a), str(b), DIGEST]) == 1


def test_select_ci_run_picks_newest_trusted(tmp_path: Path):
    old = _run(id=1, created_at="2026-12-11T04:00:00Z")
    new = _run(id=2, created_at="2026-12-11T06:00:00Z")
    source = tmp_path / "runs.ndjson"
    source.write_text("\n".join(json.dumps(x) for x in [old, new]) + "\n")
    out = tmp_path / "trusted.json"
    assert select_ci_run.main([str(source), SHA, str(out)]) == 0
    assert json.loads(out.read_text())["workflow_runs"][0]["id"] == 2


def test_select_ci_run_rejects_pull_request_evidence(tmp_path: Path):
    source = tmp_path / "runs.ndjson"
    source.write_text(json.dumps(_run(event="pull_request")) + "\n")
    assert select_ci_run.main([str(source), SHA, str(tmp_path / "out.json")]) == 1


def test_select_ci_run_rejects_other_sha(tmp_path: Path):
    source = tmp_path / "runs.ndjson"
    source.write_text(json.dumps(_run(head_sha="f" * 40)) + "\n")
    assert select_ci_run.main([str(source), SHA, str(tmp_path / "out.json")]) == 1
