"""Audit effective release jobs (including YAML aliases), not comments."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1] / ".github/workflows"
WF = yaml.safe_load((ROOT / "release.yml").read_text())
JOBS = WF["jobs"]
LIVE = "needs.verify.outputs.dry_run != 'true' && needs.verify.outputs.dry_run == 'false' && github.event_name == 'push'"


def inputs(job, action):
    (step,) = [s for s in JOBS[job]["steps"] if s.get("uses", "").split("@")[0] == action]
    return step["with"]


def script(job):
    return "\n".join(step.get("run", "") for step in JOBS[job]["steps"])


def test_owner_tags_only_and_manual_preview():
    # PyYAML interprets the unquoted YAML 1.1 key `on` as True.
    assert WF[True] == {"push": {"tags": ["v*"]}, "workflow_dispatch": None}
    assert "github.actor == github.repository_owner" in JOBS["verify"]["if"]
    assert "refs/heads/main" in JOBS["verify"]["if"]
    preview = yaml.safe_load((ROOT / "release-pr.yml").read_text())
    assert set(preview[True]) == {"workflow_dispatch"}
    assert "write" not in str(preview) and "gh pr create" not in str(preview)


def test_exact_push_evidence_and_existing_tag():
    run = script("verify")
    for marker in (
        "git merge-base --is-ancestor",
        "ci.yml security.yml",
        "event=push&branch=main&head_sha=$GITHUB_SHA",
        "select_ci_run.py",
        "--security-workflow-runs security.yml.json",
        "--tag-mode existing",
        "--tag-sha",
        "--dry-run",
        "--releases-file",
    ):
        assert marker in run
    assert JOBS["verify"]["outputs"]["dry_run"] == "${{ steps.gate.outputs.dry_run }}"


def test_rehearsal_cannot_publish():
    assert WF["permissions"] == {"contents": "read"}
    assert WF["env"]["DOCKER_BUILD_RECORD_UPLOAD"] == "false"
    dry = {"verify", "publish-dry-run", "build-wheel-dry-run"}
    assert set(JOBS) == dry | {"build-wheel", "publish", "release"}
    for name in dry:
        job = JOBS[name]
        assert "environment" not in job and set(job["permissions"].values()) == {"read"}
        if name != "verify":
            assert job["if"] == "needs.verify.outputs.dry_run == 'true'"
            assert job["permissions"] == {"contents": "read"}
        for forbidden in (
            "login-action",
            "actions/attest",
            "actions/upload",
            "gh release create",
            "git push",
            "docker push",
            "type=gha",
        ):
            assert forbidden not in str(job)
    for name in set(JOBS) - dry:
        assert JOBS[name]["if"] == LIVE
        assert "verify" in JOBS[name]["needs"]
    for name, scope in (("publish", "packages"), ("release", "contents")):
        assert JOBS[name]["environment"] == "release"
        for permission in (scope, "id-token", "attestations"):
            assert JOBS[name]["permissions"][permission] == "write"


def test_multiarch_and_digest_attestation():
    for name in ("publish-dry-run", "publish"):
        build = inputs(name, "docker/build-push-action")
        assert build["push"] is (name == "publish")
        assert build["platforms"] == "linux/amd64,linux/arm64"
        assert build["sbom"] is True and build["provenance"] == "mode=max"
        assert "type=gha" not in str(JOBS[name])
        assert ":latest" not in str(build)
    assert "type=oci" in inputs("publish-dry-run", "docker/build-push-action")["outputs"]
    assert "check_tag_digests.py" in script("publish")
    assert "SPDX" in script("publish")
    attest = inputs("publish", "actions/attest-build-provenance")
    assert attest["subject-digest"] == "${{ steps.push.outputs.digest }}"
    assert attest["push-to-registry"] is True


def test_smoked_distributions_and_attested_assets():
    for name in ("build-wheel-dry-run", "build-wheel"):
        for marker in ("uv build", "smoke_wheel(", "dist/*.tar.gz", "oauth2-migrate"):
            assert marker in script(name)
        sbom = inputs(name, "anchore/sbom-action")
        assert sbom["format"] == "spdx-json"
        assert sbom["upload-artifact"] is False and sbom["upload-release-assets"] is False
    assert inputs("build-wheel", "actions/upload-artifact")["path"] == "dist/"
    assert inputs("release", "actions/attest-build-provenance")["subject-path"] == "dist/*"
    run = script("release")
    assert "sha256sum -- *.whl *.tar.gz *.spdx.json > SHA256SUMS.txt" in run
    assert 'gh release create "$TAG" --verify-tag' in run and "dist/*" in run
    assert "--prerelease --latest=false" in run
