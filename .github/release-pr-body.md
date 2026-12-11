## Release version bump

This PR is phase 1 of the PR-gated release flow. It contains only:

- `pyproject.toml`, `src/oauth2_server/__init__.py`, `uv.lock` version bump
- `CHANGELOG.md` promotion of `## [Unreleased]` into a dated release section

No source behavior changes. No tag or GitHub Release is created here. After
this PR merges, the owner dispatches phase 2 (`release.yml`) from the merged
main commit to tag and publish the versioned OCI image.

Owner: approve only after `gate`, `min-deps`, `db-tests` and `conformance` are
green on this exact head.
