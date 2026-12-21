# Changelog

All notable changes to this project are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project does not yet publish releases: the first release will be made through
the PR-gated process described in [README.md](README.md#releases).

Only the summary lines below are listed here; see the README's phase sections
and `docs/plans/` for the full feature and divergence detail.

## [Unreleased]

### Added

- OAuth2/OIDC authorization server ported from `rust-oauth2-server`: core and
  hybrid flows, refresh tokens, device flow, PAR (RFC 9126), DPoP (RFC 9449),
  RAR (RFC 9396), token exchange (RFC 8693), JWT client authentication
  (RFC 7523), resource indicators (RFC 8707), user consent and login UI.
- Admin JSON API with RBAC, denylist and audit log, OIDC logout (front- and
  back-channel), RS256 key rotation with JWKS, and optional social login.
- Prometheus metrics, health/readiness endpoints, rate limiting, resilience
  middleware, event bus, and a MongoDB storage backend alongside SQL.
- Mutual-TLS client authentication, certificate-bound tokens, verified-email
  social account linking, claims-request handling and atomic refresh rotation.
- Black-box conformance runner integration pinned by contract SHA; see
  `conformance.yaml` and `conformance/`.
- Production OCI image published from `main` to
  `ghcr.io/ianlintner/python-oauth2-server:latest` with short `sha-` tags.
- Owner-tagged release workflow: amd64/arm64 images, wheel and source archive,
  SPDX inventories, SHA256SUMS and build provenance. Manual runs only rehearse.
- `oauth2-migrate` status/apply commands, packaged SQL migrations, explicit
  baseline adoption for verified SQL schemas, and migration checksum checks.

### Protocol changes (R-10 / R-11)

- Accept multiple validated `resource` form parameters on supported token
  grants and return multiple audiences. Advertise `resource_metadata` on
  UserInfo authentication challenges. Unauthenticated JWT introspection
  requests return HTTP 400. Exercise mTLS on a conformance-only loopback listener.
- Reject missing `response_type`, mixed client authentication methods and
  cross-client revocation (HTTP 400). Add `resource` and `hardening` to the
  stable conformance profiles checked by CI.

### Upgrade notes

- Back up the database and test on a copy before stopping writers. Check
  `oauth2-migrate status --json` before applying changes. Do not assume a
  shared schema or automatically baseline a legacy installation.
- V27 requires existing users to sign in again. After migration through V28,
  check for legacy credentials and complete the [offline cutover](docs/credential-cutover.md)
  before starting the new server. Roll back using the backup and prior binary.

### Security

- Credentials hashed at rest with an explicit operator cutover
  (`python -m oauth2_server.cutover`; see `docs/credential-cutover.md`).
- Single-process state caveats and Front Door origin guard documented in the
  README; deploy with `OAUTH2_WORKERS=1` until those stores gain shared
  persistence.
