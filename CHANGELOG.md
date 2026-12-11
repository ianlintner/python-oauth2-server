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
  `ghcr.io/ianlintner/python-oauth2-server:latest` with immutable `sha-` tags.

### Security

- Credentials hashed at rest with an explicit operator cutover
  (`python -m oauth2_server.cutover`; see `docs/credential-cutover.md`).
- Single-process state caveats and Front Door origin guard documented in the
  README; deploy with `OAUTH2_WORKERS=1` until those stores gain shared
  persistence.
