# Static analysis dispositions

Review baseline: `17b2dd8`. Paths below are relative to `src/oauth2_server/`.
These are source-level findings, not scanner suppressions or dependency exceptions.
Recheck the cited trust boundary when changing a query, token consumer or route.

## SQL construction — Bandit B608, Semgrep avoid-sqlalchemy-text

`storage/sql.py:44–75,102,204,327–347` and the corresponding CRUD queries:
false positives for SQL injection. Column lists such as `_CLIENT_COLS` derive
from model fields, not request keys. Update columns come from fixed lists such
as `_USER_FIELD_UPDATE_COLS`. `whitelist_col` restricts sort keys to the
resource's allowed columns; `_order` selects literal `ASC` or `DESC`.
Search terms and pagination values use binds (`:pattern`, `:limit`, `:offset`).
`text()` does not sanitize interpolation: keep identifiers allowlisted and
all request values bound, including in new filters.

## JWT handling — Semgrep unverified-jwt-decode

Unverified decoding is not proof of identity. These findings are false positives
for authentication bypass under the following constraints:

- `security.py:47`: `decode_unverified_claims` reads tokens minted locally
  (`services/tokens.py:117`) or matched against stored tokens before use
  (`routes/wellknown.py:358–371`, `routes/introspect.py:190`,
  `routes/token.py:268–280`, `cutover.py:132`). Do not use this helper to
  authenticate an arbitrary bearer string.
- `services/client_assertion.py:119`: the unverified subject selects a candidate
  client only. Verification at line 168 uses the expected algorithm, that
  client's key and the token endpoint audience before accepting the assertion.
- `services/jwt_bearer_grant.py:79`: the untrusted issuer selects configured
  trust material, subject to client permission (327–342). The verified decode
  (161) checks signature, issuer and audience; allowed signing algorithms are
  RS256, ES256 and PS256. Never use a key supplied by the assertion itself.

`security.py:182,189` (Semgrep jwt-python-exposed-data): the RSA key material
and client HMAC secret are signing arguments, not members of the claims payload.
Bandit B105/B106 matches on algorithm names, grant URNs, `Bearer` and token
presence flags are protocol constants or booleans, not embedded credentials.

## Parsing and browser boundaries

- `conformance.py:226,264` (Bandit B506): both YAML reads specify
  `_StrictYamlLoader`, a `yaml.SafeLoader` subclass that also rejects aliases
  and duplicate keys. The generic call name does not imply unsafe constructors.
- `routes/login.py:24,93` (Semgrep python37-compatibility-importlib2): the
  runtime floor is Python 3.12. `importlib.resources` loads a fixed packaged
  template; no backport or request-selected file is involved.
- `templates/login.html:19` (Semgrep django-no-csrf-token): this is not a
  Django form. There is no hidden Django token. The FastAPI POST handler
  (`routes/login.py:114–116`) calls `require_same_origin` (`services/csrf.py:49–71`),
  rejecting malformed or mismatched Origin against the configured issuer and
  disallowed Sec-Fetch-Site values. **Limitation:** requests lacking both headers
  are permitted. The Django rule is inapplicable; this is not a claim that the
  header policy is equivalent to a synchronizer token. Preserve browser headers
  through proxies and reassess if supported clients or cookie policy change.

## Logging and operational review

`routes/admin/clients.py:266` (Semgrep logger-credential-disclosure) logs the
client identifier, not its secret. Exception details can still contain sensitive
data; restrict log access and review exception sources when changing providers.
Social login keeps single-line diagnostics server-side and returns fixed public
errors. ID-token issuance failures likewise return a fixed server error.

Do not generalize these dispositions to all scanner matches. In particular,
`conformance.py:332` (B101) checks an invariant after issuer validation; never
rely on assertions for validation in optimized Python. `routes/logout.py:237`
(B110) is best-effort cleanup, not authorization. The bind address in
`config.py:73` (B104) is a deployment consideration: restrict network exposure
at the service boundary rather than treating a wildcard bind as loopback.
