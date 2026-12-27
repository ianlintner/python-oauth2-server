-- OIDC logout support: an authorization code carries the browser login
-- session's `sid` (BCL-2.2-sid-when-session-required: the sid in the ID token
-- must equal the sid in the back-channel logout token) from the request that
-- issued it through to `/oauth/token` code redemption, and a stored token row
-- keeps that `sid` so a refreshed ID token repeats it. `auth_time` is added
-- here as the shared authorization_codes column; the Python code model and
-- minting path do not carry it yet (child ticket `R-12/2` wires it).
--
-- All three columns are nullable: rows written before this migration have no
-- session facts to carry, and a session without the fact leaves it NULL
-- (omitted from the ID token).
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS auth_time BIGINT;
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS sid TEXT;
ALTER TABLE tokens ADD COLUMN IF NOT EXISTS sid TEXT;
