-- OIDC logout / auth_time support: an authorization code must carry the
-- browser session's `sid` (BCL-2.2-sid-when-session-required: the sid in the
-- ID token must equal the sid in the back-channel logout token) and the
-- authentication time (`OIDC-3.1.2.1-auth-time-claim`) from the login session
-- of the request that issued it, through to `/oauth/token` code redemption.
--
-- Both columns are nullable: codes issued before this migration have no
-- session facts to carry, and a request whose session predates the stamps
-- simply leaves them NULL (omitted from the ID token).
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS auth_time BIGINT;
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS sid TEXT;
