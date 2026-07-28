-- 20250708120003_oauth_states.up.sql
--
-- Phase 9: OAuth state storage for CSRF protection in the Google
-- OAuth 2.0 authorization code flow.
--
-- Each row represents a single OAuth initiation. The raw state value
-- is SHA-256 hashed before storage; the plaintext nonce is stored
-- alongside it for the `oauth2` crate's PKCE/state verification.
--
-- `used_at IS NULL` means the state has not yet been consumed.
-- Rows are marked used (never deleted) so a history of initiations
-- is available for audit purposes. Expired rows are filtered out
-- at query-time via `expires_at > NOW()`.
--
-- No `user_id` column — state is anonymous until the callback
-- resolves the user identity.

CREATE TABLE IF NOT EXISTS oauth_states (
  id         UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
  state_hash TEXT         NOT NULL,
  nonce      TEXT         NOT NULL,
  expires_at TIMESTAMPTZ  NOT NULL,
  used_at    TIMESTAMPTZ  NULL,
  created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS oauth_states_state_hash_idx
  ON oauth_states(state_hash);
