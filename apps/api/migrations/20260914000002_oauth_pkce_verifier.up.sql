-- Store each authorization-code verifier encrypted at rest.
-- Historical rows cannot be backfilled because their verifier was never
-- generated or retained.

ALTER TABLE oauth_states
  ADD COLUMN pkce_verifier_encrypted TEXT NOT NULL DEFAULT '';

-- Make every pre-PKCE pending attempt unusable before the new binary can
-- accept callbacks. No verifier is fabricated for historical rows.
UPDATE oauth_states
SET used_at = NOW()
WHERE used_at IS NULL;

-- Every future insert must provide the encrypted verifier explicitly.
ALTER TABLE oauth_states
  ALTER COLUMN pkce_verifier_encrypted DROP DEFAULT;
