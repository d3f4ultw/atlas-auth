-- Bind each new OAuth state to a fresh browser-held proof hash.
-- Existing rows predate browser proofs and cannot be backfilled safely.

ALTER TABLE oauth_states
  ADD COLUMN browser_proof_hash TEXT NOT NULL DEFAULT '';

-- Preserve OAuth history, but make every legacy pending attempt unusable
-- before the new BFF/AuthServer pair is enabled.
UPDATE oauth_states
SET used_at = NOW()
WHERE used_at IS NULL;

-- New rows must provide their proof hash explicitly.
ALTER TABLE oauth_states
  ALTER COLUMN browser_proof_hash DROP DEFAULT;
