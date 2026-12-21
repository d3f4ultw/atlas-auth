-- Remove only the browser-binding column; preserve OAuth state history.
ALTER TABLE oauth_states
  DROP COLUMN browser_proof_hash;
