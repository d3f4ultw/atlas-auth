-- Schema rollback only. OAuth must remain disabled before this is applied.
ALTER TABLE oauth_states
  DROP COLUMN pkce_verifier_encrypted;
