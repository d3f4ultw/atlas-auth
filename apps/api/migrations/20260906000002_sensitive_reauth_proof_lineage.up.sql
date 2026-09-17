-- 20260906000002_sensitive_reauth_proof_lineage.up.sql
-- Link mutation challenges that inherit password proof to their
-- access_two_factor_management source challenge. The source remains the
-- server-side authority for expiry and revocation checks.

ALTER TABLE sensitive_reauth_challenges
    ADD COLUMN password_proof_source_challenge_id UUID NULL
        REFERENCES sensitive_reauth_challenges (id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS sensitive_reauth_challenges_proof_source_idx
    ON sensitive_reauth_challenges (password_proof_source_challenge_id)
    WHERE password_proof_source_challenge_id IS NOT NULL;
