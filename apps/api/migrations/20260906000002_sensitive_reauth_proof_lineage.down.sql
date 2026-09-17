-- 20260906000002_sensitive_reauth_proof_lineage.down.sql

DROP INDEX IF EXISTS sensitive_reauth_challenges_proof_source_idx;

ALTER TABLE sensitive_reauth_challenges
    DROP COLUMN IF EXISTS password_proof_source_challenge_id;
