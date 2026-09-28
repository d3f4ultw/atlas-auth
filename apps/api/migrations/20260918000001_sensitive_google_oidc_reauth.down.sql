DROP INDEX IF EXISTS sensitive_oidc_reauth_transactions_account_idx;
DROP INDEX IF EXISTS sensitive_oidc_reauth_transactions_active_idx;
DROP TABLE IF EXISTS sensitive_oidc_reauth_transactions;

DROP INDEX IF EXISTS sensitive_reauth_challenges_access_visit_generic_idx;
DROP INDEX IF EXISTS sensitive_reauth_challenges_proof_source_generic_idx;

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_proof_shape_check,
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_proof_method_check,
    DROP COLUMN IF EXISTS proof_source_challenge_id,
    DROP COLUMN IF EXISTS proof_verified_at,
    DROP COLUMN IF EXISTS proof_method;
