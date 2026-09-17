DROP INDEX IF EXISTS sensitive_reauth_challenges_access_visit_idx;

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_visit_expires_action_check;

ALTER TABLE sensitive_reauth_challenges
    DROP COLUMN IF EXISTS visit_expires_at;
