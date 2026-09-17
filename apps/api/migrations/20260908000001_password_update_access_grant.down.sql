DROP INDEX IF EXISTS sensitive_reauth_challenges_password_update_idx;

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_recovery_reference_check;

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_access_grant_action_check;

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_password_update_shape_check;

ALTER TABLE sensitive_reauth_challenges
    DROP COLUMN IF EXISTS factor_recovery_code_id;

ALTER TABLE sensitive_reauth_challenges
    DROP COLUMN IF EXISTS access_granted_at;

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_action_check;

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_action_check CHECK (action IN (
        'disable_two_factor',
        'regenerate_recovery_codes',
        'access_two_factor_management'
    ));
