-- 20260906000001_sensitive_reauth_page_access.down.sql

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_action_check;

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_action_check CHECK (action IN (
        'disable_two_factor',
        'regenerate_recovery_codes'
    ));
