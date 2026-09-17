-- 20260906000001_sensitive_reauth_page_access.up.sql
-- Extend the existing sensitive re-auth challenge state with the
-- password-verified page-access action. The same server-side row remains
-- bound to the authenticated user and session and expires normally.

ALTER TABLE sensitive_reauth_challenges
    DROP CONSTRAINT IF EXISTS sensitive_reauth_challenges_action_check;

ALTER TABLE sensitive_reauth_challenges
    ADD CONSTRAINT sensitive_reauth_challenges_action_check CHECK (action IN (
        'disable_two_factor',
        'regenerate_recovery_codes',
        'access_two_factor_management'
    ));
