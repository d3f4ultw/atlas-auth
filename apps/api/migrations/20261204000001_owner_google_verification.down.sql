-- Reverting this migration would restore a Google-only eligibility path that
-- violates the accepted D-008 policy, so this security correction is forward-only.
DO $$
BEGIN
    RAISE EXCEPTION 'Owner Google verification correction cannot be rolled back'
        USING ERRCODE = '55000';
END;
$$;
