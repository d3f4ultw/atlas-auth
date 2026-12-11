-- Reverting would restore Google-based Owner eligibility and remove credential epoch invalidation
DO $$
BEGIN
    RAISE EXCEPTION 'Owner local session and credential epoch correction cannot be rolled back'
        USING ERRCODE = '55000';
END;
$$;
