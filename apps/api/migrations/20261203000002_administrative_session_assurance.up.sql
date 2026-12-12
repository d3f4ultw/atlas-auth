-- Persist only authentication evidence established by server-side proofs
ALTER TABLE public.users
    ADD COLUMN administrative_security_epoch BIGINT NOT NULL DEFAULT 0,
    ADD CONSTRAINT users_administrative_security_epoch_nonnegative
        CHECK (administrative_security_epoch >= 0);

-- Existing sessions remain unknown because these fields have no backfill
ALTER TABLE public.sessions
    ADD COLUMN primary_authentication_method TEXT,
    ADD COLUMN primary_authentication_verified_at TIMESTAMPTZ,
    ADD COLUMN second_factor_type TEXT,
    ADD COLUMN second_factor_verified_at TIMESTAMPTZ,
    ADD COLUMN administrative_security_epoch BIGINT,
    ADD CONSTRAINT sessions_primary_authentication_method_check
        CHECK (primary_authentication_method IN ('password', 'google')),
    ADD CONSTRAINT sessions_second_factor_type_check
        CHECK (second_factor_type IN ('totp', 'recovery_code')),
    ADD CONSTRAINT sessions_administrative_security_epoch_nonnegative
        CHECK (administrative_security_epoch >= 0);

-- A login challenge carries its original primary proof across requests
ALTER TABLE public.auth_challenges
    ADD COLUMN primary_authentication_method TEXT,
    ADD COLUMN primary_authentication_verified_at TIMESTAMPTZ,
    ADD COLUMN administrative_security_epoch BIGINT,
    ADD CONSTRAINT auth_challenges_primary_authentication_method_check
        CHECK (primary_authentication_method IN ('password', 'google')),
    ADD CONSTRAINT auth_challenges_administrative_security_epoch_nonnegative
        CHECK (administrative_security_epoch >= 0);
