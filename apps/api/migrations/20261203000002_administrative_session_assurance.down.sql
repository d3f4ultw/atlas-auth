-- Do not discard security state that has been used after this migration
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.users WHERE administrative_security_epoch <> 0)
       OR EXISTS (
           SELECT 1 FROM public.sessions
           WHERE primary_authentication_method IS NOT NULL
              OR primary_authentication_verified_at IS NOT NULL
              OR second_factor_type IS NOT NULL
              OR second_factor_verified_at IS NOT NULL
              OR administrative_security_epoch IS NOT NULL
       )
       OR EXISTS (
           SELECT 1 FROM public.auth_challenges
           WHERE primary_authentication_method IS NOT NULL
              OR primary_authentication_verified_at IS NOT NULL
              OR administrative_security_epoch IS NOT NULL
       ) THEN
        RAISE EXCEPTION 'administrative security state cannot be discarded';
    END IF;
END;
$$;

ALTER TABLE public.auth_challenges
    DROP COLUMN administrative_security_epoch,
    DROP COLUMN primary_authentication_verified_at,
    DROP COLUMN primary_authentication_method;

ALTER TABLE public.sessions
    DROP COLUMN administrative_security_epoch,
    DROP COLUMN second_factor_verified_at,
    DROP COLUMN second_factor_type,
    DROP COLUMN primary_authentication_verified_at,
    DROP COLUMN primary_authentication_method;

ALTER TABLE public.users
    DROP COLUMN administrative_security_epoch;
