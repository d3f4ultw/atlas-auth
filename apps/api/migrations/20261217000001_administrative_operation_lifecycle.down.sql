LOCK TABLE public.administrative_operation_lifecycle IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.administrative_operation_lifecycle) THEN
        RAISE EXCEPTION 'cannot remove administrative operation lifecycle rows'
            USING ERRCODE = '55000';
    END IF;
END;
$$;

DROP TABLE public.administrative_operation_lifecycle;
