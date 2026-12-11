DO $$
BEGIN
    RAISE EXCEPTION 'RBAC database security and Owner concurrency correction cannot be rolled back'
        USING ERRCODE = '55000';
END;
$$;
