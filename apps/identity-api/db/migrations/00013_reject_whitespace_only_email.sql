-- +goose Up
-- PostgreSQL's default btrim removes ASCII spaces only. Match the Unicode
-- White_Space set used by the application without changing stored mailboxes.
ALTER TABLE public.users ADD CONSTRAINT users_email_not_blank
    CHECK (email IS NULL OR length(btrim(email,
        U&'\0009\000A\000B\000C\000D\0020\0085\00A0\1680\2000\2001\2002\2003\2004\2005\2006\2007\2008\2009\200A\2028\2029\202F\205F\3000')) > 0);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'email whitespace constraint migration is forward-only';
END $$;
-- +goose StatementEnd
