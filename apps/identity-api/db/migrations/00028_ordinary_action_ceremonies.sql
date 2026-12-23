-- +goose Up
-- Ordinary action ceremonies use the existing bounded attempt/retention ledger,
-- but can never become primary evidence or produce a login session.
SET LOCAL ROLE identity_session_owner;
ALTER TABLE session_auth.attempt DROP CONSTRAINT attempt_flow_check,
    ADD CHECK (flow IN ('password','named','discoverable','decoy','privileged','ordinary_stepup','ordinary_registration')),
    ADD CHECK (flow NOT IN ('ordinary_stepup','ordinary_registration') OR
        account IS NOT NULL AND version IS NOT NULL AND challenge_hash IS NOT NULL AND
        state IN ('open','verifying','rejected'));
RESET ROLE;

-- The immutable reference is optional for existing non-SQL regression paths.
-- SQL maintenance requires it and never accepts a legacy pending row.
ALTER TABLE public.mfa_totp_enrollments ADD COLUMN sql_authority bytea
    CHECK (sql_authority IS NULL OR octet_length(sql_authority) BETWEEN 1 AND 4096);
ALTER TABLE public.contact_change_attempts ADD COLUMN sql_authority bytea
    CHECK (sql_authority IS NULL OR octet_length(sql_authority) BETWEEN 1 AND 4096);

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'ordinary action ceremony migration is forward-only';
END $$;
-- +goose StatementEnd
