-- +goose Up
-- Establish generation identity without importing any earned/replay evidence.
INSERT INTO session_auth.factor_generation(account,generation,enabled)
SELECT id,1,is_mfa_enabled FROM public.users
WHERE is_mfa_enabled OR mfa_totp_secret_encrypted IS NOT NULL
ON CONFLICT (account) DO NOTHING;
SET LOCAL ROLE identity_session_owner;
UPDATE session_auth.policy SET revision=2,rules_hash=decode('aaae37dcd854d8c1cb7886f4ab5900489dbe5801412abab350ac64a338cff7ac','hex') WHERE singleton=1;
RESET ROLE;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'TOTP generation migration is forward-only';
END $$;
-- +goose StatementEnd
