-- +goose Up
-- Fence issuance and use across incompatible named-source contracts.
SET LOCAL ROLE identity_session_owner;
UPDATE session_auth.policy SET revision=3,rules_hash=decode('6e6c931a40d65094894e66da81b90160edb7677a6029aabaae022a88cc3503f5','hex') WHERE singleton=1;
RESET ROLE;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN
    RAISE EXCEPTION 'explicit login identification policy is forward-only';
END $$;
-- +goose StatementEnd
