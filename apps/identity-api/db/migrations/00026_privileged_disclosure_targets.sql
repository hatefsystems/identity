-- +goose Up
-- Binds decrypted hold-review history to its own one-use purpose and hold
-- target. Migration 25 remains the authority for every earlier purpose.
-- Unfiltered legal-hold disclosure and transparency artifact bytes stay
-- outside this constraint: those HTTP paths no longer treat an operator
-- target or a fresh parent session as permission to return sealed content.

SET ROLE identity_session_owner;
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_catalog.pg_constraint
        WHERE conrelid = 'privileged_auth.reauthentication'::regclass
          AND conname = 'reauthentication_purpose_check'
          AND pg_catalog.pg_get_constraintdef(oid) LIKE '%legal.transparency.download%'
          AND pg_catalog.pg_get_constraintdef(oid) NOT LIKE '%legal.holds.reviews.read%'
    ) THEN
        RAISE EXCEPTION 'expected migration 25 purpose constraint on privileged_auth.reauthentication';
    END IF;
    ALTER TABLE privileged_auth.reauthentication DROP CONSTRAINT reauthentication_purpose_check;
END $$;
-- +goose StatementEnd

ALTER TABLE privileged_auth.reauthentication
    ADD CONSTRAINT reauthentication_purpose_check CHECK (
        (purpose IS NULL AND target IS NULL AND consumed IS NULL)
        OR (purpose IS NOT NULL AND purpose IN (
                'admin.users.status.write',
                'admin.users.read.pii',
                'admin.users.list.pii',
                'admin.users.lookup.pii',
                'legal.holds.apply',
                'legal.holds.read',
                'legal.holds.release',
                'legal.holds.review',
                'legal.holds.reviews.read',
                'legal.preservation.create',
                'legal.inquiry.lookup',
                'legal.cases.create',
                'legal.cases.read',
                'legal.cases.revise',
                'legal.cases.review',
                'legal.cases.close',
                'legal.cases.response.prepare',
                'legal.cases.response.approve',
                'legal.cases.response.deliver',
                'legal.transparency.prepare',
                'legal.transparency.approve',
                'legal.transparency.download'
            )
            AND target IS NOT NULL AND target <> '00000000-0000-0000-0000-000000000000'
            AND (consumed IS NULL OR (verified IS NOT NULL AND consumed >= verified AND consumed < deadline)))
    );
RESET ROLE;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION privileged_auth.action_allowed(subject uuid, action text, target_id uuid)
RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,pg_temp AS $$
    SELECT privileged_auth.disposable_enrollment_installation()
      AND target_id IS NOT NULL AND target_id <> '00000000-0000-0000-0000-000000000000'
      AND CASE
          WHEN action = 'admin.users.status.write' THEN target_id <> subject
          WHEN action = 'admin.users.read.pii' THEN EXISTS (
              SELECT FROM public.user_roles r
              JOIN public.role_permissions p ON p.role_id = r.role_id
              WHERE r.user_id = subject AND p.permission_id = 'admin.users.read'
          )
          WHEN action = 'admin.users.list.pii' THEN target_id = subject AND EXISTS (
              SELECT FROM public.user_roles r
              JOIN public.role_permissions p ON p.role_id = r.role_id
              WHERE r.user_id = subject AND p.permission_id = 'admin.users.read'
          )
          WHEN action = 'admin.users.lookup.pii' THEN EXISTS (
              SELECT FROM public.user_roles r
              JOIN public.role_permissions p ON p.role_id = r.role_id
              WHERE r.user_id = subject AND p.permission_id = 'admin.users.read'
          )
          WHEN action IN (
              'legal.holds.apply', 'legal.holds.read', 'legal.holds.release',
              'legal.holds.review', 'legal.holds.reviews.read',
              'legal.preservation.create', 'legal.inquiry.lookup',
              'legal.cases.create', 'legal.cases.read', 'legal.cases.revise',
              'legal.cases.review', 'legal.cases.close', 'legal.cases.response.prepare',
              'legal.cases.response.approve', 'legal.cases.response.deliver',
              'legal.transparency.prepare', 'legal.transparency.approve',
              'legal.transparency.download'
          ) THEN true
          ELSE false
      END
      AND EXISTS (
          SELECT FROM public.user_roles r
          JOIN public.role_permissions p ON p.role_id = r.role_id
          WHERE r.user_id = subject
            AND p.permission_id = CASE action
                WHEN 'admin.users.status.write' THEN 'admin.users.status.write'
                WHEN 'admin.users.read.pii' THEN 'admin.users.read.pii'
                WHEN 'admin.users.list.pii' THEN 'admin.users.read.pii'
                WHEN 'admin.users.lookup.pii' THEN 'admin.users.read.pii'
                WHEN 'legal.holds.apply' THEN 'legal.holds.write'
                WHEN 'legal.holds.read' THEN 'legal.holds.read'
                WHEN 'legal.holds.release' THEN 'legal.holds.write'
                WHEN 'legal.holds.review' THEN 'legal.holds.write'
                WHEN 'legal.holds.reviews.read' THEN 'legal.holds.read'
                WHEN 'legal.preservation.create' THEN 'legal.holds.write'
                WHEN 'legal.inquiry.lookup' THEN 'legal.inquiry.lookup'
                WHEN 'legal.cases.create' THEN 'legal.cases.write'
                WHEN 'legal.cases.read' THEN 'legal.cases.read'
                WHEN 'legal.cases.revise' THEN 'legal.cases.write'
                WHEN 'legal.cases.review' THEN 'legal.cases.write'
                WHEN 'legal.cases.close' THEN 'legal.cases.write'
                WHEN 'legal.cases.response.prepare' THEN 'legal.cases.write'
                WHEN 'legal.cases.response.approve' THEN 'legal.responses.approve'
                WHEN 'legal.cases.response.deliver' THEN 'legal.cases.write'
                WHEN 'legal.transparency.prepare' THEN 'legal.transparency.read'
                WHEN 'legal.transparency.approve' THEN 'legal.transparency.approve'
                WHEN 'legal.transparency.download' THEN 'legal.transparency.read'
                ELSE NULL
            END
      );
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION privileged_auth.action_allowed(uuid,text,uuid) FROM PUBLIC;

-- +goose Down
-- +goose StatementBegin
DO $$ BEGIN RAISE EXCEPTION 'migration 26 is forward-only'; END $$;
-- +goose StatementEnd
