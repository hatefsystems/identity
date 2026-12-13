-- Apply with psql as the deployment migrator on an approved disposable database
-- after migration 20. Supply the distinct, restricted NOINHERIT publisher login.
BEGIN;
GRANT USAGE ON SCHEMA privileged_auth TO :"metadata_role";
GRANT EXECUTE ON FUNCTION privileged_auth.publish_metadata_v1(bigint,bytea,timestamptz,timestamptz,timestamptz)
TO :"metadata_role";
COMMIT;
