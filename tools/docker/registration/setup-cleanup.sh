#!/bin/sh
# Explicit development-only provisioning of restricted local logins.
set -eu
fail() { echo 'Registration cleanup setup failed; check local database access and the dedicated role configuration.' >&2; exit 1; }
fail_birth() {
  echo 'Registration API setup refused. Verify migration 30, the restricted identity_registration_api login and the owner/API-only ACL on public.record_registration_contacts_v1(uuid), then rerun registration-setup.' >&2
  exit 1
}
[ "${APP_ENV:-}" = development ] && [ "${PGHOST:-}" = postgres ] && [ "${PGDATABASE:-}" = identity ] && [ "${PGUSER:-}" = identity ] || fail
valid_password() {
  case "$1" in ''|*[!A-Za-z0-9_-]*) return 1;; esac
  [ "${#1}" -ge 32 ] && [ "${#1}" -le 128 ]
}
registration_password=${REGISTRATION_CLEANUP_PASSWORD:-}
contact_password=${CONTACT_ADMISSION_CLEANUP_PASSWORD:-}
api_password=${REGISTRATION_API_PASSWORD:-}
valid_password "$registration_password" && valid_password "$contact_password" && valid_password "$api_password" || fail
[ "$registration_password" != "$contact_password" ] && [ "$registration_password" != "$api_password" ] && [ "$contact_password" != "$api_password" ] || fail
export PGCONNECT_TIMEOUT=5
# No private value is interpolated into SQL or command arguments. psql's
# \password encrypts the secret before sending ALTER ROLE to PostgreSQL.
exists=$(psql -X -v ON_ERROR_STOP=1 -Atc "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='identity_registration_cleanup')" 2>/dev/null) || fail
if [ "$exists" != t ]; then
  psql -X -v ON_ERROR_STOP=1 >/dev/null 2>&1 <<'SQL' || fail
BEGIN;
CREATE ROLE identity_registration_cleanup NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO identity_registration_cleanup;
GRANT SELECT,DELETE ON public.registration_attempts TO identity_registration_cleanup;
GRANT SELECT ON public.legal_holds TO identity_registration_cleanup;
COMMIT;
SQL
  printf '%s\n%s\n' "$registration_password" "$registration_password" | psql -X -v ON_ERROR_STOP=1 -c '\password identity_registration_cleanup' >/dev/null 2>&1 || fail
  psql -X -v ON_ERROR_STOP=1 -c 'ALTER ROLE identity_registration_cleanup LOGIN' >/dev/null 2>&1 || fail
fi

api_created=false
exists=$(psql -X -v ON_ERROR_STOP=1 -Atc "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='identity_registration_api')" 2>/dev/null) || fail
if [ "$exists" != t ]; then
  psql -X -v ON_ERROR_STOP=1 >/dev/null 2>&1 <<'SQL' || fail
BEGIN;
CREATE ROLE identity_registration_api NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO identity_registration_api;
GRANT SELECT ON public.roles,public.permissions,public.role_permissions,public.user_roles,
  public.username_policy_artifacts,public.username_lookup_keys,public.username_active_policy,
  public.geography_catalogs,public.geography_catalog_state,public.geography_places,
  public.geography_place_versions,public.geography_types,public.legal_holds TO identity_registration_api;
GRANT UPDATE(guard) ON public.username_active_policy TO identity_registration_api;
GRANT SELECT,INSERT,UPDATE ON public.users TO identity_registration_api;
GRANT SELECT,INSERT,UPDATE,DELETE ON public.webauthn_credentials,public.recovery_codes,public.mfa_totp_enrollments,
  public.private_profile,public.contact_verification_evidence,public.deletion_requests,
  public.deletion_notifications,public.contact_change_attempts,public.contact_management_action_proofs TO identity_registration_api;
GRANT SELECT,INSERT ON public.event_outbox,public.registration_attempts TO identity_registration_api;
GRANT UPDATE(details_encrypted,email_token_hash,email_token_issued_at,email_token_expires_at,email_verified_at,
  sms_verification_ref,phone_verified_at,challenge_revision,row_revision,passkey_created_at,passkey_expires_at,
  state,terminal_at,receipt_expires_at,completion_fingerprint,result_user_id) ON public.registration_attempts TO identity_registration_api;
GRANT USAGE,SELECT ON SEQUENCE public.account_auth_epoch_seq TO identity_registration_api;
COMMIT;
SQL
  printf '%s\n%s\n' "$api_password" "$api_password" | psql -X -v ON_ERROR_STOP=1 -c '\password identity_registration_api' >/dev/null 2>&1 || fail
  api_created=true
fi

contact_created=false
exists=$(psql -X -v ON_ERROR_STOP=1 -Atc "SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='identity_contact_admission_cleanup')" 2>/dev/null) || fail
if [ "$exists" != t ]; then
  psql -X -v ON_ERROR_STOP=1 -c 'CREATE ROLE identity_contact_admission_cleanup NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS' >/dev/null 2>&1 || fail
  printf '%s\n%s\n' "$contact_password" "$contact_password" | psql -X -v ON_ERROR_STOP=1 -c '\password identity_contact_admission_cleanup' >/dev/null 2>&1 || fail
  contact_created=true
fi
if [ "$api_created" = true ] || [ "$contact_created" = true ]; then
  psql -X -v ON_ERROR_STOP=1 -v api_role=identity_registration_api -v cleanup_role=identity_contact_admission_cleanup -f /opt/registration/contact_admission.sql >/dev/null 2>&1 || fail_birth
fi
# A retained volume may already have all three logins but predate migration 30.
# The Redis registration composition mounts reads, not maintenance or recovery writers.
psql -X -v ON_ERROR_STOP=1 -v api_created="$api_created" >/dev/null 2>&1 <<'SQL' || fail_birth
BEGIN;
SET LOCAL search_path = pg_catalog, pg_temp;
\if :api_created
ALTER ROLE identity_registration_api LOGIN;
\endif
GRANT EXECUTE ON FUNCTION public.record_registration_contacts_v1(uuid) TO identity_registration_api;
GRANT SELECT ON public.contact_associations,session_auth.policy TO identity_registration_api;
REVOKE EXECUTE ON FUNCTION public.record_maintenance_contact_v1(uuid,text,timestamptz),
  public.reserve_recovery_fence_v1(bytea,uuid,bytea,boolean),
  public.take_recovery_fence_v1(bytea,uuid,bytea,boolean,boolean) FROM identity_registration_api;
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT FROM pg_roles r JOIN pg_proc p ON p.oid='public.record_registration_contacts_v1(uuid)'::regprocedure
    WHERE r.rolname='identity_registration_api' AND r.rolcanlogin AND NOT r.rolinherit
      AND NOT (r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls)
      AND NOT EXISTS (SELECT FROM pg_auth_members WHERE member=r.oid OR roleid=r.oid)
      AND NOT has_database_privilege(r.oid,current_database(),'CREATE')
      AND NOT has_schema_privilege(r.oid,'public','CREATE') AND has_schema_privilege(r.oid,'public','USAGE')
      AND has_table_privilege(r.oid,'public.users','INSERT')
      AND has_table_privilege(r.oid,'public.registration_attempts','INSERT')
      AND has_column_privilege(r.oid,'public.registration_attempts','result_user_id','UPDATE')
      AND NOT has_table_privilege(r.oid,'public.registration_attempts','UPDATE,DELETE')
      AND NOT has_table_privilege(r.oid,'public.contact_associations','DELETE,TRUNCATE,TRIGGER')
      AND NOT has_any_column_privilege(r.oid,'public.contact_associations','INSERT,UPDATE')
      AND p.prokind='f' AND p.prorettype='void'::regtype AND NOT p.proretset AND p.prosecdef
      AND p.proconfig=ARRAY['search_path=pg_catalog, pg_temp'] AND pg_get_userbyid(p.proowner)=current_user
      AND has_function_privilege(r.oid,p.oid,'EXECUTE')
      AND NOT has_function_privilege(r.oid,'public.record_maintenance_contact_v1(uuid,text,timestamptz)','EXECUTE')
      AND NOT has_function_privilege(r.oid,'public.reserve_recovery_fence_v1(bytea,uuid,bytea,boolean)','EXECUTE')
      AND NOT has_function_privilege(r.oid,'public.take_recovery_fence_v1(bytea,uuid,bytea,boolean,boolean)','EXECUTE')
      AND NOT EXISTS (SELECT FROM aclexplode(coalesce(p.proacl,acldefault('f',p.proowner))) a
        WHERE a.grantee NOT IN (p.proowner,r.oid) OR (a.grantee=r.oid AND a.is_grantable))
  ) THEN RAISE EXCEPTION 'restricted registration birth privileges required'; END IF;
END $$;
COMMIT;
SQL
if [ "$contact_created" = true ]; then
  psql -X -v ON_ERROR_STOP=1 -c 'ALTER ROLE identity_contact_admission_cleanup LOGIN' >/dev/null 2>&1 || fail
fi
security_subject=${AUDIT_SUBJECT:-identity.audit.logs}
case "$security_subject" in identity.audit.*) ;; *) fail;; esac
case "$security_subject" in *[!A-Za-z0-9_.-]*) fail;; esac
[ "${#security_subject}" -le 100 ] || fail
psql -X -v ON_ERROR_STOP=1 -v api_role=identity_registration_api -v audit_subject="$security_subject" -f /opt/registration/security_intent_enqueue.sql >/dev/null 2>&1 || fail
echo 'Restricted local registration and cleanup roles provisioned; existing credentials retained.'
