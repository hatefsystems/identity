# Hatef Identity Platform - Data Architecture & Database Schemas

T22 reuses the existing purpose-specific action-proof tables and T19A admission
ledger; it introduces no schema migration or grants. The
[T22 authority and transaction contract](t22-action-proof-verification.md#authority-lifetime-and-transaction-contract)
records proof identity, target/account/SID/JKT/version and full current
contact-evidence binding, original minimum expiry, caller-owned one-use spend
and known/unknown outcome semantics. Runtime contact evidence and applicable
budgets remain primary-SQL authoritative. Existing legacy session and Step-up
modes are not reclassified as SQL authority by this work. T22A still owns the
comprehensive final live deciding checks and T28A owns saved-code issuance.

This document separates current storage at HEAD
`85abb13a27196c229efa7f59d7ef5beebb1d7e49` (inspected 2026-11-24) from planned
security-state ownership. PostgreSQL is currently authoritative for account/policy
versions and mutations; Redis still carries earned sessions/preauth/token/replay
authority. ClickHouse is a later target, not a deployed analytical ledger.
[Policy](authentication-and-recovery-policy.md) governs SEC01-SEC16;
[assessment](security-architecture-assessment.md) records current conflicts;
[ADR](adr/0001-authentication-recovery-and-security-state-authority.md) records CP01 acceptance;
[readiness](security-testing-and-readiness.md) owns observed validation.

---

## Earned Authentication Evidence (T16)

| Profile           | Facts and permitted use                                                                                                                                                                                                                                                                                    |
| ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Normal            | Password slot or digest of the verified passkey credential ID, actual assertion UV, original primary verification time (`auth_time`), independent factor facts and policy completion time. Normal browser access also requires the original JKT, captured account auth version and live session deadlines. |
| Preauthentication | The eligible primary facts, captured account auth version, policy revision and original JKT. A separate opaque MFA handle carries a fixed deadline and finite attempts. It cannot be issued as either kind of cookie.                                                                                      |
| Restricted repair | The restricted cookie and existing recovery deadline authorize only replacement-passkey enrollment. The profile carries no primary, TOTP, backup or policy completion evidence.                                                                                                                            |

For typed records, policy revision 1 treats actual TOTP as a matched counter
and verification instant tied to the captured account auth version. A consumed
MFA backup instead carries an independent opaque reference, generation and
consumption instant, with TOTP explicitly false. Backup admission requires a
policy decision. Current writers issue no backup evidence. The password slot
is account-scoped and fenced by the captured auth version. Passkey references
come from the verified credential, and enrollment UV and factor inventory
cannot supply a primary. Readers reject unknown profile/policy revisions,
unknown fields, missing typed evidence and contradictory factor timestamps.

### CP02 Evidence Schema Review

The [T23 transaction contract](t23-resulting-state-verification.md#eligibility-and-transaction-contract)
uses the deciding transaction to preserve verified contacts and authentication
protection under the existing lock and version order.

On 2026-12-01 the project owner gave final CP02 design approval and separately
authorized runtime implementation of T16A on branch `t16a`. The approved
[Design Revision 1](t16a-cp02-session-authority-review.md) is Git blob
`19f2126e24bb6ab1b96fc45f9ec4f31e6069a432` at PR #11 merge commit
`3c265cea626744259b7c16d6c6f5896326cd87b5`. It includes D1–D10 with the D6
current-account cold-tab decision. The owner reserved approval of any merge
into main and production activation. The [T16A backlog](../.github/tasks/registration-single-contract-tasks.md#t16a)
tracks implementation and the separate T21A integration evidence.

The existing session kind and evidence profile agree at issuance and read.
Preauthentication cannot cross the cookie boundary. Current MFA is rechecked
under the existing account lock, and issuance rechecks the original preauth
deadline inside that lock. Redis session activity updates only idle state.
Evidence, absolute expiry, account version and JKT remain fixed. Later SQL
authority must bind these facts to the deciding transaction and independently
enforce the primary/factor generation, policy, revocation and replay rules.

| Actual stored record or reader                        | T16 treatment                                                                                                                                                                                                                                                            |
| ----------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| 13-field Redis session hash                           | Historical reader retains unknown evidence. Creation time is never projected as authentication time.                                                                                                                                                                     |
| 18-field Redis session hash                           | Historical reader preserves stored method, UV, TOTP and time. It cannot synthesize a typed profile, credential reference or factor step. T20 denies historical `contact_code` at issuance and use without rewriting storage.                                            |
| Tagged 19-field Redis session hash                    | The kind includes an earned shape marker and requires the exact evidence payload. A missing payload fails closed. Session list, logout, recovery claim and idle renewal share the existing Redis store and indexes. Mixed-version readers require a coordinated rollout. |
| Redis preauthentication                               | Password and passkey writers use the typed preauth profile. Old in-flight handles need a fresh sign-in when the stored shape is incomplete. Historical pending contact bindings and `contact_code` cannot complete MFA.                                                  |
| Browser middleware, portal bootstrap, recovery routes | Read the existing kind, account version, JKT and deadlines. Bootstrap exposes only its existing session projection.                                                                                                                                                      |
| OIDC token issue, refresh and access validation       | Require the existing live normal parent session and applicable policy. ID-token `auth_time` reads the original stored primary time. It is omitted where unknown.                                                                                                         |
| Admin admission, step-up, account mutations           | Admin eligibility reads current session evidence and role authorization. Step-up and action grants retain their own purpose and freshness rules. Existing grant/SQL records acquire no new factor claims.                                                                |

This review records the shape and reader boundaries. [T16A](../.github/tasks/registration-single-contract-tasks.md#t16a)
owns primary SQL issuance and persistent authority. [T20](../.github/tasks/registration-single-contract-tasks.md#t20)
retires contact-login authority without backfilling evidence. No PostgreSQL
schema, existing signed token or persisted account is rewritten by either task's
evidence-reader changes.

## 1. PostgreSQL Relational Schema (DDL)

PostgreSQL serves as the primary system of record for accounts, authentication credentials, and access configurations. In Go, database interaction is implemented strictly using **`sqlc`** for compile-time type safety, working alongside the high-performance **`pgx`** (v5) driver. Object-Relational Mappers (ORMs) are prohibited.

### 1.1 Physical Schema Definition (DDL)

The following is a selected schema illustration, not executable production
provisioning or a substitute for the applied migrations in
`apps/identity-api/db/migrations`.
[Packaged migration inventory](devops-operations.md#canonical-packaged-migration-inventory)
is the canonical install authority; `public.identity_schema_version` tracks it. No history adoption,
baseline rewrite or Down/reset is implied. Additional columns/state are described
below and in the bundle. Canonical-v2 payloads do not contain their
own event UUID or chain digest, and contracted legal requests have no plaintext
narrative columns.

All legacy `public.goose_db_version` targets, untracked nonempty application schemas
and contradictory histories are refused, never upgraded or adopted. Fresh setup
requires an explicitly scoped PostgreSQL target plus matching fresh/isolated Redis
and NATS state with old writers stopped. Disposable-data confirmation does not
authorize resetting an existing named environment. See
[active setup](admin-operations.md#migration-and-contraction); historical acceptance
and prior plans retain their original evidence, not acceptance of this baseline.

```sql
-- Enable necessary extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Users Table (Core Identity)
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) NULL, -- Migration 00006 permits absence, never an empty fabricated address
    password_hash VARCHAR(255) NULL, -- NULL for passwordless WebAuthn-only accounts
    backup_email_encrypted BYTEA NULL, -- Wrapped PII (AES-GCM-256)
    backup_email_blind_index VARCHAR(64) NULL, -- Keyed HMAC under the explicit email identity profile
    phone_encrypted BYTEA NULL,        -- Wrapped PII (AES-GCM-256)
    phone_blind_index VARCHAR(64) NULL, -- Keyed HMAC index
    mfa_totp_secret_encrypted BYTEA NULL, -- Wrapped PII (AES-GCM-256)
    is_mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    status VARCHAR(50) NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'pending_verification', 'pending_deletion', 'banned')),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    deleted_at TIMESTAMP WITH TIME ZONE NULL -- Support soft deletion for Right to be Forgotten retention windows (30-day Grace Period)
);

-- Pending deletion retains reservations throughout its original reclaim window.
CREATE UNIQUE INDEX idx_users_email ON users(email) WHERE deleted_at IS NULL OR status = 'pending_deletion';
CREATE INDEX idx_users_status ON users(status);
CREATE UNIQUE INDEX idx_users_phone_blind ON users(phone_blind_index) WHERE (deleted_at IS NULL OR status = 'pending_deletion') AND phone_blind_index IS NOT NULL;
CREATE UNIQUE INDEX idx_users_backup_email_blind ON users(backup_email_blind_index) WHERE (deleted_at IS NULL OR status = 'pending_deletion') AND backup_email_blind_index IS NOT NULL;

-- 2. Roles & Permissions Table (RBAC)
CREATE TABLE roles (
    id VARCHAR(50) PRIMARY KEY,
    description TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE permissions (
    id VARCHAR(100) PRIMARY KEY,
    description TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE role_permissions (
    role_id VARCHAR(50) REFERENCES roles(id) ON DELETE CASCADE,
    permission_id VARCHAR(100) REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE user_roles (
    user_id UUID REFERENCES users(id) ON DELETE CASCADE,
    role_id VARCHAR(50) REFERENCES roles(id) ON DELETE CASCADE,
    assigned_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, role_id)
);

-- 3. WebAuthn Credentials Table
CREATE TABLE webauthn_credentials (
    id BYTEA PRIMARY KEY, -- Credential ID (raw binary)
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    public_key BYTEA NOT NULL, -- Public Key in COSE format
    attestation_type VARCHAR(50) NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0, -- Signature counter to detect cloned devices
    user_present BOOLEAN NOT NULL DEFAULT TRUE,
    user_verified BOOLEAN NOT NULL DEFAULT FALSE,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    aaguid UUID NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP WITH TIME ZONE NULL
);

CREATE INDEX idx_webauthn_user_id ON webauthn_credentials(user_id);

-- 4. Pending, session-bound TOTP enrollment state (active secrets stay on users)
CREATE TABLE mfa_totp_enrollments (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(), -- public enrollment_id
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id UUID NOT NULL,
    purpose VARCHAR(32) NOT NULL CHECK (purpose IN ('maintenance')),
    secret_encrypted BYTEA NOT NULL,
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
    failed_attempts INTEGER NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_mfa_totp_enrollments_user ON mfa_totp_enrollments(user_id);
CREATE INDEX idx_mfa_totp_enrollments_expires ON mfa_totp_enrollments(expires_at);

-- 5. Current untyped recovery pool, not the planned two-family schema
CREATE TABLE recovery_codes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash VARCHAR(64) NOT NULL, -- deterministic SHA-256, or HMAC-SHA-256 with deployment pepper
    created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    used_at TIMESTAMP WITH TIME ZONE NULL
);

-- Indexed matching avoids sequential password-KDF work, not O(1) timing.
CREATE UNIQUE INDEX idx_recovery_codes_hash ON recovery_codes(code_hash) WHERE used_at IS NULL;
CREATE INDEX idx_recovery_codes_user_id ON recovery_codes(user_id);

-- 6. Canonical-v2 chains retain one node per event, including after payload erasure.
CREATE SEQUENCE public.audit_log_chain_seq AS BIGINT;
CREATE TABLE public.audit_log_chain (
    seq BIGINT PRIMARY KEY DEFAULT nextval('public.audit_log_chain_seq'),
    event_id UUID NOT NULL UNIQUE,
    leaf_hash BYTEA NOT NULL CHECK (octet_length(leaf_hash) = 32),
    chain_hash BYTEA NOT NULL CHECK (octet_length(chain_hash) = 32)
);
ALTER SEQUENCE public.audit_log_chain_seq OWNED BY public.audit_log_chain.seq;
CREATE SEQUENCE public.security_ledger_chain_seq AS BIGINT;
CREATE TABLE public.security_ledger_chain (
    seq BIGINT PRIMARY KEY DEFAULT nextval('public.security_ledger_chain_seq'),
    event_id UUID NOT NULL UNIQUE,
    leaf_hash BYTEA NOT NULL CHECK (octet_length(leaf_hash) = 32),
    chain_hash BYTEA NOT NULL CHECK (octet_length(chain_hash) = 32)
);
ALTER SEQUENCE public.security_ledger_chain_seq OWNED BY public.security_ledger_chain.seq;

-- MVP Class C payload, separate from immutable chain nodes.
CREATE TABLE mvp_audit_logs (
    seq BIGINT PRIMARY KEY REFERENCES public.audit_log_chain(seq) ON DELETE RESTRICT,
    user_id UUID NULL REFERENCES users(id) ON DELETE SET NULL,
    actor_id UUID NOT NULL,
    actor_spiffe_id VARCHAR(255) NOT NULL,
    event_type VARCHAR(100) NOT NULL,
    action_status VARCHAR(50) NOT NULL,
    client_ip VARCHAR(50) NOT NULL,
    user_agent TEXT NOT NULL,
    payload TEXT NOT NULL, -- Minimized JSON; audit records still contain personal data
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX idx_mvp_audit_logs_event_type ON mvp_audit_logs(event_type);
CREATE INDEX idx_mvp_audit_logs_timestamp ON mvp_audit_logs(timestamp DESC);

-- 7. Security Event Ledger (Class B - Minimal, Persistent, Survives Account Deletion)
-- Purpose: retain minimal pseudonymized personal data to attribute an abusive or
-- security-relevant action AFTER an account is hard-deleted (e.g., a court inquiry
-- arriving at day 60 about an action taken before a day-30 deletion).
-- CRITICAL: rows here are decoupled from users(id). There is NO foreign key that would
-- cascade or null on account deletion; the stable account_ref persists independently.
CREATE TABLE security_event_ledger (
    seq BIGINT PRIMARY KEY REFERENCES public.security_ledger_chain(seq) ON DELETE RESTRICT,
    account_ref UUID NOT NULL,               -- Stable identity reference; survives hard-delete (NO FK to users)
    identity_blind_index VARCHAR(64) NULL,   -- HMAC-SHA256(normalized identity, keyed by pepper); no raw email/phone
    blind_index_version SMALLINT NOT NULL CHECK (blind_index_version >= 0),
    event_type VARCHAR(100) NOT NULL,        -- e.g., 'auth.login', 'token.issued', 'security.rtr_breach'
    client_ip VARCHAR(50) NULL,
    ip_subnet VARCHAR(50) NULL,              -- /24 (IPv4) or /48 (IPv6) grouping
    user_agent TEXT NULL,
    device_fingerprint VARCHAR(128) NULL,
    client_id VARCHAR(100) NULL,             -- OAuth client that received an authorization, if any
    scope TEXT NULL,
    timestamp TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    retain_until TIMESTAMP WITH TIME ZONE NOT NULL -- Event occurrence + SECURITY_LEDGER_RETENTION (8760h = 365 days)
);

-- Attribution lookups by identity (court supplies an identifier -> we compute the blind index)
CREATE INDEX idx_security_ledger_blind_index ON security_event_ledger(identity_blind_index);
CREATE INDEX idx_security_ledger_account_ref ON security_event_ledger(account_ref);
CREATE INDEX idx_security_ledger_retention ON security_event_ledger(retain_until, seq);
CREATE INDEX idx_security_ledger_event_type ON security_event_ledger(event_type);

-- 8. Legal Holds (Precedence Lock over erasure eligibility)
-- An active hold defers Class A/Class B erasure, never the account recovery deadline.
-- Holds > retention. A hold has no predefined duration; it stays until explicitly released.
CREATE TABLE legal_holds (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    account_ref UUID NOT NULL,               -- Subject reference (matches security_event_ledger.account_ref)
    request_kind TEXT NOT NULL DEFAULT 'legal_hold' CHECK (request_kind IN ('legal_hold','preservation')),
    idempotency_key UUID,
    details_encrypted BYTEA,                 -- Record/account/kind-bound reason, authority and legal basis
    details_purged_at TIMESTAMPTZ,
    applied_by UUID NOT NULL,                -- Actor (e.g., DPO / Legal) who created the hold
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    applied_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT CURRENT_TIMESTAMP,
    review_at TIMESTAMP WITH TIME ZONE NULL, -- Optional expected review date (advisory only)
    released_at TIMESTAMP WITH TIME ZONE NULL,
    released_by UUID NULL,
    CONSTRAINT legal_holds_encrypted_or_purged CHECK (
        (details_encrypted IS NOT NULL AND octet_length(details_encrypted) > 0 AND details_purged_at IS NULL)
        OR (details_encrypted IS NULL AND NOT is_active AND released_at IS NOT NULL AND details_purged_at IS NOT NULL)
    )
);

-- The hard-delete Cron and the ledger purge job MUST consult this index before purging.
CREATE INDEX idx_legal_holds_active ON legal_holds(account_ref) WHERE is_active = TRUE;
CREATE UNIQUE INDEX legal_holds_request_identity ON legal_holds(account_ref, request_kind, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
```

### 1.1.1 Persistence & Deletion Rules for Ledger and Holds

- **`security_event_ledger` is intentionally NOT linked to `users(id)`.** The ledger keeps the original `account_ref` and an `identity_blind_index` after account deletion, subject to its own retention/holds. This is **pseudonymized personal data**, not anonymous or non-PII. The nullable Class C `user_id` link and minimized payload do not anonymize `mvp_audit_logs`: baseline administrative audit retains actor/network metadata, linkable action/hold references, timestamps and response digests, which are personal data too.
- **Purge of the ledger** is driven by `retain_until` and active holds (scheduled job), never by account deletion alone.
- **Legal Hold precedence:** Both the 30-day hard-delete worker and the ledger purge recheck independent active holds on the original `account_ref`. Protection does not depend on a surviving user row. Candidate prefilter exclusions are not individually inspected skips; ledger skipped receipts/counts describe only candidates actually rechecked after locks. Release resumes original clocks, never resets them.
- **No raw email/phone identifiers in Class B.** Exact identity lookup uses the keyed blind index; Class A contacts follow their own deletion policy. Stable references, IP/subnet, user-agent and device/client metadata remain personal data. Removing raw identifiers is minimization, not anonymity.
- **Independent requests and original clocks:** `review_at` and preservation `expires_at` are advisory, never automatic release. Releasing one request cannot release another. Once no hold protects the subject, original retention clocks resume, potentially making data eligible immediately; no recovery extension, clock reset, restoration of purged data or immutable evidence snapshot is created.

### 1.1.2 Retention Proof and Durable Head (Task 5.4)

The unchanged `00001` baseline creates permanently retained canonical-v2 chains and
separate erasable payloads directly, with exact terminal head advancement and
audit coordination separate from purge-run locking. It contains no v1 checkpoint/
routine transition or historical data repair. Supported entrypoints refuse all
legacy history and untracked nonempty application schemas; inventory failure is
not an empty-history result. There is no in-place v1/v2 upgrade or automatic
adoption, reset or rehash. Old outbox/JetStream envelopes require separate inventory/
drain/quarantine and must not enter the fresh isolated environment. Migrations
neither initialize genesis nor provision deployment logins. Operators must
inventory/verify history and explicitly bootstrap both
known terminal positions with writers stopped as described in
[admin operations](admin-operations.md#security-ledger-retention-task-54).

| Protected relation                         | State                                                                                                                                                                                                 |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `audit_log_chain`, `security_ledger_chain` | `seq bigint`, unique `event_id uuid`, `leaf_hash bytea(32)`, `chain_hash bytea(32)`; one append-only node per event with no expiry.                                                                   |
| `audit_log_head`, `security_ledger_head`   | `singleton boolean` primary key constrained to true, nonnegative `seq bigint`, 32-byte `chain_hash`; each head must match its actual terminal node, or its derived chain-specific genesis when empty. |
| `security_ledger_erasures`                 | Positive inclusive `first_seq`, `last_seq`, `operation_id uuid`, `erased_at timestamptz`; append-only span annotations, not checkpoint digests or policy certificates.                                |
| `security_ledger_retention_settings`       | `singleton boolean` primary key constrained to true, `audit_subject text`; explicitly provisioned subject binding for maintenance receipts, never worker-writable.                                    |

Genesis is explicit initialized proof state, not an inference from empty payloads.
Missing/malformed heads and terminal mismatches fail closed even for historical or
empty requested ranges. Numeric sequence allocation gaps are legal; erasure spans
are maximally coalesced per new batch, not globally compacted checkpoints. All
chain event IDs/digests and each operation's erasure/receipt metadata survive
payload erasure. Storage is not constant-size, and digests/UUIDs may remain linkable
to retained external or internal records even without a payload/account column.

The purge candidate index is `(retain_until, seq)`. Bounded keyset traversal uses
one database cutoff and logical high-water mark per run, never OFFSET over a
shrinking table. Eligibility is strict `retain_until < cutoff`, and any active
hold on the original account blocks deletion even without a `users` row. Review
dates do not expire holds; last-hold release resumes the original expiry.

Signer and purge transactions use READ COMMITTED and the common lock order:
ledger coordination advisory transaction lock (`5200002`), account locks in UUID
order, then deterministic row locks. No account-locked path may acquire the
ledger lock later. Purge overlap uses a separate run lock (`5200003`), not the
daemon-lifetime signer lock (`5200001`). Audit head coordination is `5200004`,
not purge-run `5200003`. After account-lock acquisition a fresh statement rechecks
holds and canonical leaves; the fixed cutoff/high-water excludes late/backdated
rows beyond that bound.

There is no v2 maintenance function/owner or purge EXECUTE. Dedicated non-owner
`identity_ledger_purge` gets required Class B payload/chain/head/erasure/hold/settings
SELECT, payload DELETE, erasure INSERT and receipt-outbox INSERT only, no sequence,
chain/head-write/role/DDL authority. The trusted Go worker enforces retention/holds
and canonical candidate rechecks; SQL does not constrain arbitrary DELETE by a
compromised purge credential to these predicates. Signer separately gets chain/
payload append, chain sequence USAGE, both heads and ledger erasures SELECT, and
verified `advance_chain_head` EXECUTE. Payload UPDATE/TRUNCATE and chain/erasure
UPDATE/DELETE/TRUNCATE guards remain armed; Class C permits only its existing
FK `user_id` nulling. No trigger bypass is an operational exemption.

Canonical-leaf rechecks, exact-row DELETE, span annotations and sanitized Class C
`admin_action` receipt intent commit atomically; dry-run rolls them back. Inspected
held-only batches write one skipped receipt with an empty span manifest, but
prefiltered holds are not individually inspected/reported. New receipts commit
`span_manifest_version=1` and SHA-256 of the domain-separated ordered inclusive
span manifest, plus operation/cutoff/count/high-water metadata. Retained structural
verification uses bounded read-only REPEATABLE READ snapshots and checks chain
links, retained leaves and absent-payload annotations. It does not prove receipt
chaining or legal authorization. Legitimate pending receipts do not block signer
restart. The separate bounded read-only `ledger-receipts` CLI uses its own SELECT-
only credentials to correlate erasures, receipt outbox and Class C linkage
coverage in hash-only pages with correlated receipt bodies/leaves checked separately,
distinguishing pending/chained/legacy-unbound/missing/invalid/incomplete.
PubAck or `published_at` is not chaining; missing retained material is unavailable
assurance. All-erased is not content verification. Neither operation independently
detects coherent privileged rewrite/rollback; external anchoring stays deferred.

### 1.1.3 Lifecycle Revisions and Outbox (Task 6.3)

The fresh baseline includes nonnegative `users.lifecycle_revision`, independent
of credential `auth_version`/`auth_epoch`.
Explicit Go business transactions advance it and insert metadata-only lifecycle
intent in `event_outbox` in the same commit. No CDC or lifecycle triggers are
installed. Existing users begin at 0 without synthesized history; transactional
creation starts at 1, and purge uses the removed locked user's last revision plus
one for its terminal event.

Nullable `lifecycle_user_id`/`lifecycle_revision` outbox metadata supports indexed
per-account ordering and uniqueness without a user FK, so tombstones survive
erasure. Existing admin and legacy deletion rows remain valid. The lifecycle
publisher excludes `admin_action` rows and unrelated subjects; a lower unpublished
revision blocks that account's later events even during retry. Stable IDs/times
and acknowledged delivery bookkeeping permit replay after a crash, not loss of
accepted intent.

Payloads exclude profile values/secrets but contain linkable identifiers/times.
Apply approved transport/acknowledged-outbox retention, preserve active-held rows,
and never expire unpublished intent. Raw legacy `{"user_id":"<uuid>"}` deletions
are adapted at delivery without rewriting them or inventing revisions. The
broadcast stream is not the audit work queue or legal-evidence archive. See the
[wire contract](api-design.md#3-asynchronous-events-nats-jetstream) and
[operations boundaries](devops-operations.md#user-lifecycle-publisher-task-63).

#### Security event intent (T40B)

The [API inventory](api-design.md#security-event-obligations-t40b) defines the
wire allowlists. The account subject is the same locked account affected by the
operation. A future writer must allocate one opaque event UUID per distinct
committed obligation and persist the ID, occurrence time, exact revision and
intent in the deciding transaction, after final authority and deadline checks.
Use that same UUID as message ID on retry; distinct facts in one commit get
distinct IDs, even at the same revision. No-op, rejected, expired and rolled-back
mutations do not emit committed-change facts. A known replay reports the original
result without another mutation/ID, and an unknown commit requires read-only
reconciliation, not a new attempt, refreshed deadline, proof refund or session.

| Obligation                                        | Transaction which must own intent                                                                                                                                                                                             | Idempotency boundary                                                                                                                                                              |
| ------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| MFA backup/ARC issuance, regeneration, revocation | Lock active account and exact family; consume issuance or revocation authority, write family transition and invalidate derived grants as applicable.                                                                          | One event per family transition; regeneration records the new generation and invalidates the old without a second revocation event for that transition.                           |
| MFA backup use                                    | Commit primary-bound MFA completion and one code consumption for the exact family generation.                                                                                                                                 | One event per committed consumption; distinct uses in one generation get distinct IDs.                                                                                            |
| ARC use/grant                                     | Consume current ARC and eligible old-contact proof; persist one restricted, bound repair grant with its original deadline.                                                                                                    | One `arc/granted` fact per consume-and-grant decision; never also a generic code-family `used` event.                                                                             |
| ARC repair                                        | Consume the exact live grant and perform one allowed factor mutation, security-version advance and barrier in the same commit.                                                                                                | One `arc/repaired` for that commit, not also a duplicate ordinary factor change.                                                                                                  |
| Ordinary password/passkey/TOTP change             | Credential authority consumption, real factor mutation and applicable version/barrier/revocation writes in the same transaction.                                                                                              | One per real factor mutation; no event for a check, ceremony start, staged factor or matching no-op.                                                                              |
| Contact or cooldown                               | Exact association/provenance and eligibility changes, proof consumption and applicable invalidation/revocation in the contact transaction.                                                                                    | One per committed fact; no event for a mere resend or reading an expired clock. An email-v1 projection invalidation is separate from the evidence or cooldown fact.               |
| Role                                              | Authorize actor, lock target and apply real privilege and authority-version change together.                                                                                                                                  | One per effective grant/revoke, not each retry of the request. Preserve current role audit intent and existing administrative proof; no duplicate migration of historical events. |
| Normal authority issuance/revocation              | The deciding SQL transaction for earned normal authority or explicit revocation; exact account, bound evidence, policy, counters and deadline rechecked, protected writes committed together.                                 | One per authoritative issuance/revocation decision; no event for refresh, notification, event consumption or read-only reconciliation.                                            |
| Deletion request/cancellation/purge               | Existing lifecycle v1: privacy transaction changes status and owns outbox for request/cancellation; purge transaction emits only after a real hold-checked delete. Future deletion authority checks remain in their own task. | One per actual status transition or terminal delete; terminal ID/revision survive deletion independently of the user row.                                                         |

For current lifecycle rows, `contactmanager` and `profile` own email-v1 and
private-profile-v2 business commits respectively. The lifecycle publisher and
cleanup reuse the same stored-row checks (subject, event ID, account, revision,
time); no worker owns the originating transaction. Queued means committed intent
only. A checked JetStream PubAck and the publisher update record broker acceptance,
not a subscriber ack, notification delivery, audit-chain inclusion or authority.
Trusted workload credentials and subject ACLs, not envelope actor labels,
authenticate a publisher or reader. Existing strict cookie, same-origin, JKT,
session, purpose, account and deadline checks are not changed by this reader work.

The new reserved payload rules reuse audit v2 intake. They do not add Class B
attribution or retention, or repurpose the privileged admin outbox lane. The
signer deduplicates by UUID, not event revision; an audit sequence is signing
order, not business causality. The existing nullable audit subject link does not
promise permanent attribution after deletion. Before activating these audit
writers, establish their durable routing, transaction and retention evidence;
the current best-effort audit recorder is not a durable intent writer. T40A
private-field snapshots and T41 notification work remain separate.

### 1.1.4 Portal Names and Profile Transactions (Task 7.3)

The fresh baseline includes `users.display_name` and
`webauthn_credentials.name` as non-null text defaulting to the empty string, with
`char_length(...) <= 80` constraints. Existing users/credentials remain valid;
names are optional, not unique, and no historical profile events are synthesized.
Application validation rejects invalid UTF-8, control and line-separator characters
before trimming outer Unicode whitespace and counting Unicode code points.

Both fields are Class A profile data, erased with their owning rows. Registration
temporarily freezes the optional credential label in its bounded Redis ceremony;
it expires with that challenge and cannot be replaced by the verification body.
Names are not copied into audit or lifecycle payload values. Sanitized ordinary
audit metadata uses the existing best-effort recorder, not a new ledger category.

Profile updates acquire the common account advisory/row lock, recheck active
status and captured auth-version, and compare the exact lifecycle revision.
A no-op at the current revision writes nothing. A real update, one revision
increment and one metadata-only `identity.user.updated` v2 outbox row commit
together; outbox failure rolls back the name. Credential auth-version/epoch and
sessions are unchanged. HTTP revisions stay decimal strings to avoid JavaScript
rounding. gRPC name and revision are read from the same minimized snapshot.

V1 lifecycle validation/producers are retained, including actual primary-email
metadata changes. V2 supports `display_name` and `private_profile`; both versions
and existing v1 tombstones remain readable. Unknown versions/fields fail. Current
private-profile ciphertext, exact revision and coarse v2 marker share one transaction
(`apps/identity-api/internal/profile/private.go:310-368`,
`apps/identity-api/internal/lifecycle/enqueue.go:105-131`). Keep compatible readers
through rollback and deploy consumers before security-changing writers; no queued
payload rewrite or new invented format.

### 1.1.5 Durable Registration Attempts

Migration 2 adds `registration_attempts`, not users or privileged seeds. Pending
attempts cannot log in and have no resulting account. The durable contract is:

| Material                                         | Binding / lifetime                                                                                                                                                                                                                                                           |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Attempt ID, capability SHA-256 hash, browser JKT | Independent opaque ID and 256-bit capability, hashed at rest; exact original JKT. ID/email alone cannot resume or recover authority.                                                                                                                                         |
| Pending envelope                                 | Existing AES-GCM format binds attempt/JKT/signup purpose and freezes exact canonical email, Iranian E.164 phone, random eight-byte WebAuthn handle and ceremony revision. No raw capability/email token/OTP/private authenticator key is persisted.                          |
| Token/proof/challenge metadata                   | Hashes, bounded references/revisions and verification timestamps are separate from delivery ACKs. Email proof at most 10m; passkey challenge at most 5m, each capped by immutable pending expiry.                                                                            |
| Pending/failed state                             | Original pending lifetime 15m; resends/holds/retries do not restart it. Failed outcomes retain their bounded stored terminal/receipt metadata. Finite SQL capacity/admission bounds cannot be bypassed by cleanup failure.                                                   |
| Completion fingerprint and resulting-user FK     | Final caller-owned commit creates user+resident UV credential+encrypted verified phone+revision-1 created intent+receipt atomically. Transient envelope/token/challenge fields clear. No role/password/mailbox/session; existing-user attachment is never conflict recovery. |
| Completed receipt / cleanup                      | One hour from completion, subject to current holds and original-user FK `ON DELETE CASCADE`. Receipt access remains capability+JKT-bound and cannot authenticate or prevent lawful purge.                                                                                    |

Dedicated cleanup has only registration SELECT/DELETE and legal-hold SELECT with
actual non-owner login checks. It takes the subject lock before completed-row
hold checks, defers held/contended rows and preserves bounded progress. Pending/
failed rows have no user subject. A held expired receipt remains evidence, not
renewed authority; expiry checks alone are not physical erasure. Restore this
relation and migration metadata consistently with users/credentials/outbox/holds.
No new global active-user-requires-passkey constraint is added: legitimate
credential-free lookup probes are not signup bootstrap.

### 1.2 `sqlc` & `pgx` Configurations

To generate the idiomatic, type-safe Go code, the database queries must be defined inside `.sql` files.

#### Sample `query.sql` for Recovery Code verification and atomic deletion:

```sql
-- name: GetActiveRecoveryCodeForUpdate :one
SELECT id, user_id, code_hash
FROM recovery_codes
WHERE code_hash = $1 AND user_id = $2 AND used_at IS NULL
FOR UPDATE;

-- name: DeleteRecoveryCodePhysically :exec
DELETE FROM recovery_codes
WHERE id = $1;
```

#### Verification Lifecycle:

1. When a user supplies a recovery code, the Go backend SHA-256 hashes the code.
2. The hash is queried with the bound account ID and `FOR UPDATE`. B-tree lookup avoids sequential KDF work, not constant-time SQL or O(1) execution. Anonymous recovery's selected account is not already normal-authenticated.
3. If a match is found, the backend directly triggers its permanent, transactional physical deletion (`DeleteRecoveryCodePhysically`) in the same ACID database transaction, avoiding redundant intermediate database UPDATE operations.

#### Factor-mutation lock invariant:

Current password-fallback mutations acquire username policy guard before account
advisory/user-row locks; passkeys are locked in stable credential-ID order. The
shared resulting-state policy admits last-passkey removal only when eligible
enabled username/password remains. It is inaccurate to say only WebAuthn issues
normal sessions or every account must retain a passkey. Current privileged
passkey-or-TOTP protection is weaker than planned verified hardware plus independent
backup. Source: `apps/identity-api/internal/accountpolicy/policy.go:31-80` and
`apps/identity-api/internal/webauthn/service.go:797-887`.

Credential/recovery/SMS mutations also carry the session's admitted auth version,
take the subject lock and recheck locked active/nondeleted user state before
child/proof writes. Revocation-first execution refuses stale mutations; already
committed work is not retrospectively cancelled. Client assertion replay is a
separate shared Redis tuple claim through the full accepted leeway window.

---

## 2. PII Storage & Application-Layer Encryption

Selected phone, backup-email, MFA, private-attribute and pending-ceremony payloads
use application-layer **AES-GCM-256 Envelope Encryption**. Primary `users.email`
and linkable metadata remain plaintext exposure; this is not encryption of all
PII or proof of compliance with a privacy directive.

```
                           +--------------------------------------+
                           |     Operator secret provisioning     |
                           +--------------------------------------+
                                              |
                                              | Injects one KEK/version at process startup
                                              v
+------------------+       +--------------------------------------+
| Selected private | ----> |       Go Application Layer           |
| payloads only    |       |                                      |
+------------------+       | 1. Generates 256-bit cryptographically|
                           |    secure random DEK (Data Enc Key).  |
                           | 2. Encrypts PII with DEK (AES-GCM).  |
                           | 3. Encrypts DEK with KEK (AES-GCM).  |
                           +--------------------------------------+
                                              |
                                              | Writes encrypted payload to database
                                              v
                           +--------------------------------------+
                           |          PostgreSQL                  |
                           |                                      |
                           | { ciphertext, encrypted_dek, nonce } |
                           +--------------------------------------+
```

### 2.1 Cryptographic Implementation Details

Each encrypted record has a composite structure serialized into a binary payload (`BYTEA`) featuring distinct nonces and authenticated tags for both layers of encryption:

```
+-------------------------------------------------------------------------------------------------------------------+
| Version (1 Byte) | DEK-Wrap Nonce (12 Bytes) | DEK-Wrap Tag (16 Bytes) | PII-Enc Nonce (12 Bytes) | PII-Enc Tag (16 Bytes) |
+-------------------------------------------------------------------------------------------------------------------+
| Encrypted DEK (Variable Size)                                                                                     |
+-------------------------------------------------------------------------------------------------------------------+
| Encrypted Ciphertext PII (Variable Size)                                                                          |
+-------------------------------------------------------------------------------------------------------------------+
```

1. **Version (1 byte):** Enables key rotation and cryptopackage schema upgrades.
2. **DEK-Wrap Nonce (12 bytes) & Tag (16 bytes):** Cryptographically secure nonce and GCM authentication tag generated for wrapping the DEK with the Master KEK.
3. **PII-Enc Nonce (12 bytes) & Tag (16 bytes):** Cryptographically secure nonce and GCM authentication tag generated for encrypting the PII with the local DEK.
4. **Encrypted DEK:** The per-record DEK wrapped by the one runtime-loaded KEK/version in process-local custody. Real AES-GCM primitives do not imply a live Infisical fetch/cache/fallback/rotation integration or automatic retired-key selection.
5. **Encrypted Ciphertext:** The GCM-authenticated ciphertext of the PII value.

### 2.2 Cryptographic Blind Indexes for Secure Exact-Match Searches

To prevent $O(N)$ full-table decryptions when performing user queries by phone number or backup email, the database stores a secure cryptographic blind index:

$$\text{blind\_index} = \text{HMAC-SHA256}_{\text{secret\_pepper}}(\text{lowercase}(\text{NFKC}(\text{trim}(\text{identity}))))$$

This generic construction remains unchanged for phone/generic callers and is not
plain concatenation or anonymous data. **Mailbox identity has an explicit separate
input seam:** NFC/local lowercase/NFC plus strict non-transitional IDNA lowercase
ASCII domain; `ComputeEmail` HMACs those exact canonical bytes without a second
NFKC pass. Verification, new storage, delivery, real/decoy lookup, producer capture,
signer fallback and legal attribution share that profile. NFC equivalents converge;
Persian/Arabic letters, dot/plus variants and NFKC-distinct mailboxes stay distinct.
Malformed/invalid/invisible inputs fail rather than being stripped/aliased.

Producer capture preserves digest and `blind_index_version` generation together;
explicit generation 0 is valid, not missing metadata. Signer storage admission
rejects invalid declared metadata before canonical hashing, with fixed redacted
quarantine categories rather than parser/PII text. Missing capture has its bounded
live-email fallback, not a generic-NFKC algorithm fallback. External producers must
use the same profile/generation before acceptance. Do not send digest/pepper to the
browser, rewrite signed history, rehash old Unicode records or add dual-normalized/
historical multi-pepper search. Existing ASCII and generic-index bytes remain intact.

- **Uniqueness & Indexing:** B-tree indexes enable exact keyed lookup without scanning/decrypting all values. Neither O(1) complexity nor SQL timing secrecy is claimed; equality/frequency/linkage metadata remains visible to database readers.
- **Key Custody:** Operators inject one KEK/version and one pepper/version into local process memory. There is no live Infisical fetch/cache/hot rotation, historical key retrieval or transparent multi-generation reader. Retired backup keys, controlled rotation/re-encryption and verified recovery remain operator obligations. Non-exact PII queries remain prohibited.

---

## Planned Security Authority

This is a **proposed SQL model**, not an applied migration or generated query
contract. Extend existing services and `auth_version`/`auth_epoch` semantics;
never repurpose `lifecycle_revision` or rewrite signed/queued history. Primary
PostgreSQL, not stale replicas or Redis claims, decides earned evidence,
normal/preauth issuance, deadlines/revocation, proof/code/TOTP replay, policy/security
generations and repair barriers (SEC09). Every production human birth requires
mandatory immutable username and at least one verified contact; existing nullable
records/readers are real contracts, not a hypothetical claim/login lane.

### Current Contact Evidence (T14)

`contact_verification_evidence` stores one protected proof for the current
account and channel. Its authenticated envelope binds the purpose, account,
channel, exact canonical destination, method, original server verification time
(UTC at microsecond precision), and origin. Registration records `registration`
only on account birth using the successful link and SMS timestamps from the locked
attempt. Maintenance records `maintenance` only after successful exact ownership
verification and separately authorized finalization. A replay or a fresh check of
an already verified, unchanged association cannot overwrite its evidence. The
account lock and auth-version fence still apply to deliberate reverification.

The contact and evidence are read from one SQL snapshot. A contact update or
removal invalidates old evidence in the same transaction through the database
trigger; returning to an old destination through maintenance requires its own
proof. Pending authority is rechecked under the existing account lock. Populated
contact values, missing proof and unreadable or mismatched proof are not ownership.
Existing v1 ciphertext for `email_link`, `email_otp` and `sms_otp` remains readable
as exact verified evidence where it still matches, without inferring origin or
rewriting its bytes. Use v1/v2-capable readers on all replicas before allowing v2
writes, and retain them for rollback while any v2 evidence exists. There is no
provenance backfill. [T27A](t27a-contact-recovery-cooldown-verification.md)
adds `contact_associations` in migration 30. One current UUID per account
and channel binds the protected generation, original proof and association
times, method, explicit birth exemption, absolute deadline, security version
and terminal reason. Changing T14 evidence retires history. Only account
purge cascades deletion to history and its purpose-bound, expiring
`contact_recovery_fences`. Existing accounts receive no inferred exemption.

Forward-only migration 31 classifies removal or replacement from the changed
user destination before the T14 invalidation trigger deletes the proof. A
remaining evidence change, including blind-index-only invalidation, retires
as revoked. The definer locks evidence in channel order before history. The
upgrade preserves existing terminal reasons, digests, hold restrictions,
erasure cascades, definer ownership and restricted grants. It grants no direct
history updates. Maintenance issuance requires a positive security version;
owner-seeded version-zero rows remain readable and retireable without a backfill.

The [T27 deciding transaction](t27-contact-management-verification.md) uses
the existing T14, T19A, T22A, T40B and T41A schema and privileges. Capture
the before-image on that transaction before updating the association. Join
each notice by its originating audit ID, not merely by version: an addition
or replacement and its verification have distinct IDs but the same new
version. An independent first verification owns one notice. Each fresh maintenance association also records a distinct, non-notifying cooldown fact. An unchanged
evidenced value retains its original ciphertext and verification time.

### Earned Facts and Constraints

Relation/column names below are illustrative; final DDL/retention/ACLs require task
review. References are opaque durable IDs, never raw password/code/session secrets
or private material in diagnostics, notifications or events.

| Planned SQL relation                                    | Explicit earned facts / deciding constraints                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| ------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `account_security_state` / existing `users`             | Nonnegative exact security version, `auth_version`, ordering `auth_epoch`, authoritative policy/category version, independent-MFA requirement and primary/factor generations; one per account. Lifecycle revision is separate. Every relevant credential/contact/role/recovery mutation serializes on the account. Missing policy is denial. An epoch inside a restored backup is not an independent rollback witness.                                                                                                              |
| `authentication_evidence`                               | Account, primary method (`password`/`passkey` only), primary credential/generation, primary verification UTC, actual assertion UV (`verified`/`not_applicable`), actual TOTP factor/generation/matched step/time, separately nullable consumed MFA-backup ID/family generation, original `auth_time`, full-policy completion UTC, captured security/policy versions and original JKT. No contact primary, no `TOTP=true` from backup/enrollment and no full-policy time before all required evidence passes.                        |
| `preauthentication`                                     | Hashed capability, account/evidence ID, JKT, captured versions, fixed absolute UTC expiry, bounded attempts and consumed/revoked state. No normal authority. Primary/MFA facts revalidated at completion; consume once with durable replay/backup consumption and normal session creation in the same transaction.                                                                                                                                                                                                                  |
| `browser_sessions`                                      | Hashed random token, unique public ID, account/evidence ID, kind, original JKT, captured versions, created/activity/idle/absolute UTC and revocation. `created_at <= last_seen_at < idle_expires_at <= absolute_expires_at`. Activity cannot alter evidence/auth time/absolute ceiling. Valid SQL evidence/current policy required at issuance and deciding use; revoked/expired IDs cannot be recreated by delayed retry. Restricted repair is never normal authority.                                                             |
| `action_authorizations` / existing purpose proofs       | Hashed handle or signed-grant reference, immutable account/SID/JKT/purpose/target/earned-evidence/version bindings, original deadline, issuance source and consumed/revoked state. Current generic Step-up is not action-scoped; planned consumers need explicit purpose admission or exact frozen authorization, not invented current claims. Caller-owned deciding SQL transaction spends authority.                                                                                                                              |
| `saved_code_families`, `saved_codes`                    | Account, `family` (`mfa_backup`/`arc`), positive generation, key version, admitted policy and one active generation per account/family. >=128 random bits; purpose/account/generation-bound HMAC-SHA-256 under dedicated external key and distinct family domains. Unique bound verifier; consumed/revoked rows or durable tombstones preserve one-use evidence under approved retention. No routine saved-code expiry; grant/viewer deadlines are distinct.                                                                        |
| `recovery_ceremonies`, `repair_grants`                  | Hashed capabilities, account/target/JKT, original ten-minute deadline, ARC consumption reference, old-contact association/provenance/generation, fresh ownership evidence, captured versions and eligible pre-existing primary evidence for TOTP repair. Grant expiry <=5m and remaining ceremony. One consumed grant mutates one named factor; ordinary category/clear barrier rechecked at admission and final write.                                                                                                             |
| `repair_barriers`                                       | Account, successful repair ID/factor/generation/time, repair-era security/policy versions and nullable later fresh full-policy evidence that cleared it. Never browser/cache/countdown scoped. Clear only at later genuinely fresh full-policy normal admission. A repaired password qualifies for unchanged ordinary password-only policy; required MFA needs actual TOTP/admitted backup.                                                                                                                                         |
| `totp_replay_claims`                                    | Account, TOTP factor ID/generation, matched RFC 6238 step, original acceptance end and outcome. Unique `(account_id,factor_id,factor_generation,time_step)` across login, Step-up, reclaim and replacement. Retain through complete acceptance/skew and uncertainty; Redis flush cannot imply unseen. No raw six-digit code/hash. Multiple accepted-step matching needs a deterministic documented rule.                                                                                                                            |
| `contact_associations` / evidence history               | Account/channel, opaque association ID, exact encrypted canonical destination/keyed index, association/verification UTC, proof method/generation, registration exemption, replaced/removed UTC, `recovery_eligible_at` and security version. Evidence matches exact current association. Added/replaced verified contact eligible >=verification+24h; unknown provenance ineligible. Re-add creates new association; reverification cannot shorten an existing restriction. Last eligible destination protected under account lock. |
| `security_admission`, replay/nonce state                | Purpose-scoped account/destination/subnet/global budgets, verified proof JKT/JTI/nonce identities, fixed windows and bounded capacity. Critical limits cannot silently reset on Redis loss/corruption: durable SQL floors or closed admission required. Preserve stricter existing budgets.                                                                                                                                                                                                                                         |
| OAuth grants/code/refresh/assertion consumption         | Durable principal kind/client/subject/scope/key/session/evidence/version/deadline/revocation and successor/spent metadata; confidential authentication for every applicable exchange. CLIENT has no human/session authority. SQL issuance/rotation preserves one-winner and ambiguous-result refusal.                                                                                                                                                                                                                               |
| Existing privacy/lifecycle/audit/notification relations | Same-snapshot exact private/lifecycle revisions and privacy grants/statuses, nullable email/stable NULL-aware account attribution, metadata-only wire formats and v1/v2 readers. Approved transactional intents precede security-changing writers; never include private values or invent an audit format. Preserve queued recipient/locale/token/deadline exactly.                                                                                                                                                                 |

Illustrative **planned constraint sketches**, not runnable provisioning:

```sql
UNIQUE (account_id, family, generation, verifier);
UNIQUE (account_id, totp_factor_id, factor_generation, time_step);
CHECK (primary_method IN ('password', 'passkey'));
CHECK (primary_method <> 'passkey' OR actual_uv = 'verified');
CHECK (actual_totp = FALSE OR verified_totp_claim_id IS NOT NULL);
CHECK (repair_grant_expires_at <= ceremony_expires_at);
CHECK (repair_grant_expires_at <= grant_created_at + INTERVAL '5 minutes');
CHECK (initial_registration OR recovery_eligible_at >= verified_at + INTERVAL '24 hours');
```

Cross-row complete-policy admission, last-factor/contact counts, barriers and
consumption require transactions; CHECK alone cannot establish them. Persist
verified hardware admission provenance/policy with the authenticator and separately
enrolled independent backup. UV/AAGUID/transport/sync/backup flags are not hardware
proof. Evaluate role admission and privileged use, not inventory alone. HMAC helps
database-read compromise; SQL-writer/application/key compromise remains distinct.

### Global Lock Order

**Planned order agreed with policy/ADR:** global username/security policy guards
in fixed order; applicable existing ledger coordination; account advisory locks in
UUID order; `users` rows in UUID order; deterministic operation rows; intent writes.
Never acquire an earlier class after a later class. Fresh deciding READ COMMITTED
statements follow waits, not a pre-wait CTE snapshot. Current
`apps/identity-api/internal/username/store.go:77-129` and
`apps/identity-api/internal/pglock/account.go:13-39` already impose policy before
account and applicable ledger before account. The whole proposed protocol is not
claimed implemented in every current service.

Proposed operation-row suborder: session/evidence/preauth, contact association,
code family/code, action/repair/ceremony proof, credential/MFA/replay, hold/lifecycle,
then outbox; sort keys within each class. Callers take only needed classes but
declare them before locking, with no mid-operation upgrade. Registration for a
not-yet-existing account takes policy guard then attempt row; allocation of the
new account/children stays inside its birth transaction, never existing-account
attachment. Ledger/audit head locks are separate domains; never invoke synchronous
signing from an account-locked transaction. Durable intent is not chain signing.
Final review must check trigger/FK/purge/hold/role lock effects; documentation is not
a deadlock proof. Existing worker/run/head lock domains remain distinct.

### Deciding Transaction and Failure Behavior

1. Perform bounded password/native/provider work outside long-held locks. Its result is provisional and bound to captured account/policy/factor/ceremony, not authority after a state change.
2. Begin caller-owned primary SQL transaction, take ordered guards/locks and read fresh status/category/security/policy, live session/evidence/JKT, original deadline, purpose/target, family/contact versions, barrier and surviving factors. Check after all waits/slow dependencies and immediately before deciding writes. Missing/expired/stale/unknown facts deny.
3. Consume applicable proof/code/TOTP replay once with mutation or normal issuance; advance versions, set barrier for repair or clear only at fresh full-policy login and preserve required MFA. Metadata audit/notification intent shares this commit. Competing repairs/role/removal operations see one serialized deciding state.
4. Return authority/secret/success only after known commit. Unknown SQL/provider acknowledgement is not rollback: no refund, session reissue, secret retrieval, duplicate birth or automatic replay. Explicit task-defined read-only inspection reports committed/absent/unknown facts, never re-earns authority. Failed fresh-session delivery leaves the account for ordinary login.
5. Update Redis acceleration and dispatch durable intents after commit. **No SQL+Redis/provider atomicity** exists. Cache errors cannot change committed facts or revive authority. A cache hit/miss is not authorization; primary reread or closed admission is required, never reconstruction from unsigned claims.

Regeneration increments only its family generation, revokes derived grants and
never clears the barrier. Ordinary password/passkey changes retain unrelated
uncompromised saved codes but fence derived sessions/proofs via security version.
TOTP changes revoke MFA Backup generation; privilege changes/deletion revoke
consumer families; compromise revokes implicated credentials/families. Preserve
unrelated credentials and actual untyped artifacts until concrete dependency
inventory/owner-approved handling; never interpret one code as both purposes.
[Policy code lifecycle](authentication-and-recovery-policy.md#code-lifecycle)
owns exact issuance/revocation rules.

### Primary, Failover and Restore

Primary-only authority reads need bounded indexes/pooling/contention. Acknowledged
write durability, fencing, replication lag/failover acceptance must be observed;
synchronous HA/zero-loss is not established. A snapshot may resurrect spent codes,
removed credentials, old grants and a clear barrier even after sessions are cleared.
An epoch inside the same backup is not independent rollback evidence. Keep authority
quarantined until post-backup mutations are independently reconciled or affected
authority safely invalidated under approved incident policy. Reconciliation never
recreates earned authority. [Disaster recovery](disaster-recovery.md), SEC16/T42D
own gates; these sketches authorize no database/migration/deployment execution.

The disposable T17 role writer uses the existing account security revision to
fence session, preauthentication and user-token authority. The operator, exact
membership change, scoped context, and audit and notification intents share one
transaction. See the [role transaction and lock order](security-testing-and-readiness.md#t17-operator-attribution-and-role-fence).

### Ordinary SQL registration

[T25](t25-first-passkey-enrollment-verification.md) uses the existing
`session_auth.attempt` row for the first slot, spent-source reference,
candidate handle, label and single reservation. A committed reservation is
non-reusable even if verification fails. Existing retention bounds apply.
Only successful finalization writes an account handle, credential, version
cutoff, event origin and linked notice. No new schema or role grants apply.

## 3. Redis Session & OTP Storage Layout

The following inventory is **current authority-bearing Redis**, not the planned
non-authoritative topology above. Session/grant misses cannot reconstruct authority
from signed tokens; structural validation of Redis evidence still does not prove
it was earned (assessment F06). WebAuthn ceremonies share replica state separately
from sessions/grants/DPoP. Redis ACL/TLS/availability remain necessary now, but do
not establish future SEC09 completion.

### 3.1 Redis Keyspaces & TTL Policies

| Keyspace Pattern                                    | Data Type     | TTL Value                                                      | Purpose                                                                                                                                                                                                                                                                                     |
| :-------------------------------------------------- | :------------ | :------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `identity:session:v1:token:<token_hash>`            | Hash          | Remaining idle lifetime                                        | User, kind, captured auth-version, IP/device metadata, key binding, absolute/idle times and restricted-enrollment claim. Normal sessions default to 2h idle / 24h absolute; restricted sessions have a hard 10-minute lifetime.                                                             |
| `identity:session:v1:id:<n>:<user_id>:<session_id>` | String        | Idle lifetime; revoked marker until absolute expiry            | Owner-scoped public-ID lookup. `<n>` is the UTF-8 byte length of the user ID. Revoked markers prevent delayed creation retries from restoring authority.                                                                                                                                    |
| `identity:session:v1:user:<n>:<user_id>`            | Hash          | Latest indexed absolute expiry                                 | Owner index for live-session lists and atomic account-wide session revocation.                                                                                                                                                                                                              |
| `identity:v1:oauth:code:<code_hash>`                | String (JSON) | At most 60s, capped by parent absolute expiry                  | Single-use code with captured normal-session ID/version, client, redirect URI and PKCE challenge. Consumed with `GETDEL`.                                                                                                                                                                   |
| `identity:v1:oauth:grant:<grant_id>`                | String (JSON) | Parent browser absolute expiry; client grant at most 10m       | Immutable principal/client/scope/key/session/version binding and active/revoked state. Every access JWT references this authority.                                                                                                                                                          |
| `identity:v1:oauth:refresh:<token_hash>`            | String (JSON) | Grant lifetime                                                 | Active/rotated/revoked refresh metadata. Active-token expiry is checked separately; retired evidence survives while the grant can remain usable. Atomic rotation writes the successor and retires the old token together.                                                                   |
| `identity:v1:oauth:user:<user_id>`                  | ZSET          | Latest grant expiry                                            | Account-wide grant index, never a global key scan on the request path.                                                                                                                                                                                                                      |
| `dpop:v1:replay:<scoped_hash>`                      | String        | Complete acceptance window plus a rounded-up Redis millisecond | Hash of realm, verified JKT and JTI; includes allowed future-clock skew and proof-age skew rather than a fixed 60-second cache.                                                                                                                                                             |
| `dpop:v1:nonce:<scoped_hash>`                       | String        | 5 Minutes                                                      | Single-use nonce bound to the authorization-server, resource-origin or dedicated browser realm and verified proof key. No raw proof, nonce or JTI is stored in a key.                                                                                                                       |
| `webauthn:challenge:v1:<sha256_challenge>`          | Hash          | Ceremony TTL, default 5m, maximum 15m                          | Versioned, bounded pending ceremony with exact flow/account/session/applicable DPoP binding and frozen optional registration name. Atomic binding check precedes deletion; wrong bindings do not consume it.                                                                                |
| `otp:sms:secret:{verification_id}`                  | Hash          | 3 Minutes                                                      | Pending phone proof addressed by a 256-bit opaque ID and bound to the exact user, initiating session, normalized phone, HMAC-SHA-256 code hash, issue time, and attempt counter.                                                                                                            |
| `recovery:transaction:{sha256(transaction_id)}`     | String        | 10 Minutes                                                     | One-time recovery-start subject. `GETDEL` consumes the transaction before the submitted recovery code is evaluated, so spent, invalid, and replayed transactions converge on the same failure surface.                                                                                      |
| `rate:otp:phone:{phone}`                            | String        | 1 Hour                                                         | Tracks SMS OTP requests made to a specific phone number.                                                                                                                                                                                                                                    |
| `rate:otp:subnet:{ip_subnet}`                       | String        | 1 Hour                                                         | Tracks SMS OTP requests made by an IP subnet to prevent distributed spam.                                                                                                                                                                                                                   |
| `stepup:replay:v1:{hmac_sha256}`                    | String        | Remaining logical lifetime (<=5 min)                           | Cluster-wide replay claim for either a grant JTI or a TOTP exchange. The suffix is HMAC-SHA-256 over the namespaced logical identity with `STEPUP_REPLAY_HMAC_KEY`; Redis never receives a raw JTI, user ID, or guessable TOTP-derived value. Atomic `SET NX` permits exactly one claimant. |
| `rate:stepup:verify:subnet:{ip_subnet}`             | ZSET          | 1 Hour                                                         | Bounds Step-up verification attempts per IP subnet.                                                                                                                                                                                                                                         |
| `rate:stepup:verify:account:minute:{user_id}`       | ZSET          | 1 Minute                                                       | Bounds Step-up verification attempts per account per minute. This is the window that keeps a 6-digit TOTP passcode out of brute-force reach.                                                                                                                                                |
| `rate:stepup:verify:account:hour:{user_id}`         | ZSET          | 1 Hour                                                         | Bounds sustained Step-up verification attempts per account.                                                                                                                                                                                                                                 |

> **Deployment invariant:** outside explicit development, Step-up replay claims
> use Redis and every replica must share the same `STEPUP_REPLAY_HMAC_KEY`.
> `SET NX` failures and Redis errors fail closed. The in-process replay guard is a
> development-only fallback; it is not safe for horizontally scaled deployment.
> Task 6.2 likewise uses shared Redis for browser sessions, OAuth codes/grants,
> refresh families, and DPoP replay/nonces. Memory backing is only for explicit
> development without Redis and with gRPC disabled; dependency failures never
> trigger fallback. Multi-key session/grant operations require standalone Redis,
> not Redis Cluster.

User JWTs carry `principal_type`, `grant_id`, `sid`, and the captured numeric
`auth_version`. A captured zero is valid; omission is not. Redis JSON stores
versions as decimal strings to prevent Lua double rounding, and session hashes
also preserve exact time/version strings. Each user-token RPC checks current
primary-PostgreSQL status/version after reading Redis authority. Restrictions and
reactivation therefore cannot restore old credentials after failed cache cleanup.
Client grants have no user/session/version authority and do not perform a user
lookup. No successful authorization decision is positively cached.

Normal browser cookies are not sufficient authority: Task 7.3 requires a bound
DPoP key and checks cookie kind/account/expected key/session intent before shared
nonce/replay consumption. Failed authorization does not renew idle activity.
The WebAuthn store preserves 64-bit auth versions/epochs as exact decimal strings,
not Lua JSON numbers; rejects collisions/oversized or corrupt state; uses native
TTLs and two-second request deadlines; and never falls back after Redis errors.
Anonymous login options/verification and reclaim options share subnet rate limits
before allocating challenge/nonce state.

Loss of session/grant records refuses their authority, but loss of a TOTP/Step-up
replay marker can make the same still-valid proof appear unseen (F06). It is not
accurate to claim every eviction/reset fails closed. Use appropriate
ACLs/TLS and an eviction/availability policy suitable for authority, not a
disposable performance cache. Never restore stale session/grant/replay snapshots
after revocation; invalidate the namespace and require new authentication instead.
Client-assertion replay is separately scoped to canonical client/audience/JTI and
shared Redis outside development. Claims survive through the complete accepted
`exp + 60s` leeway window. Redis `TIME` is the common authority for temporal
admission and the atomic expiration check; local replica clocks cannot shorten
another replica's replay window. Claims use rounded absolute `NX PXAT` expiry,
never extend on replay, and fail closed without memory fallback on clock errors.
Atomic replay authority does not by itself certify fleet rollout or Redis operation.

### 3.2 OTP Rate Limiting Structure

**Durable contact admission (T19A).** Migration 15 extends the T16A append-only
`session_auth.admission_charge` ledger with minute, hour and 24-hour contact
windows plus destination lockout intervals. `admission_scope` bounds live counts
by budget, keyed scope and charged time; `admission_contact_expiry` supports
bounded cleanup. Signup preserves ordered partial debits; maintenance and
other configured contact-code issuers reserve all their dimensions together.
Shared SMS scopes stay shared across issuers. The primary clock is sampled
after sorted advisory locks. Hot destination/global keys serialize contenders;
the T16A primary transaction helper bounds acquisition, lock and SQL time.

`session_auth.contact_code` contains a digest handle, AEAD-protected immutable
binding, keyed verifier, original deadline, state and guess budget. No provider
or raw OTP is stored. The primary key selects one code, `contact_code_pending`
bounds the live capacity count, and `contact_code_expiry` bounds cleanup. A
known matching claim permanently closes verification even if the final
operation rolls back. The owning registration or contact transaction still
decides current generation, account, purpose and one-time binding. The SQL
transition guard forbids lowering attempts, moving expiry or reopening a
terminal record. API writers do not delete or truncate authority state.

Each admitted delivery appends one row per applicable quota and one code row
for an OTP. Lockout adds one event only on exhaustion. Rejected ordered
requests can append earlier qualifying debits until those dimensions saturate.
The restricted expirer prunes a bounded batch only after the original deadline
or expiry plus five minutes; cleanup does not replace active state, retained
T14 account evidence or existing legal-hold and account purge paths. These are
storage-growth mechanics, not results of a production capacity measurement.

The legacy Redis design below describes the historical limiter and does not
authorize T19A contact-code paths. Independent phone and subnet dimensions
prevent a composite phone/IP budget from replacing either limit.

#### Sliding Window Implementation via Redis sorted sets (ZSET):

- **Key:** `rate:otp:phone:{phone}`
- **Key:** `rate:otp:subnet:{ip_subnet}` (Subnet calculations group IPs to `/24` for IPv4 and `/48` for IPv6 to block proxy-rotation scripts).
- **Process:** On each request, execution is performed atomically inside a single round-trip using a Redis Lua script:
  ```lua
  local key = KEYS[1]
  local now = tonumber(ARGV[1])
  local window = tonumber(ARGV[2])
  local limit = tonumber(ARGV[3])
  local member = ARGV[4]

  redis.call('ZREMRANGEBYSCORE', key, '-inf', now - window)
  local current_requests = redis.call('ZCARD', key)
  if current_requests < limit then
      redis.call('ZADD', key, now, member)
      redis.call('EXPIRE', key, window)
      return 1 -- Allowed
  else
      return 0 -- Rejected
  end
  ```

---

## 4. ClickHouse Analytical Append-Only Schema (Post-MVP Target)

> ⚠️ **MVP Phase Postponement:** To conserve system resources and avoid over 1.2 GB of RAM overhead on MVP servers, **ClickHouse is completely bypassed in the initial phase**. In its place, the Go backend uses the **`mvp_audit_logs`** table in PostgreSQL (defined in Section 1.1) for audit trailing. The ClickHouse specifications detailed below are retained exclusively as the target deployment blueprint for the post-MVP production phase.

ClickHouse is designed to store audit logs and security analytics. Administrative users do not have `ALTER...DELETE` rights.

### 4.1 ClickHouse DDL definition

```sql
CREATE TABLE audit_logs (
    event_id UUID DEFAULT generateUUIDv4(),
    user_id Nullable(UUID),
    actor_id UUID,                -- Admin/system executing the task
    actor_spiffe_id String,       -- Captured client SPIFFE ID
    event_type LowCardinality(String), -- e.g., 'user.banned', 'role.assigned'
    action_status Enum('success' = 1, 'failed' = 2),
    client_ip String,
    user_agent String,
    payload String,               -- Minimized JSON; audit records still contain personal data
    timestamp DateTime64(6, 'UTC') DEFAULT now64(),

    -- Chained Cryptographic hash for auditing integrity
    chain_hash FixedString(32)    -- SHA-256 hash chaining records together
) ENGINE = MergeTree()
ORDER BY (event_type, timestamp, actor_id);
```

### 4.2 Cryptographic Log Chaining & Batch Signing

To prevent parallel write bottlenecks and lock contention inherent to multi-writer column-oriented ClickHouse configurations, the cryptographic chaining ledger is decoupled from direct database writes:

1. **Asynchronous Ledger Queue:** Go API instances write log records concurrently to a partitioned NATS JetStream queue subject `identity.audit.logs`.
2. **Single-Threaded Signing Consumer:** The current MVP consumer batches both PostgreSQL payloads and their separate canonical-v2 chain nodes, then advances both heads in the append transaction. ClickHouse remains a future deployment blueprint, not the current writer or proof layout.
3. **Current MVP Canonical-v2 Formula:**
   $$\text{leaf\_hash}(N) = \text{SHA-256}\Big(\text{leaf\_prefix} \ \big|\big|\ \text{serialize}\big(\text{record}(N)\big)\Big)$$
   $$\text{chain\_hash}(N) = \text{SHA-256}\Big(\text{chain\_prefix} \ \big|\big|\ \text{chain\_hash}(N-1) \ \big|\big|\ \text{leaf\_hash}(N)\Big)$$

Where:

- `record(N)` is serialized by the existing Go canonical serializer with chain-specific NUL-terminated prefixes; nullable Class C `user_id` is excluded. Stored bytes/hashes are never retroactively rewritten.
- Verification checks links/retained leaves/ledger annotations against the durable heads. Monitoring integration and thresholds remain operator gates; sequence allocation gaps alone are not integrity failures.

### Task 5.5 workflow storage

The fresh baseline includes immutable governance artifacts and policy binding,
legal cases and encrypted revision/review/response history, historical subject
associations, existing-hold links, advisory hold-review state, business replay
records, case-free monthly/year counters and frozen report artifacts. No workflow
subject reference cascades through `users`; original account identity survives
hard deletion while its approved legal purpose remains.

Ciphertexts are bound to their record, scope, purpose and revision. General audit
holds opaque action IDs and bounded outcomes/counts, not case narratives or their
hashes. Cleanup deletes restricted history/associations after original expiry
only when no historically associated subject is held; replay stubs remain under
explicit policy approval. Counters contain no per-case IDs and never derive
request totals from audit attempts. Coverage starts at the first committed
counter. Report payloads and replay results preserve exact bytes; JSONB would
reorder or reformat an approved artifact. Report approvals are revision
bound; year-version synchronization prevents an unchanged approval from covering
different counts. See the [operational gate](admin-operations.md#legal-review-and-transparency-task-55)
for actual tombstone fields and pending retention approval.

### Retained Metadata Inventory

[T07 release validation](devops-operations.md#t07-dataset-release) binds the
original places and CenterType files to an immutable release with documented
provenance and coverage. T08 binds that release to a separate operator manifest
and a PostgreSQL catalog revision. PostgreSQL owns all runtime geography
reads and selection validation. GitHub, SQL Server and protected artifact
storage are outside the request path.

The geography catalog is independent of account personal data. Its five tables
are `geography_catalogs` (file hashes, sizes, source/importer/normalization versions
and import provenance), `geography_types` (revision-specific original type labels),
`geography_places` (permanent numeric source identities and first/last-seen revision),
`geography_place_versions` (immutable complete snapshots including parent/province
and separate normalized prefix-search value), and `geography_catalog_state`
(singleton active revision). No user FK, registration column or encrypted private
location is added in T08/T09. Retired identities and complete historical snapshots
have no cleanup in this increment.

Labels remain the original admitted UTF-8 bytes. Search alone uses NFC, Arabic
Yeh/Kaf folding and collapsed ordinary-space/NBSP/ZWNJ. Composite foreign keys keep
type, parent and province inside the same revision. Snapshot reads resolve every
ancestor at the requested revision; an unversioned retired lookup uses its last-seen
revision, not an invented original meaning. A historical/retired lookup cannot
authorize a new selection. See [geography operations](devops-operations.md#geography-catalog-t08t09).

T10 private-data writes bind the encrypted payload to the account, its private
profile purpose, and the exact lifecycle revision of the private edit. The child
row stores that number as `profile_revision` and verifies it on read. An
independent public profile edit can advance the account's lifecycle revision
without invalidating the last private write. The private ciphertext, child
revision, account revision, and metadata-only intent commit together.

New locations are validated in the private write transaction under a shared
catalog import guard that stays held through commit. The payload includes the
validated `catalog_revision` with the country, province and locality IDs.
An unchanged selection retains its original historical revision.
Registration collection and integration remain planned in T31–T37.

These are actual current inventories, not blanket legal approval. `no_expiry`
means no implemented finite expiry, not anonymous data, approved indefinite
retention or deletion from external records/backups. Baseline's eleven-field hold
and workflow's five-field replay approvals do not cover every table below.
The DDL migrations and current cleanup/replay serializers remain the source of
truth; restore their state consistently and include them in notices/ROPA/DPIA/DSAR.

| Relation / material                       | Retained fields and linkage                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Actual lifetime / cleanup                                                                                                                                                                                                                                                                                                                 |
| ----------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `registration_attempts` pending/failed    | Opaque attempt, capability hash, original JKT, encrypted frozen contacts/handle/ceremony, proof hashes/times/references and immutable expiry/revisions. Transient Class A personal data, not an account or authentication session.                                                                                                                                                                                                                                                                                                                     | Pending 15m, email <=10m, passkey <=5m; proof checks expire independently of physical cleanup. Dedicated bounded cleanup; finite admission capacity prevents unbounded allocation.                                                                                                                                                        |
| `registration_attempts` completed receipt | Capability/JKT-bound outcome, fingerprint, proof/terminal timestamps and resulting-user reference; transient envelope/token/challenge material cleared.                                                                                                                                                                                                                                                                                                                                                                                                | Receipt 1h after completion, current-subject-hold aware. Hold never renews authority; resulting-user FK cascade cannot block lawful purge. Backups keep their independent protected rotation policy.                                                                                                                                      |
| `admin_action_contexts`                   | `action_id`, nullable `account_ref`, `details_encrypted`, `created_at`, `retain_until`; encrypted moderation/inquiry context is still personal data.                                                                                                                                                                                                                                                                                                                                                                                                   | Original `created_at +` approved context duration; strict `retain_until < cutoff`, hold-aware physical cleanup. No clock rewriting.                                                                                                                                                                                                       |
| Contracted `legal_holds`                  | `id`, `account_ref`, `applied_by`, `is_active`, `applied_at`, `review_at`, `released_at`, `released_by`, `request_kind`, nullable `idempotency_key`, `details_purged_at`; `details_encrypted` persists while needed. Original subject/actor/time linkage survives.                                                                                                                                                                                                                                                                                     | Active until explicit release. Narrative clears only strict-before approved release-relative expiry and absent all independent active holds. Eleven-field tombstone remains `no_expiry`; no runtime plaintext columns in the fresh baseline.                                                                                              |
| Live workflow/case associations           | `legal_cases` original clocks, policy/state/revision and preparer/approver/auth-version fields; `legal_case_subjects(case_id,account_ref,current)`; `legal_case_holds(case_id,hold_id,account_ref,current)`. Historical associations remain even when not current.                                                                                                                                                                                                                                                                                     | Expiry is `min(created_at + max_age, closed_at + closed_retention)` where closed; at-or-after equality cleanup only without any historically associated subject hold. Reviews/retries/releases do not reset it.                                                                                                                           |
| `legal_workflow_events`                   | `id`, `scope`, `scope_kind`, `revision`, `purpose`, `actor`, `auth_version`, `action_id`, `created_at`, `body_encrypted`. Bound encrypted revision/review/response/delivery narratives are restricted personal data.                                                                                                                                                                                                                                                                                                                                   | Physical deletion with case/hold-review cleanup at original workflow expiry, subject to independent holds. Not a permanent narrative archive.                                                                                                                                                                                             |
| `legal_hold_reviews`                      | `hold_id`, `account_ref`, `policy_id`, `version`, nullable `next_review_at`; original `legal_holds.review_at` is not overwritten.                                                                                                                                                                                                                                                                                                                                                                                                                      | At-or-after release-relative approved expiry, absent any active hold on account; state and encrypted history are deleted, not represented as never-created history.                                                                                                                                                                       |
| `legal_workflow_replays`                  | Before cleanup, five fields plus `event_id` joining encrypted history. After cleanup exactly `operation`, `scope`, `idempotency_key`, `result_id`, `erased` (`event_id=NULL`). `hold_review` scope/result joins the surviving hold tombstone, so subject/actor/time correlation remains possible. Case scope/result joins a case sentinel/external intake.                                                                                                                                                                                             | `no_expiry` remains the supported replay protocol. No narratives, actors or fingerprints inside the erased stub, but no claim of absence of joinable personal metadata.                                                                                                                                                                   |
| Erased `legal_cases` sentinel             | Retains `id`, `status='erased'`, zero `version`, `content_revision`, `proposal_revision`, `reviewed_revision`, `response_content_revision`, `approved_proposal_revision`, and `decision='pending'`. Policy, received/created/closed/review/expiry times, content/response event IDs, preparer/approver/auth versions become NULL; associations/history are deleted.                                                                                                                                                                                    | No sentinel expiry implemented (`no_expiry`). ID remains correlatable with replay or external records; it is not a reconstructed case or narrative.                                                                                                                                                                                       |
| `legal_transparency_reports`              | `id`, `version`, `year`, `data_version`, `schema_version`, `policy_id`, exact `payload`, `digest`, `status`, `prepared_by`, `prepared_auth_version`, `prepared_at`, nullable `approved_by`, `approved_auth_version`, `approved_at`, `downloaded_at`. Restricted personal approval provenance differs from export-safe aggregate payload.                                                                                                                                                                                                               | No report/provenance cleanup implemented (`no_expiry`). Snapshot/provenance is immutable apart from permitted approval/download transitions.                                                                                                                                                                                              |
| `legal_transparency_replays`              | `operation`, `scope`, `idempotency_key`, bounded JSON `input`, exact-byte `result`. Prepare/approve results retain `id`, `version`, `year`, `data_version`, `policy_version`, `digest`, `payload`, `status`, `prepared_by`, optional `approved_by`, `stale`, `replayed`; download result retains `payload`, `replayed`. Inputs include year/version or exact approval data version/policy/digest; scope links a year or report.                                                                                                                        | No expiry/minimization worker (`no_expiry`). Not covered by the five-field erased workflow-stub approval. No actor/auth-version timestamps are fabricated into the result, but report actor provenance remains joinable.                                                                                                                  |
| Governance provenance                     | `legal_governance_policies`: `id`, complete `artifact` (approval/inventory references, fixture, clocks, numeric periods, field inventories/lifetimes and optional workflow), `installed_by`, `operator_identity`, `action_id`, `installed_environment`, `installed_at`. Baseline: `singleton`, `policy_id`, `bound_at`.                                                                                                                                                                                                                                | Immutable with no expiry (`no_expiry`). Personal operator/action/time provenance and external approval/inventory references require their own governance inventory, not inferred replay approval.                                                                                                                                         |
| Aggregate reporting state                 | Coverage `singleton,started_at`; years `year,data_version`; months `month,received,answered,full_disclosure,partial_disclosure,no_responsive_data,refusal,preservation_acknowledgement`. No per-case IDs.                                                                                                                                                                                                                                                                                                                                              | Permanent/no expiry. Exact small-cell counters stay internal; suppression is not anonymity or differential privacy.                                                                                                                                                                                                                       |
| Both chain nodes/heads                    | Chain `seq,event_id,leaf_hash,chain_hash`; heads `singleton,seq,chain_hash`; sequence allocation state. Event UUIDs/digests can correlate to other records and remain one node per event after body erasure.                                                                                                                                                                                                                                                                                                                                           | No expiry (`no_expiry`), no constant-size post-erasure compaction. Class B payload expiry does not delete these nodes.                                                                                                                                                                                                                    |
| Ledger erasures/receipts/outbox           | Erasures `first_seq,last_seq,operation_id,erased_at`; settings `singleton,audit_subject`. Receipt body `operation_id,cutoff,deleted_count,held_count,dry_run,outcome,highwater_seq` and new `span_manifest_version,span_manifest_sha256`; Class C carries system actor/event UUID/time and leaf/chain digest. Shared outbox retains `id,subject,payload,created_at,published_at,attempts,last_error,admin_action,next_attempt_at` and nullable lifecycle IDs/revisions. These are operation/time/digest-correlatable metadata, not account narratives. | Erasures/settings and retained administrative receipt outbox/Class C material have no finite cleanup here (`no_expiry`); publication is not chaining. Missing future retained receipt material is unavailable assurance, not success. Lifecycle rows have separate approved acknowledged/transport cleanup, not the admin receipt policy. |
| Class C retained payload                  | `seq,user_id,actor_id,actor_spiffe_id,event_type,action_status,client_ip,user_agent,payload,timestamp`; nullable user FK can clear but actor/network/action/hold/digest linkage remains.                                                                                                                                                                                                                                                                                                                                                               | No Class C purge worker or approved implemented expiry supplied here; current indefinite retention is an open storage-limitation gap, not approval.                                                                                                                                                                                       |

`SECURITY_LEDGER_RETENTION=8760h` is exactly 365 days, between 4320h (180 days)
and 13140h (547.5 days); it is not the top of that range. Those are engineering
bounds, not a legally justified period. Class B's original stored expiry and holds
govern payload cleanup only. Identifiers, pepper lifecycle and finite replay expiry
remain separate work; no additional permanent inventory is silently certified.

### Task 5.3 inherited boundary

Legal requests are independent encrypted rows, unique by `(account_ref, request_kind, idempotency_key)`, not actor or globally unique operation ID. The original account reference survives account deletion. Restricted moderation/inquiry narratives are encrypted under the durable action ID; general audit excludes raw lookup identifiers, blind indexes and legal narratives but **is still personal data**. Baseline section 1.7 auditing retains actor/network metadata, action/hold IDs, timestamps and response digests; section 1.8's narrower workflow projection must not be generalized to it.

Review/expiry dates are advisory. Released legal narratives and action contexts require explicitly approved retention durations and hold-aware cleanup. The inherited replay tombstones are linkable pseudonymous records requiring explicit approval of their actual field inventory and nonexpiring lifetime, not anonymous tokens; no finite expiry is implemented. Matching replay returns current state without reactivating a released hold; cleaned narrative tombstones conflict rather than recreating a request. Fresh storage has no plaintext narrative columns; obsolete Backfill/plaintext compatibility is removed. See [admin operations](admin-operations.md#migration-and-contraction).

Task 5.4 adds separately credentialed ledger payload retention, structural verification and read-only receipt reconciliation, not Task 5.3 deployment approval or Task 5.5 narrative-retention approval. External anchors, phone attribution and pepper rotation remain separate. Do not grant API ledger DELETE, head EXECUTE or trigger bypass. Install the complete [packaged inventory](devops-operations.md#canonical-packaged-migration-inventory) through `public.identity_schema_version`, stop incompatible writers and isolate PostgreSQL/Redis/NATS before approved cutover. Down/reset refuse; existing-environment reset needs separate explicit scoped authorization.

### Task 7.6 Legal Disclosure Boundary

The panel changes no schema, signed canonical bytes, stored hashes, retention policy or cleanup. Canonical-v2 attribution joins event UUIDs from `security_ledger_chain.event_id` to retained payload by `seq`. The real signer fixture check must use that same layout before attribution is exposed. Legal JSON `seq` and `coverage.through_seq` are canonical nonnegative decimal strings through `9223372036854775807`; internal `int64` and opaque cursor encoding remain unchanged. Coordinate all callers/replicas without a numeric fallback.

Lookup discloses only core event/reference/time/sequence metadata plus explicitly selected supported fields. It never returns the raw identity, blind index/version, full audit payload or action content. Each page retains the original high-water/observation and rechecks current retention/holds; empty results do not establish no historical activity, one real-world person or complete historical pepper coverage. Preservation presence flags observe current account/payload existence, including soft-deleted/unindexed/expired rows, not completeness. A lookup and a later hold are separate transactions.

The external controlled intake record must retain the exact normalized create tuple for explicit recovery; the browser stores no durable drafts, identifiers, cursors or operation keys. Deploying or rolling back the panel never drops holds, contexts, tombstones, accepted audit/outbox intent or chain data and never resets policy clocks. Baseline audit/narrative/replay/ledger policy approval, privacy notices and ROPA/DPIA/DSAR duties remain operator gates; this boundary does not close Task 5.3/5.4/5.5 or add a Class C purge policy.


### T21A durable factor completion

Migration 16 establishes generation 1 for existing enrolled-factor history and
advances the supported session policy to revision 2. Older SQL binaries reject
the changed manifest; no Redis authority is imported. New successful MFA
enrollment and actual removal advance the factor generation in their existing
credential transaction. Unrelated authentication-version changes and envelope
key rotation retain that generation. SQL factor-management/replacement routes
remain closed until their owners integrate shared admission and replay.

The T21A adapter reserves the exact handle and JKT through T16A before decrypting
and matching the enrolled secret. It snapshots the generation under the account
lock, then performs cryptography outside the transaction. Its deciding transaction
uses policy/account/user/source/preauth order, reads the current generation and
enabled state, inserts the shared accepted step and invokes `CompleteNormalTx`.
The account lock serializes generation writers; no additional factor-row lock
or new UPDATE grant is needed by the restricted session reader. Accepted-step
uniqueness omits purpose, so an admitted step in another purpose conflicts.
The finalizer rechecks live account/category/version/policy/key/claim and exact
matcher/decision windows. Deferred graph checks and the earliest deadline are
checked immediately before commit. Delivery material stays invocation-local.

The migrator performs the initial backfill using its existing account-read
privileges. Credential writers require INSERT/UPDATE on factor generations in
addition to their current MFA mutation grants; the restricted SQL browser role
retains SELECT only. Deployment role approval and fencing remain activation gates.
Historical Redis login remains a separate unchanged authority mode; mixing old
and new factor consumers in one activated installation is prohibited by CP02.

## T41B nullable audit attribution checkpoint

See the [T41B architecture, coverage and acceptance record](t41b-audit-attribution.md).
Canonical formats and retention policies are unchanged. The approved existing
writer integrations and exact delivery-copy lifecycle passed source-bound
GATE01/GATE02 on final delivery `5cf22f6b631dbfcaf5145cc2e6ec5f9d0c59171a`, with
independently matched source/generated identities and owned teardown.
**T41B-C01 completed on 2026-12-09** after the criterion review, final delivery
workflow and merged-source comparison; see the
[closeout evidence](t41b-audit-attribution.md#t41b-c01-closeout-2026-12-09).
PR #21 is merged. Reserved readers alone still do not establish future writer
durability. T22-C01, T13 release acceptance, T41C, privacy/legal limitations and
production activation gates remain unchanged.

## T22A disposable action grants

`db/roles/session_actions.sql` and the matching `OpenActionPrimary` contract
inventory the disposable ordinary action login. The delta permits the existing
password, credential, MFA and contact mutation columns, scoped proof and
pending-operation rows, shared TOTP generation, durable contact admission and
existing lifecycle/security intents. The login-only, cleanup, privileged and
administrative roles retain their own contracts.

Migration 28 admits ordinary Step-up and registration ceremonies in the bounded
`session_auth.attempt` ledger. Their states cannot issue primary login evidence.
The earned UV commitment and one-use Step-up/scoped proof spends use
`session_auth.proof_use`; TOTP earning uses `accepted_step`. The immutable source
reference and original expiry are stored in the pending ceremony or in the new
SQL-authority fields on MFA enrollment and contact-change attempts. Contact
pending destination envelopes authenticate the added binding. Raw grant/proof
capabilities, passwords and submitted codes are excluded. The existing expiry
and erasure procedures retain ownership of session and replay rows, with
bounded expired-only cleanup for the public proof and pending rows.
The caller-owned action transaction follows the [CP02 global lock order](t16a-cp02-session-authority-review.md#transaction-protocol).
Password mutations preserve the consumed grant's typed method/deadline when
checking resulting state before version and intent writes. An independently
committed TOTP code burn survives a subsequent rejection by the deciding
transaction's SID or policy fence.
See [the T22A record](t22a-deciding-transaction-verification.md).

## T23A applied repair-barrier relation

Migration `00029_repair_barrier.sql` adds `session_auth.repair_barrier` with a
unique active account index and immutable successful-repair and exact clearing
facts. The repair epoch supplies monotonic barrier ordering, alongside the
existing account authentication/security version, policy revision and applicable
TOTP generation. Session policy revision 4 fences incompatible SQL binaries.
The clearing transition derives all evidence from a newly staged normal SQL graph
and commits with that session. The account mutex serializes absent and present
barrier rows, with active-row locking immediately after the user row. Runtime
session roles can request only the exact clearing attempt/SID transition;
activation rights remain reserved for future repair writers. Routine expiry does
not remove the barrier or its proof of clearance. Physical erasure follows the
existing pending-deletion and legal-hold retention fence. See the [CP04
transaction and ACL contract](t23a-repair-barrier-verification.md).
