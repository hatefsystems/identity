# T41B audit attribution checkpoint

Status: implementation checkpoint; **T41B-C01 open**. This record describes
repository behavior, not production activation, legal approval or complete
security-event coverage. Baseline: `0d8625e02c0881bbf2ab2c385e1ff98ee702c65e`.

## Prerequisites and baseline

The branch starts at the current fetched `origin/main`. T13 provides nullable
email storage and compatible readers, with independent pre-launch release
acceptance still open. T14 records exact contact verification evidence. T40B
provides the reserved readers, not the future writers. T22-C01 and T41C remain
open. See the authoritative [task records](../.github/tasks/registration-single-contract-tasks.md).

The [baseline main workflow](https://github.com/hatefsystems/identity/actions/runs/47715455680)
failed in `Publish release images`, `Bind all acceptance reports to published
API`: `Acceptance report/artifact validation failed; private diagnostics
suppressed.` It has not been superseded by a successful main run at inspection.
This checkpoint changes no publication policy. Successful baseline jobs are
historical evidence only, not evidence for this branch.

## Architecture and responsibility

References below are repository source locations at this checkpoint; the linked
files are authoritative if line numbers move.

| Component / source                                                                                                                                                                                       | Ownership, transaction and identity boundary                                                                                                                                                                                                 | Failure / privacy boundary                                                                                                                                                     |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [Event and Class B inventory](../apps/identity-api/internal/audit/audit.go), lines 195–245                                                                                                               | Producers describe facts; only the explicit ledger allowlist selects Class B. `account_ref` is the human subject's `users.id`, independent of contact. Actor and subject are separate.                                                       | Adding Class B membership is a retention decision. Administrative/legal and reserved change events do not become Class B.                                                      |
| [Capture recorder](../apps/identity-api/internal/audit/indexing.go), line 45                                                                                                                             | Captures email-only index and pepper generation before asynchronous delivery, using stable account ID; no originating mutation transaction.                                                                                                  | SQL NULL is known absence. Lookup failure/invalid email remain unavailable, not known absence. No empty digest or mobile substitution. Existing best-effort semantics remain.  |
| [Envelope](../apps/identity-api/internal/audit/envelope.go), lines 46, 145; [reserved reader](../apps/identity-api/internal/audit/security_change.go), line 21                                           | Audit v2 envelope freezes event UUID, actor, subject, time and payload. Reserved changes require canonical nonzero identities, API workload label, committed success and exact bounded allowlists.                                           | Reserved payload at most 512 bytes; no security/network fields. Existing administrative formats keep their separate permissions. v1 input is quarantined, not rewritten.       |
| [Recorder/publisher](../apps/identity-api/internal/audit/publisher.go); [spool](../apps/identity-api/internal/audit/spool.go)                                                                            | Bounded asynchronous publication; ordinary recorder assigns event identity outside the business transaction.                                                                                                                                 | Broker acceptance is not signing, chain inclusion or durable business intent. Spool/log fallback does not make a mutation transactional.                                       |
| [Signer](../apps/identity-api/internal/audit/signer/signer.go), lines 380, 418, 782, 830                                                                                                                 | Single-writer advisory lock, durable heads and batch SQL transaction; locks accounts/subjects, deduplicates event UUIDs, allocates signing-order sequences, appends audit and applicable ledger atomically.                                  | Unknown head state prevents further writes until reseed. Missing index is distinct from missing stable account. No broker/provider calls are added under account locks.        |
| [Canonical formats](../apps/identity-api/internal/audit/chain.go); [golden vectors](../apps/identity-api/internal/audit/chain_golden_test.go)                                                            | Domain-separated audit/ledger leaf and predecessor hashes; immutable chain nodes separate from erasable bodies. Ledger canonical body includes account_ref, nullable index and pepper version. Audit canonical body excludes live `user_id`. | No canonical format, historical signature/hash, key version or predecessor is changed. Here “signer” is the existing hash-chain worker; no new signature system is introduced. |
| [Schema](../apps/identity-api/db/migrations/00001_initial_schema.sql), lines 304, 312, 789                                                                                                               | Class C user FK uses SET NULL; Class B account_ref has no user FK. Immutable guards allow only authorized FK nullification, not arbitrary body edits.                                                                                        | Null references do not prove erasure, anonymity or prior existence. Ledger/index metadata remains pseudonymized and linkable under its existing retention contract.            |
| [Admin action transaction](../apps/identity-api/internal/adminaction/service.go), lines 175–235                                                                                                          | Privileged mutation/disclosure and exact UUID/time/context/outbox share one deciding SQL transaction. Existing publisher uses its restricted lane.                                                                                           | Required disclosure intent precedes protected response. This lane is not reused for ordinary security changes.                                                                 |
| [Lifecycle intent](../apps/identity-api/internal/lifecycle/enqueue.go); [publisher](../apps/identity-api/internal/lifecycle/publisher.go); [cleanup](../apps/identity-api/internal/lifecycle/cleanup.go) | Originating privacy/contact/profile SQL transaction owns existing lifecycle row, UUID, authoritative time/revision. Retry reuses row/ID.                                                                                                     | PubAck means broker acceptance only; cleanup preserves holds and existing failure semantics. `IDENTITY_USERS` is not a factor/authority audit lane.                            |
| [Privacy service](../apps/identity-api/internal/privacy/service.go), lines 402, 561; [purge](../apps/identity-api/internal/privacy/purge.go), line 387                                                   | Request/cancel status intent and hold-checked terminal tombstone belong to deciding transactions. Purge revision is last locked revision plus one.                                                                                           | Additional privacy recorder events remain best effort; lifecycle durability does not imply signed audit inclusion.                                                             |
| [Retention](../apps/identity-api/internal/audit/retention/store.go), line 138; [legal lookup](../apps/identity-api/internal/legalhold/lookup.go), line 68                                                | Existing hold-aware maintenance, restricted legal authorization and selected disclosure; immutable chain remains verifiable after eligible body erasure.                                                                                     | No retention period, legal basis, disclosure field or permission is added.                                                                                                     |
| [NATS connection](../apps/identity-api/internal/natsjs/natsjs.go), line 93; [operations](devops-operations.md)                                                                                           | Workload connection configuration and broker subject ACLs must authenticate publishers. Envelope workload labels alone do not authenticate a process.                                                                                        | Repository tests do not certify deployed broker credentials/ACLs. Production ACL validation remains unverified.                                                                |

The initial attribution checkpoint changed no schema, role, grant, broker subject, retention deadline, canonical field or public API field. The subsequently approved ordinary-intent implementation adds migration 17 and scoped workload capabilities; it preserves the existing broker subject, signed formats and retention boundaries. Runtime role probes and real
restricted-role integration remain required; static schema inspection alone
cannot establish deployed permissions.

## Coverage matrix

The exact metadata operations/revisions are defined in the
[T40B wire inventory](api-design.md#security-event-obligations-t40b) and
[deciding transaction and idempotency inventory](data-architecture.md#security-event-intent-t40b).
Those inventories remain authoritative; this table records writer coverage.

For every reserved obligation below: actor is the authenticated human actor;
subject is the affected account; event identity must be one opaque UUID per
committed fact, independent of revision. Exact UTC time and canonical bigint
revision strings belong to the deciding transaction. Distinct facts can share a
revision. Required intent failure must roll back the mutation. No-op, rejection,
expiry and rollback emit no committed-success fact. Unknown commits require
read-only reconciliation; retries reuse original event identity.

`reader only` means strict audit-v2 compatibility exists, **not** that an
originating mutation or signer delivery was verified. Existing legacy audit
names are not substitutes for a missing reserved obligation.

| Event / admitted operation                   | Producer and actual transaction owner                                                     | Attribution / metadata contract                                                          | Durable intent and route                                                                                                  | Verification / status / downstream owner                                                                                                                                                     |
| -------------------------------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Password added/changed/removed               | `passwordmanager.Service.Mutate`, service.go:111                                          | `security.change.password`; resulting auth_version, operation only                       | Mandatory reserved intent in the same mutation/proof/version transaction                                                  | **Implemented, verification in progress**; explicit intent-failure rollback test. T24/T22A redesign stays downstream.                                                                        |
| Passkey added/removed                        | `webauthn` registration/removal; server/webauthn.go:835,585 best-effort recorder          | Existing `auth.webauthn.credential.*` Class B; reserved `security.change.passkey` reader | Reserved added/removed intent in the existing deciding transaction; Class B recorder preserved                            | **Implemented, verification in progress**; restricted-login rollback and unknown-commit tests. T25 remains separate.                                                                         |
| TOTP enabled/disabled; replacement reserved  | `mfa` mutation; server/mfa.go:207,253 recorder                                            | Existing enabled/disabled Class B; reserved `security.change.totp` reader                | Reserved intent derived from actual locked enabled/secret changes; Class B recorder preserved                             | **Current enable/disable implemented, verification in progress**; rollback covers factor/enrollment/authority. No enabled-factor replacement writer exists; T26 owns that future obligation. |
| Email added/replaced/removed/verified        | `contactmanager.Finish/Remove`, service.go:598,742; registration owns initial association | Reserved contact channel/operation/auth_version; exact provenance remains T14            | Reserved association and verification facts plus existing lifecycle projection in one transaction; removal gate preserved | **Implemented, verification in progress**; failure after enqueue restores contact/evidence/version. T27/T27A remain downstream.                                                              |
| Mobile added/replaced/removed/verified       | Contact transaction; server/phone.go:232,268 legacy recorder                              | Existing verified/removed Class B; reserved metadata-only contact reader                 | Reserved contact intent in actual Finish/Remove and initial verified registration transactions                            | **Implemented, verification in progress**; truthful NULL email retained. T27/T27A remain downstream.                                                                                         |
| Contact cooldown started/cleared             | Current contact eligibility transaction where present                                     | Reserved contact operation and checked auth_version                                      | Projection notification or passive expiry is not proof of a committed cooldown fact                                       | **Not established**; T27A owns future transition writers.                                                                                                                                    |
| Role granted/revoked                         | Existing admin action/role transaction                                                    | Existing privileged Class C audit; reserved `security.change.role` omits role details    | Existing operator admin.role.granted/revoked intent stays in its privileged lane and approved metadata contract           | **Existing transactional coverage retained**; operator launcher attests workload/actor, no ordinary API label fabricated. Future reserved role writers belong to T17/T17A.                   |
| Normal authority issued/revoked              | SQL session authority finalizer/revocation transaction                                    | Reserved `security.change.authority`; committed checked/resulting auth_version           | Reserved issued/revoked intent in SQL normal-authority finalization/explicit revocation transaction                       | **Implemented, verification in progress**; real-replica issuance/revocation failure tests. Refresh/passive expiry emit no fact.                                                              |
| MFA backup family issued/regenerated/revoked | Existing recovery-code batch service is not proof of approved family protocol             | `code_family`, family=mfa_backup, positive generation/revision                           | No approved-family writer demonstrated                                                                                    | **Reader only**; T28A writer obligation. Regeneration is one fact, not a second revocation.                                                                                                  |
| MFA backup used                              | Existing recovery code consumption is not primary-bound T28B acceptance                   | `code_family/used`, mfa_backup only                                                      | No approved-family writer demonstrated                                                                                    | **Reader only**; T28B. Distinct uses need distinct IDs at same generation.                                                                                                                   |
| ARC family issued/regenerated/revoked        | Future family transaction                                                                 | `code_family`, family=arc; never used                                                    | No writer                                                                                                                 | **Reader only**; T28A.                                                                                                                                                                       |
| ARC restricted grant                         | Future consume-and-grant transaction                                                      | `arc/granted`; consumed positive ARC generation                                          | No writer                                                                                                                 | **Reader only**; T28C. No duplicate code-family used fact and no normal authority.                                                                                                           |
| ARC password repair                          | Future exact-grant repair transaction                                                     | `arc/repaired`, factor=password, auth_version and family_generation                      | No writer                                                                                                                 | **Reader only**; T29A. No duplicate ordinary password fact.                                                                                                                                  |
| ARC passkey repair                           | Future exact-grant repair transaction                                                     | `arc/repaired`, factor=passkey                                                           | No writer                                                                                                                 | **Reader only**; T29B.                                                                                                                                                                       |
| ARC TOTP repair                              | Future exact-grant repair transaction                                                     | `arc/repaired`, factor=totp                                                              | No writer                                                                                                                 | **Reader only**; T29C.                                                                                                                                                                       |
| Deletion request                             | `privacy.Initiate` transaction, service.go:402                                            | lifecycle v1 updated/pending_deletion, status marker, lifecycle_revision                 | **Existing transactional lifecycle outbox**; separate privacy audit best effort                                           | Existing lifecycle integration tests; not proof of audit-chain inclusion. T30A authority redesign excluded.                                                                                  |
| Deletion cancellation                        | Privacy reclaim transaction, service.go:561                                               | lifecycle v1 updated/active, status marker, lifecycle_revision                           | **Existing transactional lifecycle outbox**                                                                               | Existing lifecycle/privacy integration tests; T30B redesign excluded.                                                                                                                        |
| Physical purge                               | `Purger.purgeSubject`, privacy/purge.go:282,387                                           | lifecycle v1 deleted tombstone; last locked lifecycle_revision+1, no status              | **Existing hold-checked transactional outbox**, terminal row independent of users FK                                      | Existing lifecycle/purge/hold tests; no new retention authority.                                                                                                                             |

Legacy login, step-up, OAuth, phone, passkey, TOTP and recovery events retain
the existing Class B inventory. Failed/unresolvable attempts, session logout,
profile reads and administrative/legal events retain their existing Class C
contracts. No unsupported operation is synthesized, and no queued historical
record is converted into a missing reserved event.

## Changes and verification contracts

Token audit attribution now requires the token service's internal
`PrincipalUser` result and a nonzero human account UUID. `PrincipalClient`, an
unknown principal, malformed/empty/zero identity and request-controlled grant
type cannot fabricate a human account. The service already left machine audit
subjects empty; this is boundary hardening, not evidence of an existing
exploitable machine grant. Transport-only principal fields are excluded from
JSON. Existing token bytes, authority decisions and HTTP response shape stay
under their current contracts.

Capture vectors cover present, replaced, NULL, unavailable, blank, whitespace
and mobile-shaped identities while preserving the same account_ref and caller
object. Invalid/unavailable values never become known absence or an empty
identity digest. Existing allowlist and canonical golden vectors remain intact.

The real signer test now covers present/SQL NULL email and deletion before/after
signing. It uses PostgreSQL, JetStream, producer capture, the real worker and an
independent chain reader. Post-signing deletion compares all persisted
verification fields with only user_id nullified, then recomputes retained
leaves/chains. NULL email retains account_ref and must not appear in email-index
lookup. Duplicate delivery, out-of-order same-revision facts, strict quarantine,
Class C injection and PubAck-without-signer checks remain in that fixture.
This does not establish missing mutation-intent rollback or deployed ACLs.

## Owner decision: attribution after purge (2026-12-07)

The owner explicitly approved T41B-F01 as follows: retained post-purge account
attribution applies **only to the existing approved Class B inventory**. Reserved
`security.change.*` events remain Class C, correctly identify the affected live
account when recorded, and keep their existing nullable subject-reference
semantics. They do not require a permanent affected-account reference after
physical purge. Authorized FK nullification must not change signed canonical
bytes, historical hashes or chain verification.

This resolves the attribution scope question. It does not waive security-event
coverage or transactional intent. No new permanent identifier, Class B member,
canonical format, retention period or legal basis is authorized. Retained actor
identifiers and other linkable metadata remain subject to existing privacy
controls; a NULL subject does not establish anonymity. T22-C01, T41C and all
other outstanding acceptance remain independently open.

## Approved ordinary-security intent routing

Inspection confirms that `event_outbox` is the existing compatible SQL storage,
but neither current publisher admits ordinary reserved security facts. Lifecycle
claims/updates/cleanup accept only four `identity.user.*` subjects, with one
lifecycle revision per account. Admin claims require `admin_action=true` and
privileged transaction provenance. Ordinary facts may share an auth_version and
must not use either contract. No current mandatory publisher can deliver a
reserved intent simply by inserting it into the table.

The proposed extension reuses **event_outbox and the existing audit stream,
signer, envelope v2, Class C classification and canonical formats**. It adds no
second audit store or security ledger. The owner approved this routing/permissions contract and delivery-copy lifecycle on 2026-12-07. Its implementation and mandatory verification are in progress; this is not production provisioning or activation.

1. **Migration:** add `security_change boolean NOT NULL DEFAULT false` to
   `event_outbox`, mutually exclusive with `admin_action` and lifecycle metadata.
   Add partial pending and delivered indexes scoped to that marker and a guard
   preventing modification of ID, subject, original payload, occurrence time and
   marker after insertion. Existing rows default false; no historical event is
   rewritten or synthesized. Use the next forward migration (currently 00017),
   with lineage/restore tests; do not change old migration bytes. No account FK,
   permanent subject column or revision-unique index is added.
2. **Originating transaction:** a narrow `audit.EnqueueSecurityChangeTx` helper
   takes an existing `pgx.Tx`, authenticated actor, locked affected account,
   admitted operation and exact committed revision. It allocates one event UUID
   per distinct fact and one microsecond UTC occurrence time, validates the
   existing reserved envelope/512-byte allowlist and inserts its exact bytes on
   the configured existing audit subject. It never opens/commits a nested
   transaction, reads email, derives an identity index, or calls NATS/signer.
   Any helper error prevents the caller from committing authority consumption,
   factor/contact/session mutation and revision changes. Known no-ops and
   replays enqueue nothing; uncertain commit returns existing outcome_unknown
   and does not automatically repeat a mutation.
3. **Publisher:** a separately provisioned ordinary-security worker claims only
   `security_change=true` rows with `FOR UPDATE SKIP LOCKED`, using existing
   lifecycle batch/timeout/backoff patterns. It validates exact marker, stored
   ID/time, audit subject and original envelope, publishes unchanged bytes with
   original Nats-Msg-Id and expected stream, and records checked PubAck. It holds
   outbox row locks only, never an account lock during network calls. Poisoned
   or unavailable work remains pending with bounded reason codes and visible
   backlog; there is no silent timeout discard or generated replacement ID.
4. **Delivery states:** committed intent, checked broker acceptance, signer
   inclusion and verified chain inclusion remain separate. PostgreSQL signer
   deduplication survives JetStream's finite duplicate window. PubAck/bookkeeping
   uncertainty retries original intent and cannot manufacture a second fact.
   No universal exactly-once transport claim is made.
5. **Privacy and cleanup proposal:** the temporary envelope includes its original
   live subject/actor until signed. It is restricted operational delivery data,
   not a new permanently retained subject index. Delete a delivered intent only
   after exact original-envelope audit leaf/inclusion reconciliation and a hold
   recheck under the existing account lock, outside broker calls. Keep pending,
   unknown, mismatched or held rows for reconciliation. Do not add a numeric
   retention period. Confirm this delivery-copy lifecycle explicitly; Class C's
   existing indefinite body-retention gap is unchanged and is not legal approval.
   After deletion of the outbox copy, existing Class C FK/nullification semantics
   alone govern the subject. No new protected data is exposed through APIs.
6. **Least privilege:** the API gets INSERT for this marker through a scoped
   insert boundary, never ordinary-worker delivery UPDATE/DELETE. The publisher
   gets marker/subject-scoped SELECT and delivery-column UPDATE only. A separate
   cleanup capability gets guarded deletion after inclusion/hold checks. Neither
   gets admin_action lane access, signed-table mutation, raw identity secrets,
   signer insertion, retention-date edits or legal-hold overrides. Existing
   provisioners, runtime probes and disposable role tests must enforce these
   capabilities; deployments require their own approval. Use a fixed-search-path
   SECURITY DEFINER enqueue function owned by the non-runtime schema owner,
   revoke PUBLIC execution, and grant only its execution to admitted API roles.
   The marker's insert guard must also reject direct runtime inserts (including
   roles with pre-existing table INSERT), admitting the function owner's path;
   table grants alone are insufficient. Publisher/cleanup RLS must constrain the
   exact marker and provisioned audit subject. Test inherited role memberships,
   direct INSERT and marker changes as negative cases.
   Broker ACLs allow only the existing configured audit subject to this workload,
   with no lifecycle/topology privileges. Admin and ordinary publication currently
   share AUDIT_SUBJECT, so ACLs cannot distinguish their event types: typed
   envelope validation and the SQL lane enforce that distinction. No claim of
   broker-enforced event-type isolation is made. Labels are not workload authentication.
7. **Writer integration and acceptance:** first integrate existing password,
   passkey, TOTP, contact and SQL normal-authority transactions at their real
   commit points. Existing admin-role intent stays under its admitted admin
   contract; avoid duplicate facts. Existing deletion lifecycle intent remains
   unchanged. Future saved-code/ARC/repair writers remain downstream obligations.
   Test each implemented writer's exact fact, revision, no-op/replay behavior,
   forced intent failure rollback and lost commit acknowledgement with real SQL;
   then test broker restart/loss, worker restart, signer outage, duplicate and
   same-revision concurrent facts, purge/hold races, grants and independent
   verification using the existing owned-service harness. Extend an existing
   mandatory CI suite's assertions/inventory without weakening any gate.

**Owner approval, 2026-12-07:** implement this lane, forward migration, scoped publisher/cleanup capabilities, bounded reconciliation and exact-inclusion/hold-aware delivery-copy erasure. The owner additionally requires real dependency loss/restart, conflicting UUID content, runtime-role isolation, privacy-safe observability and complete final-source GATE01/GATE02 evidence. PR #21 remains draft and T41B-C01 stays open.

**Implemented foundation, verification in progress:** migration 17, scoped SECURITY DEFINER functions, workload-to-subject capability configuration (no human data), transaction-owned producers, ordinary publisher/reconciler, guarded cleanup, and command/image packaging are implemented on the draft branch. The workload configuration only binds existing database role names to exact subjects/capabilities; it is not another audit store or account identifier index. SQL capabilities avoid enabling table-wide RLS on unrelated existing lanes. Runtime direct updates/deletes are rejected by the marker guard even with inherited table grants.

Exact reconciliation also requires a temporary signer-observed wire digest/sequence, written atomically with a newly inserted signed node. This distinguishes conflicting unsigned subject references even after purge; a later duplicate never creates or overwrites the original observation. The receipt and bounded proof progress live only on the original delivery row and disappear with it. Canonical bytes, permanent chain nodes and Class B membership are unchanged. The existing signer receives only scoped function execution, not outbox UPDATE/DELETE.

Status/worker observations expose fixed aggregate counters, oldest outstanding times and total shared outbox bytes. `pending` counts remaining ordinary delivery copies, not missing business commits; checked broker acceptance, observed matching signer inclusion and verified chain inclusion remain separate. Held/poisoned/conflicting/unproved copies remain visible and are never deleted to control backlog. Table bytes are shared-table storage, not a claim of precise per-lane size. No production-scale measurement is claimed.

## Acceptance and continuation

| Criterion | Checkpoint disposition                                                                                                                                                     |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T41B-F01  | **Open**: implemented writers and approved scope recorded above; final-source coverage and failure evidence remain required.                                               |
| T41B-S01  | Focused boundary hardening and negative tests; complete prohibited disclosure/transactional writer evidence remains open.                                                  |
| T41B-U01  | Existing canonical/allowlist vectors plus new attribution tests; final check results recorded with delivery evidence.                                                      |
| T41B-I01  | Real signer fixture expanded; hosted signer/retention/lifecycle/role tests required on this source. Future writers remain explicitly assigned downstream.                  |
| T41B-X01  | Existing concurrency/failure suites retained; targeted mandatory-intent rollback/race tests added; final evidence pending, no all-topology failover or exactly-once claim. |
| T41B-B01  | N/A for pipeline; no admin/legal UI contracts changed. Existing workflow browser regressions remain required.                                                              |
| T41B-D01  | Architecture, event inventory, privacy boundary and open obligations recorded here.                                                                                        |
| T41B-C01  | **Open** until ordinary routing/writer implementation and all applicable evidence are complete. PR remains draft.                                                          |

Continue verifying the approved ordinary-security routing and implemented
transaction-owned intent for existing writers: rollback, uncertain
commit recovery, broker/worker/signer loss and runtime grants using disposable
services. Downstream saved-code/repair writers stay with their named tasks.
Do not close T22-C01, T13 release acceptance or T41C. No production-scale
throughput claim: no new benchmark was run. Existing bounded batches and
single-chain serialization are unchanged.

## Verification evidence

Focused local pass uses Node 24.18.0/npm 11.21.0, Nx 23.1.0 and the installed
Go 1.26.5 toolchain with GOTOOLCHAIN=local and CGO_ENABLED=1 for race detection.
The host default Go 1.27.3 was not used for verification. All Nx commands use
CI=true, NX_DAEMON=false and NEXT_TELEMETRY_DISABLED=1.

- PASS: `npm exec -- nx exec -p identity-api -- go -C "$PWD/apps/identity-api" test -race -count=1 ./internal/audit/... ./internal/oidc/token ./internal/server`, seven test-bearing packages. Nonverbose output does not establish a test-level skip count.
- PASS: same Nx/go invocation with `vet` for the seven packages.
- PASS: same Nx/go invocation with `test -tags=integration -run='^$' ./internal/audit/signer`, compile only; no runtime integration acceptance claimed.
- PASS: changed Go files produce no `gofmt -l` output; `git diff --check` is clean.
- Documentation references initially failed because the new record lacked its README index entry; the index was corrected before the final pass.
- Hosted verification: the branch workflow must supply quality, exact eight-suite integration aggregate, thirteen-package race aggregate, frontend, browser and Compose results. Final run/SHA and conclusions are reported in the draft PR; pending/failed jobs are not acceptance.
- No local disposable services were started. Hosted teardown must pass independently; no production resources were touched.

At the initial attribution-only checkpoint, no database or protobuf contract
changed. Migration 17 and its generated inputs were added in the later routing
checkpoint below. Full local suites, database integration, browser and Compose runs
are delegated to their existing workflow jobs under task-verification policy;
manual/deployed ACL/independent legal review remain unverified.

## Ordinary-intent implementation checkpoint verification

The frozen local foundation passed the following focused checks before its next
coherent push. These are checkpoint observations, not final T41B acceptance.

- Real owned PostgreSQL/NATS integration with race detection: `npm exec -- nx exec -p schemas -- node "$PWD/.github/scripts/portal-harness.mjs" --integration-race-package=./internal/audit/signer`: **68 reported tests, one package, zero failures/skips; teardown confirmed**. New tests exercise transaction rollback, strict SQL admission, immutable fields, denied direct runtime writes, bounded proof/hold cleanup, conflicting unsigned subject references after purge/replay, actual separate restricted logins, real broker acceptance with lost acknowledgement, duplicate delivery after the real broker deduplication window, original wire-byte/UUID reuse, real signer inclusion and guarded cleanup. This does not claim all remaining failure/race obligations.
- Scoped Go race tests and vet passed for audit packages and changed password/contact/registration/MFA/passkey/session/server/migration packages and commands. The new worker package is exercised through the real signer integration suite; no mock-only delivery acceptance is substituted.
- `identity-api:sqlc-vet` passed. SQL/protobuf generated inputs were regenerated using the repository targets; generated trees remain uncommitted and will be identity-bound by hosted evidence.
- The four affected CI policy test files passed **334 tests, zero failures/skips**: smoke-image, portal-harness, Compose and registration-browser policy tests.
- Live documentation references and `git diff --check` passed. A preliminary proof run passed its tests but failed the harness source-freeze check after concurrent source edits; that run is rejected as acceptance. The later frozen run above passed with confirmed teardown.

Still required: mandatory intent failure through each actual mutation boundary,
additional lost-commit/restart/concurrent writer/signer/hold/purge cases, real
broker workload ACL negatives, finalized event coverage records and final-source
hosted GATE01/GATE02. T41B-C01 remains open. The approved retained-attribution
scope decision alone does not close any missing writer or verification gate.

## Mutation and workload verification checkpoint, 2026-12-08

The next checkpoint adds real rollback probes after ordinary intent persistence
for password, passkey, TOTP, contact and complete account birth, plus SQL normal
issuance/revocation denial. Unknown passkey commit acknowledgement preserves one
original intent and does not replay enrollment. Migration history and exact
application-table inventory assertions now include migration 17 and its one
workload capability table; no previous migration was edited.

A frozen owned signer race run passed **71 tests, one package, zero failures and
zero skips**, with complete teardown. It adds concurrent account writers and
signing/cleanup, rejects repeatable-read cleanup, and observes a real account-lock
wait before a newly committed hold. A synthetic authenticated broker publisher
can publish only to the existing audit subject; other audit/lifecycle subjects
and stream deletion are rejected. The shared subject still cannot distinguish
reserved event types from arbitrary same-subject content. Typed envelope/schema
validation and authenticated provisioned workloads remain necessary. Subsequent
restart additions require fresh evidence before acceptance.

The geography-only acceptance runtime retains its read-only grants. Startup
requires the enqueue capability for runtimes with relevant account, passkey or
normal-session mutation rights; the actual mutation transactions always require
the scoped enqueue boundary and roll back if it fails. No read-only worker gains
enqueue permissions to satisfy startup.

Historical exact-head CI run [47852943247](https://github.com/hatefsystems/identity/actions/runs/47852943247)
on `6d575417c362d3d14cab4727b7597786032c4ef7` failed lint, stale migration/inventory
assertions, restricted first-passkey runtime grants and geography startup. Those
results are not acceptance. PR #21 remains draft; final-source GATE01/GATE02 and
remaining explicit failure/restart/purge obligations are still required.

The broader owned `test-security-db` diagnosis reported **3,667 passed tests,
four failures, zero skips and confirmed teardown**. The remaining function
inventory assertion is corrected from 15 to 29 (migration 17 introduces exactly
14 public functions). The restart fixture now waits for the original client's
independently jittered reconnect; reconnect buffering remains disabled. A
focused owned dependency diagnosis then passed the initial migration, SQL MFA
completion and ordinary broker/signer/cleanup tests. This is diagnostic evidence,
not the required complete suite inventory. The isolated SQL MFA failure did not
reproduce; final-source hosted evidence remains required.

Operational capacity assumptions: the default publisher processes at most 50
rows per batch and polls every five seconds; its per-message publication wait
is at most five seconds within a 30-second batch. These bounds are configuration
limits, not measured throughput. Reconciliation retries are capped at one hour.
Cleanup proves at most 1,000 chain nodes per copy per call and persists progress;
its cost grows with retained chain length. Operators must provision capacity
above sustained mutation volume, monitor lag and shared database growth, and
alert on unavailable or missing worker observations. Broker publication holds
only delivery-row locks; contention with signer receipts remains bounded by the
worker deadline. Unverified backlog is never erased to meet capacity targets.

A subsequent frozen signer race checkpoint passed **72 tests, one package, zero
failures/skips and complete teardown**, including real broker restart and the
actual privacy purger racing with guarded delivery-copy cleanup. The purge
still commits its existing terminal lifecycle obligation, nulls only the live
audit subject reference, and leaves signed history intact.

Final review also corrected publisher/cleanup scheduling: once a receipt-bearing
copy has been observed as included or entered cleanup processing, publication
polls cannot keep moving its shared due timestamp. Unsigned held copies remain
eligible for bounded reconciliation. Aggregate observed-inclusion counts use
matching signer wire receipts, and inclusion-lag age excludes those already
observed copies. These are signer observations; verified chain inclusion still
requires the guarded proof. Fresh evidence for this scheduling correction is
required before delivery acceptance.

The scheduling correction passed the frozen owned signer race suite: **72 tests,
one package, zero failures/skips; teardown confirmed**. SQL vet, focused Go race
and integration-tag vet, live documentation references and diff formatting also
passed. The 186 harness policy tests passed with the synthetic broker fixture.
These are focused checkpoint checks; the full hosted matrix on the pushed SHA
remains mandatory and T41B-C01 remains open.

## Hosted checkpoint 4f0662f

Exact-source run [48004267622](https://github.com/hatefsystems/identity/actions/runs/48004267622)
used `4f0662ffec8f57d70292fd5cabbe0a5f24153174`. All eight disposable integration
cells and all thirteen race packages passed, as did their exact inventories,
frontend, portal, geography and both admin browser locales. The isolated SQL MFA
failure did not recur. Quality passed normal lint and failed integration-tag lint
on five test-helper issues: variable file access, a builtin-shadowing name, and
context parameter ordering. The correction uses four literal allowlisted role
files, a distinct variable name, and context-first helper signatures. Assertions,
runtime grants, timeouts and acceptance inventories are unchanged.

Registration image acceptance and Compose acceptance were blocked by that quality
failure and remain unverified. The release publication job is inapplicable to a
task branch. Complete final-source GATE01/GATE02 remains required; C01 stays open.

## Real conflicting-wire verification

The conflicting-subject/purge/replay case now publishes through the actual
restricted authenticated JetStream publisher and durable consumer before the
real signer. Consumer acknowledgement is observed independently of PubAck. The
second original-UUID delivery uses a fresh disposable stream to force it through
the signer; the separate ordinary-retry case proves actual dedup-window expiry.
The conflicting signer receipt cannot be repaired by replay after both nullable
subject FKs have vanished. Exact reconciliation and cleanup remain denied, the
original delivery copy remains, and no second signed fact is created.

This frozen local signer race run passed **72 tests, one package, zero failures
and skips, complete teardown**. A second hosted quality run on `5f0fc85` exposed
one remaining context-order helper hidden by repeated-diagnostic caps; all helper
signatures were searched and corrected. No lint suppression or assertion change
was introduced. Final-source hosted verification remains required, including
image-bound registration and Compose; C01 stays open.
