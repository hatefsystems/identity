# T41B audit attribution and verification

Status: **T41B-C01 complete, 2026-12-09, for the owner-approved repository scope.**
All applicable criteria in the matrix below are satisfied by the actual
writer/privacy/transaction review and the final source-bound delivery evidence.
[PR #21](https://github.com/hatefsystems/identity/pull/21) merged final delivery
`5cf22f6b631dbfcaf5145cc2e6ec5f9d0c59171a`; its
[final workflow 48130826146](https://github.com/hatefsystems/identity/actions/runs/48130826146)
passed all 33 applicable jobs, with only the expected PR publication skip.
The tested merge and actual merge have the same Git tree. Subsequent main
workflows passed all 34 jobs, including publication. See the
[closeout record](#t41b-c01-closeout-2026-12-09) for exact identities and evidence.

Earlier failures and the bounded local WAL synchronization observation remain
recorded. Completion does not certify production availability or grant new
legal approval, retention authority, runtime provisioning or activation.
T22-C01, T13 pre-launch release acceptance, T41C, manual/independent gates and
future writers retain their existing requirements and owners.

## Prerequisites and baseline

The implementation branch started at `0d8625e`, the then-current `origin/main`.
T13 provides nullable
email storage and compatible readers, with independent pre-launch release
acceptance still open. T14 records exact contact verification evidence. T40B
provides the reserved readers, not the future writers. T22-C01 and T41C remain
open. See the authoritative [task records](../.github/tasks/registration-single-contract-tasks.md).

The [baseline main workflow](https://github.com/hatefsystems/identity/actions/runs/47715455680)
failed in `Publish release images`, `Bind all acceptance reports to published
API`: `Acceptance report/artifact validation failed; private diagnostics
suppressed.` At the initial inspection no successful main run superseded it.
The post-merge main workflows recorded in the closeout section now pass,
including publication; the earlier failure remains historical evidence.
No publication policy or production activation authority was changed by this
closeout.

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
restricted-role integration are verified below; static schema inspection alone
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

| Event / admitted operation                   | Producer and actual transaction owner                                                            | Attribution / metadata contract                                                          | Durable intent and route                                                                                                  | Verification / status / downstream owner                                                                                                                                     |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Password added/changed/removed               | `passwordmanager.Service.Mutate`, service.go:112                                                 | `security.change.password`; resulting auth_version, operation only                       | Mandatory reserved intent in the same mutation/proof/version transaction                                                  | **Verified on `29a0862`**; explicit intent-failure rollback test. T24/T22A redesign stays downstream.                                                                        |
| Passkey added/removed                        | `webauthn.Service.runRegistrationPolicyTx`, service.go:855,967; existing recorder stays separate | Existing `auth.webauthn.credential.*` Class B; reserved `security.change.passkey` reader | Reserved added/removed intent in the existing deciding transaction; Class B recorder preserved                            | **Verified on `29a0862`**; restricted-login rollback and unknown-commit tests. T25 remains separate.                                                                         |
| TOTP enabled/disabled; replacement reserved  | `mfa.Service.runInTx`, service.go:747,800; existing Class B recorder remains                     | Existing enabled/disabled Class B; reserved `security.change.totp` reader                | Reserved intent derived from actual locked enabled/secret changes; Class B recorder preserved                             | **Current enable/disable verified on `29a0862`**; rollback covers factor/enrollment/authority. No enabled-factor replacement writer exists; T26 owns that future obligation. |
| Email added/replaced/removed/verified        | `contactmanager.Finish/Remove`, service.go:599,769; registration owns initial association        | Reserved contact channel/operation/auth_version; exact provenance remains T14            | Reserved association and verification facts plus existing lifecycle projection in one transaction; removal gate preserved | **Verified on `29a0862`**; failure after enqueue restores contact/evidence/version. T27/T27A remain downstream.                                                              |
| Mobile added/replaced/removed/verified       | Contact transaction; server/phone.go:232,268 legacy recorder                                     | Existing verified/removed Class B; reserved metadata-only contact reader                 | Reserved contact intent in actual Finish/Remove and initial verified registration transactions                            | **Verified on `29a0862`**; truthful NULL email retained. T27/T27A remain downstream.                                                                                         |
| Contact cooldown started/cleared             | No current committed eligibility-transition writer                                               | Reserved contact operation and checked auth_version                                      | Projection notification or passive expiry is not proof of a committed cooldown fact                                       | **Reserved writer**; T27A owns future transition writers.                                                                                                                    |
| Role granted/revoked                         | Existing admin action/role transaction                                                           | Existing privileged Class C audit; reserved `security.change.role` omits role details    | Existing operator admin.role.granted/revoked intent stays in its privileged lane and approved metadata contract           | **Existing transactional coverage retained**; operator launcher attests workload/actor, no ordinary API label fabricated. Future reserved role writers belong to T17/T17A.   |
| Normal authority issued/revoked              | SQL finalizer sql_authority.go:387 / explicit revocation server/sql_sessions.go:297              | Reserved `security.change.authority`; committed checked/resulting auth_version           | Reserved issued/revoked intent in SQL normal-authority finalization/explicit revocation transaction                       | **Verified on `29a0862`**; real-replica issuance/revocation failure tests. Refresh/passive expiry emit no fact.                                                              |
| MFA backup family issued/regenerated/revoked | Existing recovery-code batch service is not proof of approved family protocol                    | `code_family`, family=mfa_backup, positive generation/revision                           | No approved-family writer demonstrated                                                                                    | **Reader only**; T28A writer obligation. Regeneration is one fact, not a second revocation.                                                                                  |
| MFA backup used                              | Existing recovery code consumption is not primary-bound T28B acceptance                          | `code_family/used`, mfa_backup only                                                      | No approved-family writer demonstrated                                                                                    | **Reader only**; T28B. Distinct uses need distinct IDs at same generation.                                                                                                   |
| ARC family issued/regenerated/revoked        | Future family transaction                                                                        | `code_family`, family=arc; never used                                                    | No writer                                                                                                                 | **Reader only**; T28A.                                                                                                                                                       |
| ARC restricted grant                         | Future consume-and-grant transaction                                                             | `arc/granted`; consumed positive ARC generation                                          | No writer                                                                                                                 | **Reader only**; T28C. No duplicate code-family used fact and no normal authority.                                                                                           |
| ARC password repair                          | Future exact-grant repair transaction                                                            | `arc/repaired`, factor=password, auth_version and family_generation                      | No writer                                                                                                                 | **Reader only**; T29A. No duplicate ordinary password fact.                                                                                                                  |
| ARC passkey repair                           | Future exact-grant repair transaction                                                            | `arc/repaired`, factor=passkey                                                           | No writer                                                                                                                 | **Reader only**; T29B.                                                                                                                                                       |
| ARC TOTP repair                              | Future exact-grant repair transaction                                                            | `arc/repaired`, factor=totp                                                              | No writer                                                                                                                 | **Reader only**; T29C.                                                                                                                                                       |
| Deletion request                             | `privacy.Initiate` transaction, service.go:402                                                   | lifecycle v1 updated/pending_deletion, status marker, lifecycle_revision                 | **Existing transactional lifecycle outbox**; separate privacy audit best effort                                           | Existing lifecycle integration tests; not proof of audit-chain inclusion. T30A authority redesign excluded.                                                                  |
| Deletion cancellation                        | Privacy reclaim transaction, service.go:561                                                      | lifecycle v1 updated/active, status marker, lifecycle_revision                           | **Existing transactional lifecycle outbox**                                                                               | Existing lifecycle/privacy integration tests; T30B redesign excluded.                                                                                                        |
| Physical purge                               | `Purger.purgeSubject`, privacy/purge.go:282,387                                                  | lifecycle v1 deleted tombstone; last locked lifecycle_revision+1, no status              | **Existing hold-checked transactional outbox**, terminal row independent of users FK                                      | Existing lifecycle/purge/hold tests; no new retention authority.                                                                                                             |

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
These attribution vectors alone do not establish mutation-intent rollback or
deployed ACLs. The separate final writer/runtime tests below provide repository
rollback and scoped-ACL evidence; production ACLs remain unverified.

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

Every criterion was rechecked against its actual writer, privacy and transaction
boundary. The runtime, SQL roles/migrations, web and schema source is unchanged
from the reviewed `93e9529` implementation through final delivery `5cf22f6`
(the scoped Git diff is empty). The final source-bound workflow and downloaded
artifacts validate the diagnostic/test changes, required inventories and teardown.
The actual merge preserves that tested tree; the subsequent main change adds
only `LICENSE`. The closeout is based on those bindings and the criterion review,
not solely on attribution approval, merge status or a green workflow.
The runtime implementation from `29a0862` is preserved; the later commits repair
CI fixture readiness, credential parsing and verification procedures. The final
source-bound evidence below distinguishes the implementation checkpoints from
their delivery attempts. The failed `48851c4` delivery and its diagnoses remain
recorded; the corrected `af9bf10` verification succeeded without relaxing tests.

| Criterion | Final disposition and evidence                                                                                                                                                                                                                                                                                 |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T41B-F01  | **PASS**. Existing ordinary writers persist exact metadata intent; NULL email does not affect attribution. Existing Class B account_ref survives purge; reserved Class C subject references remain nullable. Current operator role and deletion events retain their separate approved transactional contracts. |
| T41B-S01  | **PASS**. Strict metadata/SQL admission, principal-kind boundary, runtime-role/cross-lane negatives and forbidden-disclosure tests pass. No empty-email digest, fabricated identity, new Class B member or historical rewrite.                                                                                 |
| T41B-U01  | **PASS**. Present/absent/invalid attribution, canonical golden vectors, nullable user_id exclusion, exact allowlists and distinct same-revision facts pass.                                                                                                                                                    |
| T41B-I01  | **PASS**. Eight real dependency suites, including signer/ledger, privacy, retention, legal, HTTP and schema/restore checks; zero failures/skips and confirmed teardown.                                                                                                                                        |
| T41B-X01  | **PASS**. Thirteen race packages plus real intent-failure rollback, unknown commit/publication acknowledgement, restart, conflicting UUID delivery, concurrent writer/signing/cleanup, hold and actual purge checks. Pending or mismatched copies are retained.                                                |
| T41B-B01  | **N/A** for the audit pipeline. No UI contract changed; existing portal, geography, registration and both admin-locale regressions nevertheless passed.                                                                                                                                                        |
| T41B-D01  | **PASS**. Approved scope, exact current/future writer inventory, source-bound evidence, runtime capabilities, pseudonymized metadata and operational limits are recorded.                                                                                                                                      |
| T41B-C01  | **COMPLETE, 2026-12-09.** F01, S01, U01, I01, X01 and D01 pass; B01 is N/A for the audit pipeline and existing browser regressions pass. Final delivery `5cf22f6` passed GATE01/GATE02 with actual signer/NULL/coverage/rollback evidence, exact source/generated/inventory bindings and owned teardown. PR #21 is merged with an identical tested tree. Production and independent acceptance gates remain separate. |

Current operator role grants/revocations use `rbac.ProvisionRole` and the existing
privileged `admin.role.granted`/`admin.role.revoked` contract. The real SQL tests
in `internal/server/admin_operator_integration_test.go` verify actor/workload
attribution, real-change versus no-op authority versions, retained context clocks,
and rollback on mandatory audit insertion failure. They do not establish a new
reserved API role writer or turn launcher-supplied UUIDs into independently
verified human identity. That reserved API integration remains T17's obligation;
no ordinary API workload label was fabricated for the operator command.

The owner later approved a [reader-first operator role notice contract](security-testing-and-readiness.md#t17-operator-attribution-and-role-fence)
for disposable T17 verification. Existing canonical API events remain readable.
The scoped operator intent retains the operator's real SPIFFE attribution and
the affected account as separate identities.

Originating mutation transactions atomically retain their SQL proof/attempt or
completion consumption, security-version changes and metadata intent. Existing
independently committed T19A admission debits/code claims and legacy Redis grant
semantics are unchanged; T41B does not refund them or close T22-C01. Future
saved-code, ARC, repair, replacement and cooldown writers retain their explicit
integration obligations. T13 release acceptance and T41C remain open.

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

## Final implementation evidence, 2026-12-08

Implementation SHA: `29a08629bef217331045dec13714cbceeca5a884`.
The [exact-SHA workflow](https://github.com/hatefsystems/identity/actions/runs/48011552401)
completed successfully. All 33 applicable jobs passed; only release publication
was skipped by the existing task-branch condition. The initial main remains
`0d8625e02c0881bbf2ab2c385e1ff98ee702c65e`; its previously observed release-binding
failure is inherited and was not redesigned or represented as a T41B pass.

The principal engineering findings were:

- **High correctness/security priority:** required ordinary mutation intent was missing from existing deciding transactions. The approved lane now persists it atomically, with real failure rollback tests through the active writers.
- **Medium delivery correctness:** exact inclusion and scheduling require more than PubAck/event-ID presence. Temporary wire receipts, canonical comparison, bounded chain proof and publisher-to-cleanup scheduling prevent false reconciliation and starvation.
- **Defensive hardening:** token attribution now requires the internal human principal kind. No exploitable machine-grant substitution was demonstrated; machine audit subjects were already empty.

| Evidence                      | Observed result                                                                                                                                                                                                                                      |
| ----------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| GATE01 quality                | Full fresh unit and unit-race suites, vet, normal and integration-tag golangci-lint, schema/query lint, reproducible generation, application/worker builds and image smoke passed.                                                                   |
| GATE01 frontend               | Policy/UI checks and production build passed.                                                                                                                                                                                                        |
| GATE02 integration aggregate  | Eight required suites; **13,972 passing test executions across 63 package executions**, zero failures/skips, complete owned teardown. Counts include repeated packages exercised by different suites.                                                |
| GATE02 race aggregate         | Thirteen required packages; **1,560 passing test executions**, zero failures/skips, complete owned teardown.                                                                                                                                         |
| Runtime least privilege       | Separate actual API/publisher/cleanup/signer logins; inherited-grant and cross-lane negatives; authenticated broker subject denials; no production credentials provisioned.                                                                          |
| Actual pipeline negatives     | Immutable retry UUID/bytes, PubAck without signer, real broker restart, signer outage/recovery, duplicate delivery after the real dedup window, conflicting wire content through authenticated JetStream, and guarded reconciliation/cleanup passed. |
| Registration                  | 36 required checks, both locales and four layouts per locale; zero failures/skips, immutable quality image, complete teardown.                                                                                                                       |
| Admin regression inventory    | `en` and `fa-IR`; 29 checks, 70 layouts, clean matching worktree.                                                                                                                                                                                    |
| Portal/geography/Compose      | All corresponding jobs passed, including isolated HTTPS, persistence/initialization and opt-in registration-role/worker assertions. Compose has job assertions rather than a separate aggregate artifact.                                            |
| Local mandatory documentation | Live references and diff/Go formatting checks passed; final evidence-record edits receive the same focused reference pass before push.                                                                                                               |

Source digest: `5d856cec89dfaefea4ff0d6b715a174a9f1cd4c6b0fd7800ce8ae41f8f82bbc7`.
Run identity is `48011552401`, attempt `1`; all aggregate revisions match the
implementation SHA. Generated input identities are:

| Tree                                       | SHA-256                                                            |
| ------------------------------------------ | ------------------------------------------------------------------ |
| `apps/identity-api/internal/db` (35 files) | `cd7035311b51924bf8b82c6af60dc8e25ed2d838ddb2934a49779fc6286a8130` |
| `libs/schemas/gen/go` (4 files)            | `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a` |
| `libs/schemas/gen/ts` (3 files)            | `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50` |

The registration API image is
`sha256:1c3084c1862e043188e3a7e2b4bebe4fb8f438dcbc16cf48d19f4a570501b9bd`.
Downloaded compact artifact identities are:

- `integration-aggregate`, artifact `16146108638`, JSON SHA-256 `9f4bec9b361cb3cb08d0b8670991932d672f8045baad1daa6669e4852bf6dd33`.
- `security-race-aggregate`, artifact `16147235361`, JSON SHA-256 `24212f12909b60b1448252cdb4388de14cbe7ce98548f50ce8e370f8a452eb1a`.
- `registration-browser-evidence`, artifact `16145459450`, records the matching source/generated identities, image, locale inventory and teardown.
- `admin-browser-aggregate`, artifact `16145469883`, records both required locales and the clean implementation worktree.

The earlier failed checkpoints remain historical failures. The final result does
not claim a production-scale capacity measurement, deployed-ingress/provider or
hardware acceptance, independent legal approval, universal exactly-once transport,
or anonymity of retained Class C metadata. The existing Class C storage-limitation
gap and all retention/legal-hold duties remain unchanged. No production data,
keys or runtime credentials were accessed or provisioned; disposable local
verification preserved the pre-existing shared containers.

The next notification-foundation candidate is **T41A**: its internal dependencies
are T40B, T13, T14 and T19A, while selected-provider/template/data-processing
approval is still an explicit prerequisite. Its first executable activity is to
settle that prerequisite, not activate writers. T41B alone does not make T41C
executable; T22-C01 and the other named downstream acceptance obligations remain
unchanged. [PR #21](https://github.com/hatefsystems/identity/pull/21) is the delivery
vehicle; merge and production activation require separate explicit approval.

## Final-branch CI follow-up, 2026-12-08

The [PR workflow for `2929edb`](https://github.com/hatefsystems/identity/actions/runs/48048661871)
ran once automatically: 31 jobs passed, two failed, and publication was expectedly
skipped. The registration race cell failed before Go tests began, at Docker
loopback port discovery (`portal-harness.mjs:531`). The aggregate then correctly
rejected the failed race-cell prerequisite; this was not an input checksum error.
Portal, actionproof and MFA passed in this run; their previous failures remain
historical evidence, not a claim of stable completion.

The harness now waits at most ten seconds, within its existing overall deadline,
for the owned running container's port bindings. It rejects stopped services,
non-loopback, malformed, multiple or changed explicit bindings, and cleans up
only resources whose immutable Docker ID and ownership label match. Delayed
binding, deadline, stopped-service and isolation negatives are covered locally;
the actual registration race cell and full inventories must pass on the pushed
revision. No test assertion, production timeout, package inventory or release
condition was relaxed. The automatic PR run is reused; no duplicate manual
workflow is dispatched.

Focused local evidence for this correction: all **193 harness tests passed**, with
zero failures/skips. Real disposable PostgreSQL, Redis and authenticated NATS
started successfully with the corrected discovery path and confirmed complete
owned-resource teardown. The live documentation reference check also passed.
These focused results do not replace the hosted integration and race inventories.

### Actionproof race fixture readiness

The [correction workflow for `0fabbb0`](https://github.com/hatefsystems/identity/actions/runs/48059356847)
passed registration race and the other 30 applicable jobs; actionproof race and
its dependent inventory failed. The failing assertion was the existing
sixteen-caller SQL OTP one-winner test (`integration_test.go:463`).

A temporary, payload-free pool tracer reproduced acquisition-deadline failures
against the cold twelve-connection fixture. The ready-primary fixture now has
sixteen connections, all established under the restricted runtime role before
the unchanged sixteen callers start. Twenty diagnostic test executions passed
with no acquisition failures, acquisition deadlines, query failures or lock
timeouts. The temporary tracer was removed. Production's 100ms acquisition,
200ms lock, 400ms statement and 750ms decision budgets are unchanged.

The test still requires exactly one valid proof with the original deadline,
exactly one persisted proof and no committed business action; every losing
caller must still return the original no-active-code result. No acceptable-error
set, concurrency count, runtime authority or production pool setting changed.
Focused unit race tests and integration-tag vet passed. An intermediate
uninstrumented batch passed 29/30 executions; the unexpected contact-code
unavailability had zero canceled pool acquisitions. That failure is preserved
here rather than recast as a pass. A subsequent final-source, serial batch of
**100 consecutive real-service race executions passed**, with no database error
classes and complete owned teardown. Only fixed SQLSTATE/error categories were
observed; no raw database logs or payloads were published. This is measured test
evidence, not a production capacity or universal availability guarantee. The
hosted final-source inventories remain required before closure.

### Disposable-service startup follow-up

The [automatic PR run for `08705a1`](https://github.com/hatefsystems/identity/actions/runs/48072823700)
passed all thirteen race packages, including actionproof and registration. It
passed 31 jobs; gRPC integration failed before Go execution because an owned
container was already stopped, and the integration inventory correctly rejected
that prerequisite. The new state check exposed a terminal service state; the
older absent-port error alone did not establish its cause.

Startup diagnostics now report only the admitted service kind, bounded exit
code, known Docker status, OOM flag, log availability and fixed error categories.
At most forty owned-container log lines are classified in memory; raw lines,
container IDs, credentials, contact data and payloads are never emitted. A
stopped service still fails and all owned resources still unwind. This provides
failure evidence without recreating services or waiving mandatory tests.

Infrastructure retries must rerun the entire existing workflow attempt because
source inputs, API images and reports are bound to the run attempt. A failed-job
retry must not mix artifacts from different attempts or bypass source checks.
No duplicate manual workflow is needed. T41B-C01 remains open pending all
applicable final-source gates.

### Confirmed NATS fixture configuration cause

The [diagnostic PR run for `a5e0a82`](https://github.com/hatefsystems/identity/actions/runs/48081501830)
identified the stopped service as NATS: exit 1, OOM false, configuration failure.
The generated bare hexadecimal credential was substituted through
`$NATS_INTENT_PASSWORD`, whose value NATS parses as configuration syntax.
Number-like values could therefore fail before the broker started. The missing
port map was a consequence of that exit, not sufficient evidence of a port race.

A paired real `nats-server -t` experiment tested 105 credential values against
the exact fixture configuration. Bare values failed in 12 cases; the same 105
values with a fixed alphabetic `fixture_` prefix all passed. An earlier independent
105-case experiment reproduced 11 failures. The fixture now applies that prefix
while retaining all 192 random bits. The same value configures the owned broker
and authenticated producer URL; no production credential format or broker
configuration changes.

The 194 harness tests passed with zero failures/skips. Focused real PostgreSQL,
authenticated NATS, signer and cleanup tests both passed under the race detector,
including broker workload isolation, with complete owned teardown. No raw
credential, parser log, payload or private identifier was published. Full hosted
gates on the corrected revision remain mandatory before T41B-C01 closure.

## Final implementation acceptance after CI repairs

Implementation head: `93e95291056dc1922349a1c1e61e04e1af94a5ab`.
Tested merge revision: `7b496372ddc8b00b0adbc31970b8699ea3d0b5d8`.
[Automatic PR workflow 48084919630](https://github.com/hatefsystems/identity/actions/runs/48084919630),
attempt 1: **33 successful jobs**, no failed or unexpected skipped jobs. The
single `Publish release images` skip is required by the unchanged PR condition.
The tested merge has the expected `0d8625e` base and `93e9529` head parents;
its source fingerprint matches the clean local implementation tree. No duplicate
manual workflow was used.

Source SHA-256: `8ba3add131a523893759a78a71c85a5cad47bce83b26736249d586dc407f6b39`.
All three generated-tree identities match the earlier table and were independently
compared against the local generated files. Both integration aggregates and the
registration report have identical revision, source, generated, run and attempt
identities. Admin reports bind the same clean merge worktree.

| Final gate | Observed result |
| --- | --- |
| GATE01 | Full unit/unit-race, both lint modes, vet, SQL/protobuf vet, reproducible generation, builds, image smoke and frontend/CSP checks passed. |
| GATE02 integration | Eight suites; 13,972 passing test executions, 63 package executions; zero failures/skips; complete owned teardown. |
| GATE02 race | Thirteen packages; 1,560 passing tests; zero failures/skips; complete owned teardown. |
| Browser/Compose regressions | Portal, geography, both admin locales, registration and Compose passed. Admin: 29 checks/70 layouts. Registration: 36 required checks, both locales/four layouts each, zero failures/skips and complete teardown. |
| Exact API image | `sha256:90f9147e8655ef7d0926cdc33c25c9b435b504909c2a21125a94b2c94e6b4559`; registration used the same run's immutable, checksum-bound quality image. |
| Local focused corrections | 194 harness tests; 100 consecutive SQL proof race executions; two real authenticated broker/signer/cleanup race tests; typed NATS credential parser pairs 105/105; formatting, vet and live references passed. |

| Compact evidence | Artifact ID | JSON SHA-256 |
| --- | --- | --- |
| `integration-aggregate` | `16180831033` | `abc5c358285e4f1b994344a8c2ae9d7ccde3cfc3d653952683af1af76cbacfc9` |
| `security-race-aggregate` | `16178343575` | `1ad6c46e6b2d075949aebf99233795a6096ed38c4ff4f7136de8c41fb82243ef` |
| `admin-browser-aggregate` | `16177579936` | `3007169e942e3d7df0d51da544f77e52d190f28d9939036f8b7643722f859d2c` |
| `registration-browser-evidence` | `16181646696` | `09d5419c63419a7cb5cb26f6f32db57e1193505716bf909baadc4d0ef1719c68` |

The commands and the full gate map are in the repository's task-verification
skill. Focused corrections used `npm exec -- nx exec -p schemas -- node --test
"$PWD/.github/scripts/portal-harness.test.mjs"`, the live references command,
and the owned harness with Go `-tags=integration -race -count=1` for
`TestSecurityIntentRealBrokerSignerAndCleanupIntegration` and
`TestSecurityIntentAuthenticatedBrokerBoundaryIntegration`. The repeated proof
check used `-race -count=100 -failfast` for
`TestAccountDeletionSQLCodeConcurrentIssuanceIntegration`.

Closure is based on the criterion matrix, actual producer/transaction review,
privacy/least-privilege negatives, exact-inclusion/chain/purge checks and the
complete current implementation gates together. A green CI result alone was
not used to waive a criterion. The older intermediate failures are historical
failures; no universal availability or production-capacity guarantee is inferred.

T22-C01, T13 pre-launch release acceptance, T41C, the existing Class C storage-
limitation gap and all named downstream writers retain their separate owners
and requirements. No merge, deployment, production credential provisioning,
activation or new legal approval occurred. The next notification-foundation
activity is the explicit owner prerequisite decision for T41A; implementation
and T41C activation still depend on their respective task requirements. The
final evidence-only delivery commit is identified in PR #21, whose current-head
checks must pass before it becomes ready for review.

## Delivery-head SQL browser failure and bounded diagnosis

The evidence-only delivery head `48851c4a0c5391ff9065616bfb9d8cfb909114eb`
was tested as merge `d7017829b4c6175a5bb3849278381125fb482c63` with the expected
base/head parents. Its [automatic PR run](https://github.com/hatefsystems/identity/actions/runs/48092712964)
finished with 32 successful jobs, one failure and the expected publication skip.
The [portal job](https://github.com/hatefsystems/identity/actions/runs/48092712964/job/147570395073)
passed the ordinary portal suite and failed the SQL-session step while waiting
to click the Persian passkey login button. The button was present and disabled.
That failure is not a completed SQL-session browser acceptance.

Local real-service repetitions also exposed a separate post-restart bootstrap
failure: the document and Next bootstrap loaded, no script/runtime/CSP failures
were observed, a protected request received 503, and no private view mounted.
Temporary, payload-free runtime instrumentation narrowed one such failure to
nonce-issuance COMMIT: the 750 ms transaction decision deadline expired while the
parent HTTP context had not expired. Its precise scheduling/storage cause is not
established, and this is not proof of the cause of the hosted disabled button.
Production deadlines, privilege probes and uncertain-commit handling were kept.
All temporary Go instrumentation was removed before this checkpoint.

Diagnostic-only runs included 200 public passkey documents across both locales
and a subsequent 300 consecutive API restart/reload cycles without failure.
Earlier shorter restart repetitions failed after 66, 98 and 94 successful cycles;
the last identified the expired transaction deadline. A successful later
repetition does not erase those failures or establish an availability SLO.
These focused probes are not substitutes for the complete browser suite or the
source-bound GATE01/GATE02 matrix. Their owned resources were torn down.

The browser harness now reports fixed document/bootstrap markers, bounded error
counts, admitted CSP directive names and fixed proxy failure classes. It never
returns DOM text, cookies, URLs, exception contents or Flight queue entries.
The database-fault diagnostic distinguishes a new document from an old-document
request and reports only admitted method/status pairs. Mandatory assertions,
original request identities, fault scenarios, locale/layout inventories, retry
rules and timeout budgets are unchanged. The privacy regression test checks
that private sentinels and unknown states cannot escape these diagnostics.

The focused harness/privacy suite passed 195 tests with zero failures/skips, and
live-tree documentation references passed. A clean-runtime execution of the full
`web:test-sql-session-browser` target subsequently reached both locales' MFA and
handoff scenarios but failed a Persian explicit-login assertion after a 503
response; it is recorded as FAIL, not acceptance. The clean build contains no
temporary runtime tracing. Cleanup completed without an additional teardown
failure. These observations leave the infrastructure/runtime diagnosis open.

At that failed-delivery checkpoint, T41B-C01 remained open and PR #21 stayed
draft. Previous implementation evidence did not replace the failed delivery
check or authorize merge, deployment, runtime provisioning or activation.
T22-C01, T13 pre-launch acceptance, T41C and downstream writer obligations
remained unchanged. The following final review records the later successful
source-bound verification and the limits of the local diagnosis.

## Final criterion review and delivery evidence

The [automatic PR workflow 48122442552](https://github.com/hatefsystems/identity/actions/runs/48122442552)
passed all 33 applicable jobs on implementation/evidence head
`af9bf10c679bf707d2b39fde65880a843f638486`. Publication alone was expectedly
skipped. No duplicate manual dispatch or failed-job artifact substitution was
used. The tested merge `28366afadd68b377868dc1b67979d1e1bb06306e` has the exact
base `0d8625e02c0881bbf2ab2c385e1ff98ee702c65e` and task-head parents. Its Git tree
matches the clean task-head tree, `cd6910176c7e4d5a145f12547a4974551c0906e6`.

Source SHA-256 is `4e73a1ab72f0a15b60ad6db7e49ec449fdede1e906dcc5c98b88713483108f48`.
The three generated identities remain exactly those recorded above (35 SQL,
4 Go protobuf and 3 TypeScript protobuf files). Integration, race, registration
and SQL-session reports independently match this source, generated inputs,
merge revision, run ID and attempt 1. Admin evidence binds the same clean merge.
The local source/generated fingerprint was compared after temporary diagnostic
files were removed. No application/runtime/SQL role or migration changes occurred
since the previously reviewed implementation; actual current/future writer
obligations, NULL semantics, signer inclusion, immutable chains, purge/holds,
least privilege and transaction-failure criteria therefore retain that review,
now with complete current-source regressions. This combined evidence is the
basis of acceptance; passing CI alone was not used to waive missing producers,
privacy duties, exact-inclusion evidence or downstream prerequisites.

| Gate/evidence | Observed result on `af9bf10` |
| --- | --- |
| GATE01 | All applicable unit/race, both Go lint modes, vet, SQL/protobuf and reproducibility checks, builds, image/credential-free entrypoint and frontend/CSP checks passed. |
| GATE02 integration | Eight suites; 13,972 passing test executions, 63 package executions; zero failures/skips; owned cleanup complete. |
| GATE02 race | Thirteen packages; 1,560 passing tests; zero failures/skips; owned cleanup complete. |
| Portal and SQL session | Both ordinary portal locales passed with teardown. SQL report: both locales; warm/cold handoff and mismatch denial, no-script/missing-key denial, all four cache states, API/SQL restart, two themes/five viewports, both actual replicas and complete teardown. |
| Admin and registration | Admin: both locales, 29 checks/70 layouts and clean matching worktree. Registration: 36 checks; both locales/four journeys each, zero failures/skips and complete teardown. |
| Other regressions | Geography and fresh Compose passed. Separate manual/hardware/provider/deployed-ingress and release acceptance remain outside these results. |
| Exact registration API image | `sha256:e27f47feaa1670aeeb34a9d0e1590b46831fcb47c979cd13ec1a5ecc3451bbc4`, bound to this run's quality artifact. |
| Focused local checks | 195 harness/privacy tests with zero failures/skips; live documentation references and diff checks passed. The failed local full-browser run remains FAIL and is not substituted for the passing hosted run. |

| Downloaded compact evidence | JSON SHA-256 |
| --- | --- |
| `integration-aggregate` | `daac8628b6c842e9865a11b78127048c840b7a0393503d802306435d6b5cafd8` |
| `security-race-aggregate` | `0d0be4f04c168821e6c735ef78d141a7d672d4c55e0d001bf95246743ad34eeb` |
| `admin-browser-aggregate` | `0af31fa288b807a4092db6bf4911a168cf858d5dbef3da871c3a2b6fb8fa6254` |
| `registration-browser-evidence` | `2489ba9f9e17be8edd747d6c5f97d4bc3cbc7467ade72c7e560331fc11a35525` |

The downloaded portal archive is artifact `16197676496`, SHA-256
`9a76703af8a4590afb4dab8472da3d79e2489af2a25c323a041c54afabb9c467`.
Its SQL summary and both locale summaries were checked; no screenshots or raw
fixture values were printed. Race artifact `16195667507` and registration
artifact `16195339794` bind this exact head/run.

### Local storage latency observation and its limits

An isolated lower-level diagnostic used actual checked runtime SQL connections
and the existing nonce-issuance transaction, with the unchanged 100 ms acquisition,
400 ms statement and 750 ms decision bounds. One 2,000-intent diagnostic observed
a COMMIT deadline after approximately 749 ms in COMMIT itself. An independently
connected, aggregate-only `pg_stat_activity` sampler observed `WALSync` in all
15 samples within that failed COMMIT window. Its 1,694 samples had no monitoring
failures and maximum observed monitoring round trip about 9.2 ms. This establishes
storage synchronization waiting in that local failure, not a browser identity
or CSP failure. It is not evidence of the cause of the earlier hosted disabled
button, which was not reproduced in the final hosted suite.

The lower-level loop recorded 359 failed intents and 1,642 COMMIT observations,
including that one failed COMMIT. The other failed iterations had no COMMIT
observation. It did not perform the HTTP layer's separate readiness/recovery
step, so those loop counts must not be presented as a service availability rate.
Shorter independent default/disabled-JIT controls each completed 200 nonce
intents, and their actual privilege-query plans used no JIT in either case;
no JIT, fsync, synchronous-commit, privilege, deadline or retry setting was
changed in the implementation or fixture to make a test pass. All temporary
Go tracers/samplers were removed and their disposable resources were torn down.

The correct response to a missed durable-decision acknowledgement remains an
unavailable/uncertain result, preserving atomic intent and avoiding fabricated
success. These measurements do not certify production storage capacity or an
availability SLO, and do not modify T13 release acceptance or T41C activation.
No new release gate, retention approval or production authority is inferred.
At that checkpoint the final delivery checks were still required before leaving
draft. The following closeout records their completion and the owner-merged PR;
deployment, provisioning and activation still require separate explicit authority.

## T41B-C01 closeout, 2026-12-09

**Conclusion: every applicable mandatory T41B acceptance criterion is satisfied.**
F01, S01, U01, I01, X01 and D01 pass; B01 is N/A for the audit pipeline, with
unchanged portal/admin/geography/registration browser regressions also passed.
The criterion matrix and exact current/future writer inventory remain the
acceptance contract. No missing future producer, legal decision or independent
release gate is waived by this completion.

### Final source and merge binding

- Final delivery head: `5cf22f6b631dbfcaf5145cc2e6ec5f9d0c59171a`.
- [Workflow 48130826146](https://github.com/hatefsystems/identity/actions/runs/48130826146), attempt 1: 33 required jobs succeeded; only `Publish release images` was expectedly skipped by the PR condition.
- Actual tested revision: `fb20649365d54ccda8fcbaca74d883f35fc50ea9`, with parents `0d8625e02c0881bbf2ab2c385e1ff98ee702c65e` and the exact final delivery head.
- Source SHA-256: `212641ae0f3596d89191278986323dc75ae5e3dbb854895d3c7587980c1c950a`.
- The 35 SQL, 4 Go protobuf and 3 TypeScript protobuf generated files match the previously recorded generated-tree hashes exactly.
- Actual PR merge: `59a5c351f2bba897e9c4506c7764c6208c0a06a7`. Both the tested revision and actual merge have tree `6fdf2515a18118920d7bf9de69588754f1b2a48c`, also matching the final delivery head.
- [Main workflow 48169535126](https://github.com/hatefsystems/identity/actions/runs/48169535126) on that merge and [main workflow 48172707366](https://github.com/hatefsystems/identity/actions/runs/48172707366) on `3eb4ef62ed3fb008bd35fabd360d6e4eac0b9673` each passed all 34 jobs, including publication. The latter commit adds only `LICENSE`; no runtime, schema, verification or workflow source changed.

The final integration, race, registration and SQL-session reports match the
same tested revision, source hash, generated inputs, run ID and attempt.
Admin reports bind the same clean tested worktree. Downloaded archive digests
were checked before reading summaries. This closes the formerly outstanding
final-delivery evidence requirement without rerunning valid tests.

### Reviewed acceptance evidence

| Evidence | Final delivery observation |
| --- | --- |
| GATE01 | Required fresh unit/unit-race tests, both Go lint modes, vet, SQL/protobuf checks, deterministic generation, builds, image entrypoint and frontend/CSP checks succeeded. |
| GATE02 integration | Exact eight-suite inventory; 13,972 passing test executions across 63 package executions, zero failures/skips, owned teardown complete. |
| GATE02 race | Exact thirteen-package inventory; 1,560 passing tests, zero failures/skips, owned teardown complete. |
| Actual signer and transactional intent | Recorded cases include the real signer end-to-end and canonical storage tests; all nine security-intent admission/atomicity, runtime isolation, exact inclusion, post-purge conflict/replay, actual broker/signer/cleanup, authenticated boundary, hold, concurrent writer/signing/cleanup and real-purge serialization cases are present in the successful package evidence. |
| Browser inventories | Both portal locales and SQL-session replicas passed with teardown. Admin: both locales, 29 checks/70 layouts and clean matching worktree. Registration: 36 checks, both locales/four journeys each, zero failures/skips and teardown. |
| Immutable API image | Registration used `sha256:e81f9040c05eb8c02669125ae54b87b6c5d1a3ccecf32fcac0f00526b735e54a`, bound to the same workflow's quality artifact. |

| Final compact evidence | Artifact ID | JSON SHA-256 |
| --- | --- | --- |
| `integration-aggregate` | `16200937113` | `22a47261a8d55c0f95ad33b60fd63eb59368edb410ef64ca1eb4aadf328cd261` |
| `security-race-aggregate` | `16198139300` | `9a2b5f14cc24bfda56e9b3e4b4d91f786f2125a60037d671c1f144e0e171fb2a` |
| `admin-browser-aggregate` | `16199892263` | `18019b2e2acc76a83ca416f600f400daf0ac6dd7823da34cd5f3053649dfa197` |
| `registration-browser-evidence` | `16198944068` | `63dfdf690703663acee7aafec0443b92b7f53835dc41bb6b49eab1e1d4550dc4` |
| SQL-session summary in `portal-browser-evidence` | `16201610260` | `fded6c386b2197cf10c926279caccac894c1445dc6d561a4d0bcf2a8903948d9` |

The final portal archive SHA-256 is
`07753c62dc5d03cd093180454820151d603941f877a82979658de4a295e8f1c3`.
Both ordinary portal locale summaries also report success and complete teardown.

### Preserved boundaries

Completion applies to the approved existing writers and operational delivery-copy
lifecycle. Existing Class B attribution survives purge under its current duties;
reserved events remain nullable Class C and retain the T40B metadata restrictions.
Canonical bytes, historical hashes/chains, classification, permanent identifiers,
retention periods and legal bases are unchanged. A NULL subject reference does
not make retained actor identifiers or other linkable metadata anonymous. The
Class C storage-limitation gap and all preservation, privacy and disclosure
controls remain explicit.

Earlier failed runs and the local WALSync/uncertain-COMMIT measurements remain
failures/observations, not retroactively passing evidence or a production SLO.
T22-C01, T13 pre-launch release acceptance, T41C/T27 activation, T20 and other
manual/hardware/provider/deployed-ingress acceptance, T42 independent review and
future saved-code/ARC/repair/role/contact writers keep their existing obligations.
CI publication and the owner-performed merge do not authorize deployment,
production credentials, writer activation or a new legal policy. This closeout
changes documentation only and reuses the valid final source-bound test evidence.
