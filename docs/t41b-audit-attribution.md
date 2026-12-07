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

No schema, role, grant, broker subject, retention deadline, canonical field or
public API field changes in this checkpoint. Runtime role probes and real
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

| Event / admitted operation                   | Producer and actual transaction owner                                                     | Attribution / metadata contract                                                          | Durable intent and route                                                                                                    | Verification / status / downstream owner                                                                                            |
| -------------------------------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Password added/changed/removed               | `passwordmanager.Service.Mutate`, service.go:111                                          | `security.change.password`; resulting auth_version, operation only                       | No reserved intent in current password transaction                                                                          | **Confirmed gap**; reader only. T24/T22A own future business redesign, T41B routing remains open.                                   |
| Passkey added/removed                        | `webauthn` registration/removal; server/webauthn.go:835,585 best-effort recorder          | Existing `auth.webauthn.credential.*` Class B; reserved `security.change.passkey` reader | Current recorder follows mutation; no reserved transactional intent                                                         | **Confirmed durable gap**; T25 future enrollment redesign remains separate.                                                         |
| TOTP enabled/replaced/disabled               | `mfa` mutation; server/mfa.go:207,253 recorder                                            | Existing enabled/disabled Class B; reserved `security.change.totp` reader                | Current recorder is best effort; replacement obligation is not proved by enabled schema                                     | **Confirmed durable gap**; T26 future lifecycle separate.                                                                           |
| Email added/replaced/removed/verified        | `contactmanager.Finish/Remove`, service.go:598,742; registration owns initial association | Reserved contact channel/operation/auth_version; exact provenance remains T14            | Email projection uses lifecycle email-v1 at service.go:720, not reserved contact intent; present-email removal gate remains | **Confirmed coverage gap**; T27/T27A downstream lifecycle.                                                                          |
| Mobile added/replaced/removed/verified       | Contact transaction; server/phone.go:232,268 legacy recorder                              | Existing verified/removed Class B; reserved metadata-only contact reader                 | No reserved durable contact fact                                                                                            | **Confirmed gap**; no fabricated email; T27/T27A downstream.                                                                        |
| Contact cooldown started/cleared             | Current contact eligibility transaction where present                                     | Reserved contact operation and checked auth_version                                      | Projection notification or passive expiry is not proof of a committed cooldown fact                                         | **Not established**; T27A owns future transition writers.                                                                           |
| Role granted/revoked                         | Existing admin action/role transaction                                                    | Existing privileged Class C audit; reserved `security.change.role` omits role details    | Existing admin transactional lane only, not an ordinary reserved-change lane                                                | **Existing admin intent, reserved gap**; T17/T17A future business features excluded.                                                |
| Normal authority issued/revoked              | SQL session authority finalizer/revocation transaction                                    | Reserved `security.change.authority`; committed checked/resulting auth_version           | No reserved transactional security intent demonstrated                                                                      | **Confirmed coverage gap**; T16A/T22A integrations need ordinary routing. Refresh/passive expiry are not issuance/revocation facts. |
| MFA backup family issued/regenerated/revoked | Existing recovery-code batch service is not proof of approved family protocol             | `code_family`, family=mfa_backup, positive generation/revision                           | No approved-family writer demonstrated                                                                                      | **Reader only**; T28A writer obligation. Regeneration is one fact, not a second revocation.                                         |
| MFA backup used                              | Existing recovery code consumption is not primary-bound T28B acceptance                   | `code_family/used`, mfa_backup only                                                      | No approved-family writer demonstrated                                                                                      | **Reader only**; T28B. Distinct uses need distinct IDs at same generation.                                                          |
| ARC family issued/regenerated/revoked        | Future family transaction                                                                 | `code_family`, family=arc; never used                                                    | No writer                                                                                                                   | **Reader only**; T28A.                                                                                                              |
| ARC restricted grant                         | Future consume-and-grant transaction                                                      | `arc/granted`; consumed positive ARC generation                                          | No writer                                                                                                                   | **Reader only**; T28C. No duplicate code-family used fact and no normal authority.                                                  |
| ARC password repair                          | Future exact-grant repair transaction                                                     | `arc/repaired`, factor=password, auth_version and family_generation                      | No writer                                                                                                                   | **Reader only**; T29A. No duplicate ordinary password fact.                                                                         |
| ARC passkey repair                           | Future exact-grant repair transaction                                                     | `arc/repaired`, factor=passkey                                                           | No writer                                                                                                                   | **Reader only**; T29B.                                                                                                              |
| ARC TOTP repair                              | Future exact-grant repair transaction                                                     | `arc/repaired`, factor=totp                                                              | No writer                                                                                                                   | **Reader only**; T29C.                                                                                                              |
| Deletion request                             | `privacy.Initiate` transaction, service.go:402                                            | lifecycle v1 updated/pending_deletion, status marker, lifecycle_revision                 | **Existing transactional lifecycle outbox**; separate privacy audit best effort                                             | Existing lifecycle integration tests; not proof of audit-chain inclusion. T30A authority redesign excluded.                         |
| Deletion cancellation                        | Privacy reclaim transaction, service.go:561                                               | lifecycle v1 updated/active, status marker, lifecycle_revision                           | **Existing transactional lifecycle outbox**                                                                                 | Existing lifecycle/privacy integration tests; T30B redesign excluded.                                                               |
| Physical purge                               | `Purger.purgeSubject`, privacy/purge.go:282,387                                           | lifecycle v1 deleted tombstone; last locked lifecycle_revision+1, no status              | **Existing hold-checked transactional outbox**, terminal row independent of users FK                                        | Existing lifecycle/purge/hold tests; no new retention authority.                                                                    |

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

## Unresolved routing and retention decision

The approved reserved envelope explicitly omits `security`; the Class B
allowlist excludes these types. Its subject becomes the nullable Class C live
FK, which is excluded from signed audit bytes and becomes NULL on purge.
Consequently the current format **cannot promise retained stable attribution
for reserved events after purge**. Retaining subject/actor metadata is still
pseudonymized personal data, not anonymity.

Before enabling mandatory reserved writers, specify a durable ordinary-security
intent lane on the existing audit subject, its precise runtime grants, subject
retention/erasure behavior and backlog cleanup/hold rules. It must store original
UUID/time/revision/envelope in the deciding SQL transaction, publish after commit
with the original message ID, and reconcile signer inclusion separately. An
ordinary lane must not reuse privileged admin capabilities or `IDENTITY_USERS`.
If retained account attribution is required for those reserved types, the owner
must resolve the conflict with their present Class C/omit-security contract;
adding Class B membership or changing canonical bytes is not authorized here.
No schema for that unresolved retention decision is installed by this checkpoint.

## Acceptance and continuation

| Criterion | Checkpoint disposition                                                                                                                                  |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| T41B-F01  | **Open**: existing nullable Class B attribution reused; reserved writer/durable routing and retained attribution gaps above remain.                     |
| T41B-S01  | Focused boundary hardening and negative tests; complete prohibited disclosure/transactional writer evidence remains open.                               |
| T41B-U01  | Existing canonical/allowlist vectors plus new attribution tests; final check results recorded with delivery evidence.                                   |
| T41B-I01  | Real signer fixture expanded; hosted signer/retention/lifecycle/role tests required on this source. Missing originating writers remain unverified.      |
| T41B-X01  | Existing concurrency/failure suites retained; no claim of mandatory reserved-intent rollback, all-topology failover or universal exactly-once delivery. |
| T41B-B01  | N/A for pipeline; no admin/legal UI contracts changed. Existing workflow browser regressions remain required.                                           |
| T41B-D01  | Architecture, event inventory, privacy boundary and open obligations recorded here.                                                                     |
| T41B-C01  | **Open** until routing/retention conflict and all applicable evidence are resolved. PR remains draft.                                                   |

Continue with the ordinary-security routing/retention contract, then implement
transaction-owned intent for existing writers and prove rollback, uncertain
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

No database or protobuf contract changed, so no new generated artifact was
introduced. Full local suites, database integration, browser and Compose runs
are delegated to their existing workflow jobs under task-verification policy;
manual/deployed ACL/independent legal review remain unverified.
