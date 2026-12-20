# T22A deciding transaction: design and verification record

## Development handoff — 2026-12-20

The owner approved the following limited decision during the T22A preflight.
Start `t22a` at `e667f8d1d2500e77d9fa8b9f34bc750b50eaa6d7`. Use the green
parent and reviewed documentation-only delta **for starting development only**.
Use repository-owned disposable services and synthetic data. Integrate against
T16A under CP02 and make exceptions for T22-C01 and T17A-C01 **only for this
task**. T22A owns replacing the T22 Redis lookup under the account lock. Retain
the Redis server but deny affected operations without complete SQL authority.
Preserve existing regression coverage and closed routes. Persist evidence when
earned, keep irreversible admission and replay charges and move one-use Step-up
consumption to the SQL transaction that commits the mutation or durable pending
start. Restrict any additional privileges to these operations.

This does not extend T18/T18A's exceptions, accept an upstream criterion,
approve a production configuration, change the empty hardware allowlist, lift
T27, unblock T41C or authorize a pull request, merge, release or deployment.

| Input | Development evidence | Remaining condition |
| --- | --- | --- |
| T16A | [PR #12](https://github.com/hatefsystems/identity/pull/12), [verified foundation](https://github.com/hatefsystems/identity/actions/runs/47063106906) at `2ce988b2f12c5a851e92d83a59147fbda34514d8`; SQL session, immutable primary/completion, caller transaction and revocation | [General CP02 handoff](../.github/tasks/registration-single-contract-tasks.md#dependency-graph-and-parallel-boundaries); C01 remains independent. |
| T22 | [PR #19](https://github.com/hatefsystems/identity/pull/19), [merged run](https://github.com/hatefsystems/identity/actions/runs/47670435997) at `7a6c490b06534f784d08ed873a131e35aa0f87c1`; T14 contact evidence, T15 password checks, T19A claims, six scoped proofs | Exception above. [Lock conflict](t22-action-proof-verification.md#authority-lifetime-and-transaction-contract) unresolved at baseline. |
| T17A | [PR #26](https://github.com/hatefsystems/identity/pull/26), [technical run](https://github.com/hatefsystems/identity/actions/runs/49140174685) on head `fe2f44b`, tested merge `e4920c01dfd63d8dd1af7c72ed32c0216b92a12f`; CP03 D1–D6 | Exception above. Preserve T17 role fencing, actual hardware UV, pair admission and denial of governed accounts. Independent device, accessibility, language and deployment evidence is not supplied by CI. |

[PR #29](https://github.com/hatefsystems/identity/pull/29) merged at `ecc69e6`.
The [post-merge run](https://github.com/hatefsystems/identity/actions/runs/50523657849)
failed SQL session and registration browser steps. `d19254852589aecb3f6dd71474a51a721a29fe41`
changed response capture and registration diagnostics; [35 jobs passed](https://github.com/hatefsystems/identity/actions/runs/50577123310).
The only subsequent change added the [Phase 1 review](phase1-foundations-review-2026-12-19.md).
The [baseline run](https://github.com/hatefsystems/identity/actions/runs/50577211065)
was cancelled with zero jobs. None is T22A verification.

## Baseline consumer inventory

`cmd/server/main.go` and `cmd/server/sql_sessions.go` select different
compositions. `internal/server/server.go` returns after SQL route registration.
The ordinary SQL sign-in, DPoP, profile and session paths do not imply SQL
management routes. The other composition uses the browser boundary, session
cookie, intent and DPoP before handlers. None substitutes for deciding SQL.

| Consumer | Existing decision | T22A boundary |
| --- | --- | --- |
| Action proof challenge, verify and spend | `actionproof.Service.locked` takes account and user locks then calls `live` → `liveSnapshot` → `session.Manager.LookupByID` → Redis. Contact claim and proof insert already share SQL. | Replace the authority read, not the revocation requirement. Keep only `account_deletion`, `password_change`, `first_passkey_enrollment`, `mfa_enrollment`, `contact_change`, `contact_remove`. |
| Password add, change, remove | `server/passwords.go` spends Step-up before `passwordmanager.Mutate`. Exact verifier and version are compared after hashing; grant checks use AMR, expiry and session fields. | Preserve stronger add/remove, T23, version and audit on real change. Spend even for authorized equal-password change or absent removal. T24 owns lifecycle. |
| First/additional passkey | `server/webauthn.go` forwards only expiry from a validated grant. `webauthn/registration.go` spends first proof in SQL but saves challenge after commit. Additional-key begin uses a separate challenge lifetime. | Bind start and completion to the actual source, native UV and original bounds. T25 owns lifecycle. Restricted recovery is not normal authority. |
| Key rename/removal | Middleware spends Step-up; service checks account, version and ownership. | Recheck exact grant, credential and generation. Preserve cosmetic rename, removal version fence and T23. |
| MFA generate, verify, disable | `server/mfa.go` narrows Step-up to method, bindings and expiry. `mfa/service.go` rechecks pending enrollment and live session. No standalone cancel route. | Preserve pending cancellation/expiry, T21A shared replay and generation, actual UV requirements, T23, mandatory MFA and truthful disable no-op. T26 owns lifecycle. |
| Email/phone start, finish, remove | `server/phone.go` builds `StrongAuthorization` without earning identity. `contactmanager` separates original state and new ownership, rechecks via session reader and stages lifecycle/security intents. | Bind pending row to immutable authorization, association and T14 provenance. Preserve no-op spend and present-email removal denial. T27/T27A own lifecycle/cooldown. |
| Admin, legal, moderation and protected reads | Ordinary `admin_routes.go` uses permission plus middleware Step-up on mutations. CP03 `privileged_admin.go` uses policy guard, parent, exact proof, RBAC, `adminaction` audit and `BeforeCommit`. | Preserve separate hardware contract and actor attribution. No ordinary substitute. Recheck freshness through late intent waits. |
| Recovery-code generation and restricted enrollment | `server/recovery.go` uses generic Step-up for generation; restricted WebAuthn claims a separate session before verification. | No T22 purpose, no SQL repair admission. T28A/B/C, T29 and T23A own typed issuance, recovery and repair. |
| Deletion | `server/privacy.go` requires UV then passes account/version to `privacy.RequestDeletion`; T22 deletion proof has no production spend caller. | Reusable bindings only. [T30A](../.github/tasks/registration-single-contract-tasks.md#t30a) owns the production transaction, T30B cancellation. |

## CP02 consumer design review before writes

Use the [approved transaction protocol](t16a-cp02-session-authority-review.md#transaction-protocol)
and [CP03 D5](t17a-cp03-hardware-admission-review.md#d5-postgresql-decision-and-concurrency).
The following is the required design, not an assertion that the baseline meets it.

1. Verify strict cookie, intent, Origin, DPoP and request shape before admission.
   Preserve committed budgets, nonce/JTI and submitted-code charges. T16/T16A
   own primary and completion facts; T18/T18A identify ordinary login; T21/T21A
   own primary-bound MFA and account/generation/step replay. Do hashing, signing,
   native verification and provider work outside account locks. Capture actual
   verification times and generations there, not when a connection becomes free.
2. `stepup.Service.Validate` currently spends JTI via `Remember` and returns
   a detached grant. Do not reconstruct it. New SQL earning must identify the
   original assertion or matched step at verification and reference the exact
   parent, policy, generation, verification time and exclusive expiry. Keep
   generic Step-up distinct from action-specific password/old-contact and
   hardware assertions. Bind the authorized operation and server-resolved target
   at use. A pending start must durably record the immutable source and frozen
   deadline in the spend transaction; completion consumes that pending operation,
   not a recreated grant. Persist no passwords, OTPs or raw bearer secrets.
3. Use one fenced `PrimaryDB` READ COMMITTED `pgx.Tx` with bounded acquisition,
   lock and statement budgets. Provisional reads yield keys only. Acquire
   applicable governance/username then session-policy guards, capacity/ledger,
   **all** actor/subject advisory locks sorted by UUID, then all user rows in
   UUID order. Do not loop the single-account `LockSQLAccountTx` for two users.
   Lock sessions by SID, attempts, primary, preauth, completion, contact
   associations, families/codes, action/repair/ceremony rows, credential/MFA/
   replay, holds/lifecycle and finally intents. Sort keys per relation. Include
   FK, uniqueness, triggers, cascades and purge writers in the lock review.
   Abort on a changed lock set; never upgrade in reverse order.
4. After waits use separate fresh statements, not the lock statement's snapshot.
   `LockNormalSID` then `ResolveNormalTx` with exact owner, SID, JKT and bound
   must match original evidence, status, deletion, category, policy and version.
   Verify applicable credential ownership/generation, actual UV or TOTP,
   revocation, purpose, contact evidence, target, cancellation, spend and
   barrier fence. No role, factor inventory, client assertion or Redis result
   can supply missing evidence. T23A owns SEC07; an absent hook proves nothing.
5. Hold the locks through exact one-use spend, T23 resulting-state guard,
   mutation or pending start, applicable version changes and T40B/T41A/T41B
   intents. Preserve operation-specific no-ops. Use `CheckDecisionDeadlineTx`
   to drain deferred constraints then compare fresh primary `clock_timestamp()`
   strictly below the minimum of original idle, absolute, ceremony, proof,
   grant, pending and tighter policy limits. Refresh can never increase the
   captured bound. Commit next without more blocking work. This checks time
   before COMMIT, not the instant the server returns its acknowledgement.
6. Rejection and known rollback discard staged effects only. A lost COMMIT
   acknowledgement withholds success and secrets; no retry, proof refund or
   session reissue. Previously committed charges remain spent. Independently
   authorized primary reads can reconcile facts only. Provider ambiguity is
   separate and never grants authority. All replicas use the same primary.

`db/roles/session.sql` allows `UPDATE(id)` on users for locking and counter/
last-use writes on credentials, not general management DML. Any new writer
requires an explicit minimum column/function inventory, matching runtime
privilege checks, restricted-role tests, retention and forward-only lineage
review. Do not grant broad table updates or substitute an owner connection.

## Implementation record — 2026-12-20

This section records the `t22a` implementation based on
`e667f8d1d2500e77d9fa8b9f34bc750b50eaa6d7`. It does not rewrite the baseline
inventory above. Hosted results below are bound to a later pushed revision.

### Authority and consumption

Ordinary SQL actions keep the admitted parent in unexported `session.Session`
state: account, SID, attempt, cookie and key digests, authentication version,
policy revision, factor generation, credential digest, original idle and
absolute bounds, and the earned primary/TOTP evidence. Refresh cannot raise
the captured idle bound. A missing bound expires closed. Equality is expiry.

`ResolveActionTx` is admission only. The deciding transaction acquires the
username/policy guard, then `LockActionTx`: account advisory lock, user row,
exact SID, then a fresh `RecheckActionTx`. After staged writes and intents,
`CheckDecisionDeadlineTx` drains deferred constraints and compares
`clock_timestamp()` strictly below the earliest original deadline.

TOTP Step-up is earned only after the shared code burn and a fresh factor,
generation, contact and parent recheck. The opaque token commits its exclusive
expiry. The deciding transaction spends that exact source once in
`session_auth.proof_use`. A generic Step-up token is not a T22 purpose proof
and is not a CP03 hardware assertion. Password-change and deletion proofs
have SQL spend helpers that return the original row deadline; HTTP proof
routes are not mounted in SQL mode.

Password add, change and remove, and passkey rename and delete, consume the
unspent SQL token inside the mutation transaction. Authorized password no-ops
and cosmetic renames still spend the grant and do not advance `auth_version`.
A real password or passkey removal advances the version and enqueues one
matching security-change intent. Login already committed its own
`security.change.authority` issuance intent; that earlier intent is not a
mutation intent.

### Lock order and Redis boundary

Applicable SQL consumers take the username/policy guard before the account
lock. They do not call `session.Manager.LookupByID` under that lock. The
inherited T22 Redis lookup remains only on the non-SQL service path used by
the regression-only build. Production Redis composition uses `server.NewRedis`
and does not mount Step-up, password, contact, MFA, proof, recovery-generation
or deletion writes. The `redisbrowserregression` build is excluded from the
API image context.

`T22A_DISPOSABLE_ACTIONS=true` is accepted only with `APP_ENV=test`, shared
MFA keys, and no privileged login. `OpenActionPrimary` adds only password
verifier updates, credential rename/delete, and `account_auth_epoch_seq`
usage. Login-only and CP03 grants are unchanged. This is not a production
activation.

### Consumer status

| Consumer | Status |
| --- | --- |
| Password add, change, remove, equal-password and absent-removal no-ops | Integrated in disposable SQL action mode and covered by HTTP contention tests. |
| Passkey rename and delete | Integrated in disposable SQL action mode. Rename does not bump the version. Delete does. |
| TOTP Step-up challenge and verify | Integrated. Login-step replay is denied. WebAuthn Step-up is rejected. |
| Password-change proof spend | Service contract and disposable proof-role test only. SQL HTTP proof routes stay closed. |
| Contact change/remove, MFA enrollment/disable, first and additional passkey enrollment | Deliberately closed in SQL mode and in the production Redis composition. Not integrated. |
| Privileged admin and legal operations | Preserved on the CP03 hardware contract. Ordinary Step-up is not a substitute. |
| Account deletion | Reusable SQL deletion-proof spend exists. T30A owns the production deletion transaction. |
| Recovery-code generation | Deliberately closed. T28A owns issuance. |
| Repair barrier | Not implemented. T23A owns SEC07. An absent hook is not barrier enforcement. |

### Local evidence

`node .github/scripts/t22a-decisions.mjs` passed on this tree with Go 1.26.5,
race detection, and disposable PostgreSQL/Redis. Eight top-level tests, 20
passes, 0 failures, 0 skips, teardown completed. The run observed blocked
waits through `pg_blocking_pids` for session revocation, factor rotation,
contact-evidence removal, credential replacement, grant expiry during
credential and outbox waits, replica one-winner rename, known intent
rollback, and lost COMMIT acknowledgement. That local run identified the
baseline revision because the implementation was not yet committed. The
harness source digest is not a substitute for the pushed commit SHA.

Focused race unit tests and vet for the changed Go packages passed, and the
documentation reference check passed after the new record was indexed.
`golangci-lint` was not installed locally. Those local runs do not replace
the hosted gates below.

### Hosted evidence

[Identity API run 50638762266](https://github.com/hatefsystems/identity/actions/runs/50638762266)
tested `aea062a755515b80d946b9887898a45963aac9e4` on `workflow_dispatch`.
The checked-out revision in the source-bound artifacts is that same SHA.
Quality, including golangci-lint v2.12.2, passed after the SQL proof
statement names were changed so gosec G101 no longer treated them as
credentials. The earlier run on `cdc9406` failed that lint check.

The portal job's race gate reported 8 top-level tests, 20 passes, 0
failures, 0 skips, and completed teardown. Admin integration reported 2259
tests, 0 failures, 0 skips, and completed teardown. Production-binary SQL
browser acceptance passed in `en` and `fa-IR` for TOTP Step-up, wrong
session and key denial, login-step replay denial, passkey rename and
delete, password add, change and remove, spent no-op and rename grants,
and session invalidation after a security change. Release-image publication
was skipped. This run does not accept upstream criteria, independent
device evidence, or production activation.

## Acceptance boundary

T22A-C01 remains **BLOCKED**. Applicable consumers that are still closed do
not yet have blocked-lock negative evidence. T22-C01, T16A-C01 and
T17A-C01 stay open. T22A-B01 remains N/A for the deciding transaction
itself. The hosted production-binary SQL browser journeys for the
integrated consumers passed on `aea062a`; that result is not independent
acceptance. T27, the empty hardware allowlist, T41C and production
activation stay unchanged. T30A owns deletion-specific remediation.
