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

## Acceptance boundary at the initial delivery

At `13bdb5e`, T22A-C01 remained **BLOCKED**. Applicable consumers that are still closed do
not yet have blocked-lock negative evidence. T22-C01, T16A-C01 and
T17A-C01 stay open. T22A-B01 remains N/A for the deciding transaction
itself. The hosted production-binary SQL browser journeys for the
integrated consumers passed on `aea062a`; that result is not independent
acceptance. T27, the empty hardware allowlist, T41C and production
activation stay unchanged. T30A owns deletion-specific remediation.


## Continued integration on `t22a`

The owner authorized continuation of the ordinary SQL action consumers within the
existing disposable installation. The initial consumer inventory and hosted
results above remain historical evidence. Migration 28 extends the existing
`session_auth.attempt` ledger with two ordinary action-only flows, and adds
immutable SQL-authority fields to contact and MFA pending rows. Their allowed
states cannot establish the primary/completion graph or issue a sign-in session.
The existing expiration, erasure, and replay ledgers retain ownership of those
facts. Legacy regression pending rows carry no SQL authority and SQL completion
rejects them.

### Deciding transactions and pending state

| Consumer | Continued implementation |
| --- | --- |
| Native WebAuthn Step-up | SQL options pin the exact ordinary parent, account, SID, version, browser key, RP and exclusive deadline. A committed reservation precedes native assertion verification. Actual UV and the precise credential registration are checked, the counter is advanced, and the earning commitment is stored with its original verification instant and expiry. The opaque grant commits the ceremony and credential digest. A spend or subsequent pending read matches the actual source on the primary and rechecks contact evidence and credential registration. |
| Scoped action proofs | Existing six purposes retain their original contract and code-claim admission. A fresh SQL password/contact check follows quota reservation before delivery. Consuming a proof records its exact digest, purpose/target, immutable parent and original expiry in the durable spend ledger. Pending completion checks that original ledger reference and MAC; it never reconstructs the deleted bearer capability. |
| First and additional passkey enrollment | The start spends the actual scoped proof or Step-up grant and inserts the bounded SQL attestation ceremony in one transaction. The first-key slot is serialized per account. Completion reserves the exact ceremony before native verification, then rechecks the parent, pending authority, credential inventory and resulting policy. Actual UV is required. New credential, handle if needed, version fence and security intent commit together. |
| MFA enrollment, verification and disable | The start spends UV or the enrollment-only proof and stores the encrypted pending secret with its original authority. Completion commits the submitted-code burn and attempt charge before matching outside account locks. It rechecks the pending row, exact earned authority and original bound, records the matched step under the new shared TOTP generation, enables the factor, advances the account version and enqueues its intent. Disable consumes actual UV or TOTP Step-up in the mutation transaction, preserves mandatory policy and spends authorized no-ops. |
| Contact change and removal | The pending start binds the exact original contact state, target, encrypted new destination, authority reference and deadlines. Provider work occurs only after committed start and fresh primary admission. Completion consumes its independently admitted ownership claim and exact pending row in the caller transaction, rechecks the old authorization and T14 evidence, applies resulting-state policy, and commits contact, version and existing intents. Present primary email removal remains denied by T27. |

The ordinary action writers use `PrimaryDB.Transaction` with its existing
acquisition, lock and statement limits. The username/policy and account/user/SID
locks precede contact association locks, code claims, action and pending rows,
credential/factor/replay writes and intents. Reads after waits are fresh primary
statements. New durable starts and one-use spends share commit, and every final
mutation drains deferred constraints and compares primary time against the
minimum original bound. Unknown COMMIT outcomes return no tentative options,
secret, proof, token or mutation success. Acknowledged code burns and submitted
attempt charges survive a later rollback. No external provider is called under
account locks.

`session_actions.sql` and `OpenActionPrimary` inventory the disposable role's
column-level writes and required trigger protections. Login-only, cleanup and
CP03 roles remain separately admitted. Expired public pending and scoped proof
rows are reclaimed in bounded primary transactions; source and replay cleanup
remain with their established worker roles.

### Continued acceptance and dependencies

`TestT22AMaintenanceConsumersIntegration`,
`TestT22AMaintenanceRevocationIntegration`,
`TestT22AMaintenanceCompletionRevocationIntegration`,
`TestT22APendingStartReplicaRaceIntegration`,
`TestT22AMaintenanceCompletionExpiryIntegration`,
`TestT22AMaintenanceUnknownCommitIntegration`,
`TestT22AEarningUnknownCommitIntegration`,
`TestT22AWebAuthnEarningLockIntegration`,
`TestT22AScopedProofRevocationIntegration` and
`TestT22AWebAuthnStepUpIntegration` exercise the expanded HTTP/primary paths.
The production-binary SQL browser harness exercises its native UV, passkey,
MFA, password-proof, email/phone ownership and phone-removal journeys in both
locales using scoped SMTP and SMS.ir contract fixtures and virtual authenticators.
The SMS.ir sender retains its fixed HTTPS endpoint. The acceptance process uses
an owned loopback-only CONNECT proxy and run-owned TLS certificate, with no
forwarding to external hosts and exactly one receipt per phone-change journey.
Each maintenance locale uses fresh owned services to preserve the existing
one-hour contact quota. The hosted Linux process uses its run-owned CA bundle.
Live provider receipt and physical-device acceptance stay independent.

The continued local integration run on 2026-12-21 reported 16 top-level
real-PostgreSQL/HTTP tests, 68 pass results, zero failures or skips and
completed owned-service teardown. The tested tree had source digest
`ea5d497b74b466c5367bfb683455e1a72195643d86952e63eca23fb9231cce9c`
and Go 1.26.5 with CGO race detection. This preceded the SMS browser fixture
addition; the backend source and generated SQL contracts were unchanged.
Both Go lint configurations, SQLC vet, focused Go race tests and the
initial script-policy inventory passed. A subsequent focused real-PostgreSQL
race run passed all five password mutations and reauthentication checks after
an initial browser reauthentication 503. The first added-key browser probe
attempted registration on the excluded authenticator; the corrected journey
uses a second virtual authenticator. The focused English production-binary
maintenance run then passed all eight recorded journeys, including the fixed
SMS.ir contract and complete teardown. Both locale inventory and final
source-bound hosted results were subsequently exercised as recorded below.

### Hosted continuation evidence — 2026-12-21

[Identity API run 50699831890](https://github.com/hatefsystems/identity/actions/runs/50699831890)
checked out `637e6f9918f08f8617f87ca30101ceee8cc4db6a`, source digest
`d3a300dfbd778cfc88c1a404c4393b157df8419c82764928113338d60a80f49a`, attempt 1.
The portal job passed all 16 T22A top-level tests (68 pass, zero failures or
skips, completed teardown), and `sql-session-evidence.json` carries the same
revision, source and generated fingerprints. Both `en` and `fa-IR` passed
first/additional passkey, MFA proof/UV enrollment and disable, contact email
ownership, phone ownership through the SMS.ir HTTPS fixture, phone removal
with the T27 primary-email denial and password proof mutation. The baseline
SQL browser action and login journeys also passed. Each maintenance locale
reported completed teardown. The hosted Go toolchain was 1.26.11 with CGO.

The workflow had 32 successful jobs and two failed jobs. The retention
suite's `TestForwardOnlyMigrationIsRefused` still expected migration 27 as
its exact terminal version, and the dependent integration inventory correctly
rejected that partial result. The test now checks the full 0–28 lineage and
migration 28's explicit forward-only refusal, preserving the full snapshot
before/after and repeated forward recovery checks. The focused owned PostgreSQL
race test passed. The local full browser companion was interrupted by its
execution environment's deadline; the three run-labeled containers and
network left by that interruption were removed with verified ownership and
absence. Its result is not acceptance evidence.

The follow-up disposable HTTP/race run added deterministic SID waits for
all scoped first-key, MFA and contact-proof starts/removal, all six proof
issuance purposes and a real credential-row wait after native UV verification
and staged earning. It passed 18 top-level tests (81 pass, zero failures or
skips, completed teardown) on source digest
`b0effd801f07043813bc7c9e9bf8b2c865aa9c5b92526c62b9abc70bae1a0f45`.
The subsequently expanded completion-revocation matrix passed all eight
proof/UV and phone/email variants in a focused owned PostgreSQL race run with
complete teardown. The final hosted inventory must include these added cases
and the corrected retention suite.

T22A-C01 remains **OPEN** pending the final applicable evidence and independent
review. T23A must supply the durable repair-barrier state and admission hook
before SEC07 can be demonstrated against actual repair. T28A owns recovery-code
issuance, T28B/C and T29 own restricted repair authority, and T30A owns the
production deletion transaction. The existing scoped deletion-proof reader and
spend contract cannot reopen deletion. T27/T27A retain contact lifecycle and
recovery eligibility/cooldown decisions. T16A-C01, T22-C01, T17A-C01, physical
hardware acceptance, T41C/CP05 and deployed-ingress acceptance remain independent.
The empty privileged hardware allowlist, T27 gate, ordinary SQL action test-mode
fence and production Redis route denials remain enforced.

### Hosted lock-matrix and retention evidence — 2026-12-22

[Run 50732468988](https://github.com/hatefsystems/identity/actions/runs/50732468988),
attempt 1, completed with 32 successful jobs, one failed job and two skipped
jobs. Its checked-out dispatch revision was
`93cb296a1469e67e52311265bcc853153e38243d` and source digest was
`8c9c802cefe093e0c0f50223791484c0a79826e7d35693821c38396882f84394`.
The source digest was independently recomputed from the clean checkout.
The manifest and source-bound reports agreed on all generated fingerprints;
local regeneration reproduced their exact contents.

| Generated tree | Files | SHA-256 |
| --- | ---: | --- |
| SQLC | 36 | `c95ea47d22bb415413d30b45ee46a9f2d6b385053f3840746fe7ef075c6e9bf0` |
| Go protobuf | 4 | `75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a` |
| TypeScript protobuf | 3 | `c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50` |

| Gate | Observed result |
| --- | --- |
| Quality and source-bound inputs | Passed, including both lint configurations, generated reproducibility, Go builds, API image and maintenance smoke. |
| Eight integration suites and aggregate | 15,048 results, zero failures or skips, complete teardown. Retention 355, portal 5,050, admin 2,324, security DB 4,143, gRPC 700, legal 2,010, lifecycle 398, geography 68. |
| Fourteen package race cells and aggregate | 1,621 results, zero failures or skips, complete teardown; Go 1.26.11, Linux amd64 CGO, GCC 13.3.0. |
| T22A HTTP race matrix | 18 top-level tests, 85 passes, zero failures or skips, complete teardown. All eight completion-revocation variants and corrected migration lineage passed. |
| Portal, SQL maintenance and privileged browser | Both locales passed with complete teardown, including every listed maintenance journey and owned SMS.ir HTTPS fixture. |
| Admin browser | Exact English/Persian inventory, 29 checks and 70 layouts per locale, clean revision and completed teardown. |
| Geography and registration browser | 22 and 36 checks respectively, zero failures or skips, complete teardown. Both locale inventories satisfied. |
| Frontend | 548 policy tests, UI/web lint, typechecks, tests, build and non-root image build passed. The CSP browser failed. |
| Compose / publish | Compose skipped due to frontend failure. Publish expected skipped on task branch. |

The registration browser used the manifest's tested API image
`sha256:49e45d6502a99802c6750b0172f09592ef53d51940b163b6bf2183fd138ad6a1`.
The downloaded archive's recomputed SHA-256 matched
`75541062a670f01a0361d4d131227ff5d9bca575467c1fb9363bce4e9223559d`.

The failed frontend job (`156549320810`) timed out at
`browser-localization.mjs:265` while waiting for enabled preference controls
during the first English public appearance probe. The frontend source and
assertions were unchanged by T22A. The local exact Dockerfile build was blocked
by npm's inherited loopback proxy connection refusal inside the build network.
A fresh local Nx production build packaged with the same pinned runtime base
passed the full `web:test-csp-browser` command in both locales and removed the
owned container. This diagnostic did not reproduce the hosted timeout. A new
hosted run must exercise the full Dockerfile and original CSP assertions.

The follow-up CSP review identified a deterministic readiness-order defect in
the shared appearance helper. It could open a native disclosure before React
hydrated the SSR-disabled controls, and the prior optional-chain predicate
accepted a missing select. The corrected helper waits for the exact enabled
language control before opening the disclosure, then waits for the exact
enabled appearance control using bounded DOM polling instead of animation
frames. It retains the existing timeout, single Server Action, cookie, draft,
navigation and API-replay assertions. Public appearance failures report only
the locale, mode, OS preference and bounded error counts.

The delayed-hydration regression failed against the original helper and passed
against the correction. The focused browser-localization and portal-harness
policy suites passed 224 tests with zero failures or skips. Ten real-browser
stress observations and four delayed-script probes against the previously
built local runtime image completed their appearance checks. The stress run's
Docker stop timed out during a concurrent image build; its owned container was
confirmed absent. The delayed-script probes completed teardown. These probes
did not reproduce the exact hosted timeout. Full hosted CSP and Compose
verification remain required on the corrected revision.

### Acceptance review and follow-up corrections

Review of the actual SQL password writer identified a method-dispatch defect:
it accepted native UV earning but required a TOTP factor at the resulting-state
check for every SQL Step-up spend. A real passkey-only HTTP password-add probe
reproduced a 403 after native UV. The correction reads the consumed typed SQL
grant in the deciding transaction and requires an eligible passkey for UV or
current TOTP for a TOTP grant, preserving the same operation-specific policy
as the existing strong-factor route. Scoped proof purposes, the privileged
hardware contract, original deadlines and atomic one-use consumption retain
their existing requirements.

The expanded tests also cover native UV password add/change/remove and no-ops,
scoped password-change revocation while waiting on the original SID, UV phone
change start revocation, and TOTP earning after the independently committed code
burn while waiting on the SID or a newly published policy. These complement the
existing blocked-lock tests for credential generation, contact evidence,
outbox-bound expiry, contact/MFA/passkey pending operations and scoped proof
issuance. The exact expected top-level inventory is enforced by
`t22a-decisions.mjs`.
The production-binary browser maintenance inventory also adds a passkey-only
account's native UV password addition and subsequent password login without
MFA, in both locales. The final hosted evidence must include this journey.

The focused local real PostgreSQL/HTTP race runs used Go 1.26.5 with CGO and
run-owned services. The first run passed 22 results across three top-level
tests for UV password actions, maintenance revocation and post-burn TOTP
earning. The subsequent password run passed 14 results across four top-level
tests, including the strengthened UV spend/intent assertions, existing TOTP
password actions, intent rollback and unknown COMMIT. Both reported completed
teardown with zero failures or skips. The earlier full local experiment was
interrupted after two existing HTTP cases returned 503 under concurrent local
load. Its run-owned containers and network were confirmed absent. The focused
results and final hosted matrix are the applicable verification locations.
The interrupted experiment provides diagnostic evidence only.

| Criterion | Review disposition |
| --- | --- |
| T22A-F01 | Password and passkey mutations, pending starts and completions use caller-owned SQL transactions, including one-use spend, security version and existing intents. The revised UV password regression checks matching spend and intent and operation-specific no-ops. Final hosted verification is required. |
| T22A-S01 | Existing and added tests exercise wrong JKT, foreign session/target, revoked SID, factor/credential/contact changes, policy publication and original deadline expiry while waiting. Actual SEC07 repair-barrier enforcement remains dependent on T23A. |
| T22A-U01 | `TestT22AActionEvidence`, `TestT22AActionDeadline`, `TestSQLStepUpFrozenBindings`, `TestSQLStepUpExclusiveDeadline` and pending/proof binding tests cover original evidence, exclusive equality and immutable authority. |
| T22A-I01 | The disposable restricted-role HTTP paths and the production-binary maintenance browser journeys cover the ordinary action inventory. Final source must pass the complete SQL/HTTP inventory. Closed issuance, repair and deletion writers remain subject to their named downstream tasks. |
| T22A-X01 | The SQL tests witness blocking backends with `pg_blocking_pids`, exercise replica one-winner consumption, late intent expiry/rollback, opposing actor/target order and lost acknowledgements. Additional TOTP earning tests retain committed burns across a deciding denial. |
| T22A-B01 | N/A for deciding transactions. Production-binary browser journeys supply end-to-end regression evidence; T38C/T30A retain stale-dialog and uncertain-result UX acceptance. |
| T22A-D01 | This record and the policy, data and API documents identify the implemented consumers, CP02 lock order, disposable privileges and named downstream boundaries. |
| T22A-C01 | OPEN. GATE01 requires final source-bound results for every applicable job. GATE02 includes actual barrier enforcement and independent CP02 acceptance. T23A owns the barrier implementation. |

The review preserves the existing GATE02 cookie, exact-origin, DPoP and
session-intent middleware, primary-time deadline comparison and unknown-COMMIT
classification. The separate CP03 path continues to require its exact hardware
evidence and actor/subject ordering. An actual T23A barrier, T28A code issuance,
T28B/C and T29 restricted recovery, T30A deletion, T27A recovery cooldown and
T41C/CP05 activation remain with the corresponding owners. Independent physical
authenticator, provider receipt, localization, security and deployment acceptance
retain their separate evidence requirements.

### Final hosted verification and independent security review — 2026-12-23

[Identity API run 51052210173](https://github.com/hatefsystems/identity/actions/runs/51052210173),
attempt 1 (`workflow_dispatch` on `t22a`), completed with `conclusion: success`
across all 34 applicable hosted jobs and the expected task-branch skip of
`Publish release images` (`157643756200`). Its checked-out revision was
`db34776b0b06926b72ef2b6422b1ce45e0590001`. Independent recomputation on the
clean checkout reproduced the exact 1,163-file source digest
`52cc26248f2579f6506d973c0395a58d6cd7f9829b403fbaa8039cb418db27f6` recorded in
`acceptance-inputs-51052210173-1`, `acceptance-api`, `integration-aggregate`,
`security-race-aggregate`, `portal-browser-evidence`, `geography-browser-evidence`
and `registration-browser-evidence`, and `admin-browser-aggregate` recorded the
clean `db34776b0b06926b72ef2b6422b1ce45e0590001` worktree identity. All three
generated trees matched both `acceptance-inputs-51052210173-1` and the clean
repository tree (`apps/identity-api/internal/db`: 36 files,
`c95ea47d22bb415413d30b45ee46a9f2d6b385053f3840746fe7ef075c6e9bf0`;
`libs/schemas/gen/go`: 4 files,
`75587d9200428ef0535ad7a880a20f341929b111b2be2db397629dd3118f5c2a`;
`libs/schemas/gen/ts`: 3 files,
`c13d5649d6d94d8a873d085c565d777ded166ae7647a5bc09c00e16f0eb90c50`). The
checksum-bound `acceptance-api` archive recomputed to
`f41aaa10ead7d108e4602ec41a0112c37fc000cc838b0031c5d9336650e7f81f` for image
`sha256:4b7d2251377c6edc668348b655ce887a6a9eec85f794317fecc8f902a406c03d`.

| Hosted gate                                                       | Job / artifact                                                                                                                                 | Final-source result on `db34776b0b06926b72ef2b6422b1ce45e0590001`                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| ----------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Source-bound inputs and Go quality                                | `acceptance-inputs`, `quality` (`157626906449`)                                                                                                | Passed: double codegen reproducibility, unit tests, unit `-race`, `go vet`, integration-tagged `go vet`, `golangci-lint` v2.12.2 with and without `-tags=integration`, `sqlc-vet`, `schemas:lint`, all API/admin/worker builds, non-root API image and credential-free maintenance smoke.                                                                                                                                                                                                                           |
| Eight integration suites and aggregate                            | `integration-cell` (8), `security-db` (`157643756178`)                                                                                         | Passed: 32 packages, 15,075 tests, 0 failures, 0 skips, `cleanup.completed: true` (`test-admin-integration` 2,324; `test-geography-integration` 68; `test-grpc-integration` 700; `test-legal-workflow-integration` 2,010; `test-lifecycle-integration` 398; `test-portal-integration` 5,077; `test-retention-integration` 355; `test-security-db` 4,143).                                                                                                                                                           |
| Fourteen owned-service race cells and aggregate                   | `race-cell` (14), `security-race` (`157643756176`)                                                                                             | Passed: 14 packages, 1,621 tests, 0 failures, 0 skips, `cleanup.completed: true` (Go `1.26.2`, Linux `amd64`, `CGO_ENABLED=1`, GCC `13.3.0`, `-race`).                                                                                                                                                                                                                                                                                                                                                              |
| Frontend, standalone image and browser CSP                        | `frontend` (`157626906570`), `auth-browser-evidence`                                                                                           | Passed: CI release/container policy tests, web/UI lint (`--max-warnings=0`), UI/web typechecks, coverage suites, production Next build, non-root web image and `web:test-csp-browser` across `en` and `fa-IR` (52 evidence files).                                                                                                                                                                                                                                                                                  |
| Portal, T22A HTTP race, privileged faults and SQL session browser | `portal-browser` (`157634998702`), `portal-browser-evidence`                                                                                   | Passed: production Redis route-closure verification, `web:test-portal-browser` (16 checks per locale in `en` and `fa-IR`), `t22a-decisions.mjs` HTTP `-race` contention matrix, `identity-api:test-privileged-faults`, `web:test-privileged-browser` (4 checks across `en` and `fa-IR`), and `sql-session-browser.mjs` (`actions` and `maintenance` in `en` and `fa-IR`, including passkey-only native UV password add and non-MFA password login, plus owned SMTP and SMS.ir fixtures), all `teardown: completed`. |
| Admin, geography and registration browsers                        | `admin-browser` (2), `admin-browser-inventory` (`157643756173`), `geography-browser` (`157634998693`), `registration-browser` (`157634998691`) | Passed: admin `en` and `fa-IR` (29 checks and 70 layouts per locale), geography `en` and `fa-IR` (22 checks, 0 skips), and registration `en` and `fa-IR` on `acceptance-api` `sha256:4b7d2251377c6edc668348b655ce887a6a9eec85f794317fecc8f902a406c03d` (36 checks, 0 skips), all `teardown: completed`.                                                                                                                                                                                                             |
| Full-stack Compose smoke and release gate                         | `compose-smoke` (`157634998679`), `publish` (`157643756200`)                                                                                   | `compose-smoke` passed (`docker compose build`, `smoke-compose.mjs` and `smoke-registration-config.mjs`). `publish` skipped as expected on task branch `t22a`.                                                                                                                                                                                                                                                                                                                                                      |

#### Independent security review findings and downstream ownership

Independent final-source inspection covered migration 28
(`db/migrations/00028_ordinary_action_ceremonies.sql:1-24`), role grants and
runtime privilege probes (`db/roles/session_actions.sql:1-22`,
`internal/session/sql_privileges.go:64-156`), parent resolution and non-renewing
action locks (`internal/session/action.go:25-189`,
`internal/server/sql_sessions.go:97-204`), production Redis route closures
(`internal/server/redis_closure.go:15-62`), TOTP and native UV Step-up earning,
spending and pending validation (`internal/stepup/sql.go:53-245`,
`internal/stepup/sql_grant.go:62-212`, `internal/stepup/sql_uv.go:27-203`,
`internal/stepup/sql_pending.go:19-108`), WebAuthn assertion/key/registration
consumers (`internal/webauthn/action_sql.go:29-244`,
`internal/webauthn/keys_sql.go:44-192`,
`internal/webauthn/registration_sql.go:52-352`), MFA maintenance
(`internal/mfa/sql_maintenance.go:47-420`), password mutations
(`internal/passwordmanager/service.go:121-392`), scoped proof issuance/spending
(`internal/actionproof/sql_authority.go:44-322`) and contact maintenance
(`internal/contactmanager/service.go:235-1017`):

1. **Confirmed in-scope defects:** None. Every implemented ordinary SQL action
   consumer acquires locks in the cycle-free CP02 order (`username` guard ->
   `session_auth` policy shared lock -> per-account advisory lock and `users FOR
   UPDATE` -> `browser_session FOR UPDATE` -> deterministic per-account child
   locks), re-resolves live ordinary session, DPoP JKT, `auth_version`, factor
   generation and verified-contact state after lock waits without renewing
   activity, spends single-use Step-up or scoped-proof capabilities atomically
   with the mutation or pending start, enforces primary-SQL exclusive deadlines
   after mandatory security/lifecycle intent writes via
   `CheckDecisionDeadlineTx`, and returns `503 outcome_unknown` without releasing
   capabilities or refreshing cookies on `ErrSQLCommitUnknown`.
2. **Non-blocking read-path observation:** In
   `internal/contactmanager/service.go:408-428`, `Read` (`GET
   /api/v1/users/me/contacts`) runs behind `sqlAction` admission (which already
   returns `401`/`403` for missing or ineligible sessions), then re-locks and
   rechecks the parent inside `s.transaction`; if the parent is revoked during
   that narrow read lock wait, lines `426-428` collapse the returned
   `ErrUnauthorized` into `ErrUnavailable` (`503 temporarily_unavailable`
   instead of `403`). Access remains fail-closed with zero contact disclosure,
   zero state mutation and zero session renewal, and no Step-up or actionproof
   mutation consumer is affected.
3. **Downstream-owned requirements (not T22A defects):**
   - `T23A`: durable SQL post-recovery repair-barrier state, `FreshLoginHookTx`
     registration (`internal/session/sql_authority.go:48-49,509-514`), and
     rejecting repair-barrier sessions across normal session, token, Step-up and
     ordinary action routes (`SEC07` / `T22A-S01`).
   - `T27A`: transactional primary email replacement/unlink rules with live
     username login and old-destination security notice intents (while `T27`
     continues to refuse present primary email removal with `409
     email_removal_unavailable` and `T41C` stays blocked).
   - `T28A` (with `T28B`, `T28C` and `T29`): single-transaction recovery-code
     generation/status and restricted recovery redemption/repair routes, which
     remain unmounted on SQL sessions and closed in `NewRedis`.
   - `T30A` (with `T30B`): single-transaction `DELETE /api/v1/users/me`
     self-service deletion initiation consuming `ConsumeDeletionSQLTx`, legal
     hold refusal and deletion reclaim, which remain unmounted on SQL sessions
     and closed in `NewRedis`.

#### Technical acceptance determination and limited T23A development handoff

T22A receives owner-approved **scoped technical acceptance of the disposable
ordinary SQL action foundation** on implementation revision
`db34776b0b06926b72ef2b6422b1ce45e0590001` (with documentation revision
`15ba2ba8978e79f4333defb9a1df0f397b964e97`, source digest
`73b097d94abe773e5b813ea5991b0738b61dc4055505eac22ebe1135e56b3d6a`, also
passing all 34 applicable jobs in
[Identity API run 51171096624](https://github.com/hatefsystems/identity/actions/runs/51171096624)).
`T23-C01` remains completed as accepted on 2026-12-06
([T23 verification record](t23-resulting-state-verification.md)), and T22A
preserves that resulting-state contract across its SQL writers. Full `T22A-C01`
completion remains **OPEN** because full `SEC07` / `T22A-S01` acceptance
explicitly depends on the durable post-recovery repair barrier owned by `T23A`,
alongside legitimately open upstream criteria (`T16A-C01`, `T17A-C01`,
`T21A-C01`, `T22-C01`) and independent manual/deployment gates (`G02`–`G14`).

Branch `t22a` is approved for pull-request submission into `main` and a
**limited development handoff to `T23A`** (eligible to proceed after explicit PR
merge approval and green post-merge `main` CI), subject to these non-waiver
conditions:

- `T22A-C01`, `T16A-C01`, `T17A-C01`, `T21A-C01` and `T22-C01` remain open; no
  acceptance requirement is waived, and previously accepted `T23-C01` is
  preserved without weakening `SEC04`.
- `T23A` must wire the durable repair barrier into SQL session and ordinary
  action resolution and provide blocked-lock and negative route-admission
  evidence proving repair-barrier sessions cannot enter normal action routes
  before `T22A-C01` and `T23A-C01` can close.
- `T22A_DISPOSABLE_ACTIONS` remains confined to isolated `APP_ENV=test`
  verification with database-fenced configuration fingerprints; production
  ordinary SQL action authority is not activated.
- `T27` present-email-removal refusal, `T41C` runtime notification blocking,
  CP03 privileged hardware restrictions, empty hardware allowlists and
  `redisbrowserregression` container exclusion remain strictly enforced.

### T23A combined-source SEC07 integration

[The T23A CP04 and verification record](t23a-repair-barrier-verification.md)
adds durable repair-era admission to `ResolveNormalTx` and the same final
`RecheckActionTx` used by Step-up, scoped proofs and pending maintenance.
The active barrier is checked after the account lock, and first-row absence
serializes on that lock. A blocked-lock test stages a real repair transaction
and observes an already admitted action waiting on PostgreSQL before the repair
commits. The action is denied and leaves the required MFA state intact.
The SEC07 portion of T22A-S01 passed automated verification on the combined
T23A source. T22A-S01 overall and T22A-C01 require independent acceptance
and their remaining upstream criteria.
[Combined-source implementation workflow](https://github.com/hatefsystems/identity/actions/runs/51872429465)
