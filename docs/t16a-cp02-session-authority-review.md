# T16A CP02: SQL Session Authority Review

**Status: proposed, not approved.** Inspected base: `d763c23f2839299e39f3d0f19818fefd097f7cbd`.
The [T16 schema review](data-architecture.md#cp02-evidence-schema-review) covers
evidence shape only. This is the separate SQL ownership, locking, replay and
rollback review required by the [T16A task record](../.github/tasks/registration-single-contract-tasks.md#t16a).
It describes no deployed capability and authorizes no authority or writer changes.

## Current Authority

| Flow | Evidence and deciding boundary at the inspected base |
| --- | --- |
| Password login | [`login.Service.Password` and `prepare`](../apps/identity-api/internal/login/service.go#L114) verify the SQL password hash outside the issuance lock, capture the account version, original verification time and request JKT, then reread policy. The [HTTP handoff](../apps/identity-api/internal/server/login.go#L110) returns preauth without a cookie, or writes a normal cookie after the session manager succeeds. |
| Passkey login | [`FinishLoginVersioned`](../apps/identity-api/internal/webauthn/service.go#L484) consumes the Redis ceremony and verifies the assertion against SQL credentials. The separate [counter transaction](../apps/identity-api/internal/webauthn/service.go#L706) locks user then credential and checks captured authority; it does not issue a session. The [handler](../apps/identity-api/internal/server/webauthn.go#L460) passes actual assertion UV and the credential reference to login. Enrollment UV and UP do not qualify. |
| Preauth and MFA | [`RedisPending`](../apps/identity-api/internal/login/pending.go#L76) owns the five-minute deadline, JKT, finite attempts and claim. [`CompleteMFA`](../apps/identity-api/internal/login/service.go#L301) checks enabled SQL TOTP state but burns replay in the [Redis guard shared with Step-up](../apps/identity-api/internal/stepup/service.go#L199) and spends preauth before issuing. [`IssueContext`](../apps/identity-api/internal/session/manager.go#L121) rechecks eligibility/version and the pending deadline under the [SQL user lock](../apps/identity-api/internal/session/account.go#L111), then creates the Redis session. The Redis write is not part of the SQL commit. No current writer earns backup evidence. |
| Restricted recovery | [`VerifyWithVersion`](../apps/identity-api/internal/recovery/flow.go#L143) takes a Redis transaction and spends the current recovery code in [SQL](../apps/identity-api/internal/recovery/service.go#L295) under account advisory, user and code locks. The [handler](../apps/identity-api/internal/server/recovery.go#L237) separately issues a ten-minute restricted cookie with no login evidence; the current writer does not set a JKT. [Enrollment finish](../apps/identity-api/internal/server/webauthn.go#L284) claims the Redis record and verifies UV before the separate [credential transaction](../apps/identity-api/internal/webauthn/service.go#L195). That transaction does not recheck the live restricted SID/deadline after waits. Success advances the version, clears the cookie and returns to login, not to normal authority. |
| Bootstrap and activity | The [browser guard](../apps/identity-api/internal/server/browser.go#L160) checks live normal kind, browser DPoP and exact unsafe Origin and SID intent. [`GET /api/v1/users/me`](../apps/identity-api/internal/server/profile.go#L43) checks the captured version again and returns a minimal subject, public SID and absolute deadline. [Activity](../apps/identity-api/internal/session/activity.go#L33) touches Redis idle state only. The [portal client](../apps/web/app/_lib/portal/client.ts#L614) compares account and SID once pinned; normal login currently returns an empty `204` without a pin for first bootstrap. [Display preferences](localization.md#request-and-preference-boundary) write a separate cookie and do not trigger rebootstrap. |
| Logout and revocation | [Logout and owner-scoped SID revocation](../apps/identity-api/internal/server/session.go#L43) retire Redis session state. Account-wide revocation advances the SQL account version before Redis cleanup. The [role writer](../apps/identity-api/internal/rbac/operator.go#L37) takes policy and account locks and commits effective role changes, a version bump and audit intent together. |
| Related consumers | [OAuth refresh](../apps/identity-api/internal/oidc/token/service.go#L386) checks the live parent in its account-lock callback and rotates Redis token state. [Human access validation](../apps/identity-api/internal/oidc/token/access.go#L152) checks the grant and live parent; admin admission and action consumers apply their own purpose, freshness and role fences. Neither an action proof, deletion reclaim, outbox receipt nor an OAuth client principal is a normal-login source. The [T16 reader inventory](data-architecture.md#cp02-evidence-schema-review) records other current readers. |

The existing [pool wiring](../apps/identity-api/cmd/server/main.go#L829) establishes
reachability, not primary authority. The packaged [migration inventory](devops-operations.md#canonical-packaged-migration-inventory)
has no SQL normal session or preauth relation. The existing account version and
epoch are separate from lifecycle revision; keep that distinction.

## Proposed SQL Ownership And Grants

Use the existing login/session services and sqlc queries in caller-owned primary
transactions. Relation names below are proposed; no new service, writer role with
broader powers, or historical Redis import is needed.

| Relation / decision | Binding and permitted changes |
| --- | --- |
| `authentication_evidence` | Immutable evidence ID, account, login-attempt ID, purpose, original JKT, account auth version and policy revision/category. Bind the password slot and captured version or the exact SQL passkey credential and generation. Record primary UTC time and actual UV separately from TOTP factor/generation/accepted step/time and separately from the admitted, consumed backup reference/generation/time. Preserve original `auth_time`; a complete record adds full-policy completion time. No contact, inventory, registration, enrollment or repair as primary. |
| `preauthentication` | Unique digest of an opaque capability; immutable account, evidence, JKT, policy/version, issue and original expiry. Only MFA completion can spend it; bounded attempts and monotonic claim/consume/revoke state. Persist a unique issuance source on the normal session so one preauth can yield at most one normal SID. |
| `browser_sessions` | Unique public SID and unique opaque cookie digest; composite foreign-key binding to subject/evidence and immutable kind, original JKT, captured versions, creation time and absolute expiry. A restricted row binds the exact recovery purpose, target and spent source instead of login evidence. Allow only monotonic activity/idle updates and terminal revocation/consumption. No kind conversion or new authority from an old SID. |
| One-use and admission state | Persist an authoritative attempt or ceremony binding with original deadline before accepting passkey or recovery results. Redis may carry a payload only if all security-relevant bytes are pinned by SQL and a miss denies. Claim the accepted TOTP step once in SQL by account, factor and stable factor generation; the same generation must survive unrelated version bumps. Use the same claim domain with current Step-up so neither has a Redis-only acceptance path. Preserve the existing tighter duplicate-code window without storing raw or unkeyed OTP material. Browser proof nonce/JTI decisions and applicable critical admission floors also require durable primary state (or closed admission), not Redis emptiness. This is the session-facing boundary only, not closure of T21A or T42A. |

Migration ownership is separate from the API login; revoke PUBLIC access, with no
overlapping inherited grants or `SET ROLE` path to ownership. Runtime gets
`SELECT`/`INSERT` on the session-owned relations, plus column-scoped `UPDATE`
only for attempts, claim/consume/revoke state and activity/idle. PostgreSQL
locking reads require update privilege; serialize immutable rows on the locked
account or a permitted mutable row rather than granting fact updates. Runtime
gets no table-wide `UPDATE`, `DELETE`, `TRUNCATE`,
DDL or grant option on these relations. No sequence use with application-created
IDs. No new grants for role operators or unrelated workers: an account version
bump is the account-wide fence. Cleanup is a separate bounded expiry/purge
operation, not general runtime deletion. Keep consumed/revoked records or their
tombstones at least through every original acceptance/replay window; coordinate
physical account purge with existing retention, FK/trigger effects and lock order.

Use the application login against an explicitly fenced write-primary endpoint.
Require a read-write connection target and check recovery state, transaction
writability, expected identity and effective grants when opening/reconnecting
connections. Keep deciding reads and writes on that connection; no separate read
replica for validation, even for a read-only session use. A writable endpoint check
does not independently prove HA fencing or durability. Before approval, review
the exact ACL and verify direct, inherited, PUBLIC, function, trigger/FK and
cleanup paths against the [existing privilege-probe pattern](../apps/identity-api/internal/dbprivilege/probe.go#L34).

## Proposed Transactions And Failure Rules

Follow the [global lock order](data-architecture.md#global-lock-order): applicable
policy guards in fixed order; existing ledger coordination where required;
account advisory locks then user rows, both in UUID order; declared operation
rows (session/evidence/preauth, contact, code, proof/ceremony, credential/MFA/replay,
lifecycle); applicable existing durable intents last. Sort keys within each class.
Do not take an earlier class later, sign synchronously, or open a nested transaction
to reacquire a lock. Check trigger/FK, purge, role and hold interleavings. Use fresh
`READ COMMITTED` statements after waits. In particular, take potential one-use
uniqueness waits before the final deadline check, including conflict waits.

1. Perform password hashing, native authenticator work and provider operations
   outside the deciding lock. Bind the provisional result to exact source,
   purpose, subject/target, key, versions, factor reference and original times.
2. Direct login uses the login/session deciding transaction to spend the bound
   attempt, check live eligibility and policy, and insert preauth **or** normal
   evidence/session. Passkey counter acceptance must agree with the consumed
   ceremony and final credential check in that transaction. Preauth completion
   locks its account and claim, rechecks the reserved attempt, consumes the
   applicable factor replay/backup reference and preauth, and inserts exactly one
   normal session and immutable completed evidence in the same commit. Rejection
   or uncertainty cannot refund an attempt or make a used factor unseen. Preserve
   current tighter budgets; a policy revision or unverified higher-assurance
   requirement is not permission to admit on an older policy.
3. Restricted issuance is a separate recovery-owned decision: verify the exact
   current recovery source and authorized account, then consume the SQL-bound
   transaction/code and issue restricted authority atomically. It is bound to the
   same browser JKT, approved passkey operation and original ceremony deadline.
   Its enrollment transaction rechecks and spends the live restricted SID with
   the eligible credential mutation and version fence, never returning normal
   authority. This does not activate ARC/cooldown, saved-code family, repair
   barrier or T40B writer policy. An unapproved recovery lane stays closed, not
   a Redis fallback. A backup code cannot set or update TOTP facts.
4. With all required locks held, reread live status/category, credentials and
   factor generations, current policy and account versions, exact bindings,
   attempt/consumption state and revocation. Use primary wall-clock time after
   waits at SQL microsecond precision: deny at `now >= min(applicable deadlines)`.
   Issuance checks the original ceremony/attempt/preauth and factor window;
   preauth keeps its original five-minute, three-attempt limit. A completed normal
   login creates a new normal lifetime, capped by the applicable session policy
   from original primary authentication, not from delayed delivery. Restricted
   expiry cannot exceed the original ceremony or any tighter approved bound.
   Established session use checks absolute and idle bounds plus any applicable
   consumer bound. No restamping or absolute extension by refresh, activity or
   preferences. A final check after contention must be followed by no further
   unbounded lock acquisition before deciding writes.
5. Expose the T23A hook only from a genuinely fresh, full-policy login in the
   normal admission transaction, with the earned evidence, versions and original
   times. T16A neither creates nor clears a barrier; T23A owns that policy. No
   call from preauth, restricted repair, refresh, reconstruction or inspection.
6. Emit a cookie and expected bootstrap binding only after a known commit. On
   ambiguous commit, withhold the cookie/binding, do not retry the mutation,
   restore proof, reissue authority, or reauthenticate. Read-only inspection may
   report facts but never return raw cookie material or re-earn authority. A
   lost response may leave an unreachable session to expire; it is not proof of
   rollback. An independently explicit new login must earn entirely new evidence.

Session use, activity, SID revocation and logout all resolve the exact live SQL
row. A lookup by digest/SID to find a lock key is provisional; reread after
acquiring locks and compare subject, kind, JKT and versions. Revoke monotonically,
including across instances. For a protected SQL mutation the consuming service
rechecks the live session inside its deciding transaction; middleware admission
alone is not a write fence. A preference request has no session write. A human
OAuth consumer gets the same SQL normal-parent gate and exact subject/SID/key/
version binding without refreshing that parent; no broad OAuth token persistence
or rotation change in T16A. An account/session-authority check that cannot reach
the primary denies; cache data cannot serve stale authorization.

## Browser, Rollout And Evidence

Preserve the strict host-only cookie, no-store, exact unsafe Origin, nonce-backed
DPoP, SID intent, request-time CSP/SSR and redacted diagnostics. Review proposal:
retain the login `204` and carry only the committed public SID and minimal subject
as same-origin, no-store response metadata. Pin both in memory across the client
transition to `/me`. A cold tab without a pin first gets the same minimal binding
from a separately checked, non-renewing `HEAD` on `/me`, under the same cookie and
JKT, then requires `GET /me` to agree. A missing or mismatched binding withholds
private content; never infer the expected subject from the response being checked.
Keep identifiers out of URLs, persistent browser storage, telemetry and artifacts.
Clear the pin on logout, key/cookie mismatch or lost authority. This handoff is not
a bearer credential and cannot change the SQL decision. Preference changes neither
repeat the handshake nor extend idle or absolute life.

Stage schema and compatible SQL readers first with no writer cutover. Before
activation, stop old Redis-authority readers and writers on all ingress and worker
paths, fence their access, and switch as one authority mode. Superseded cookies,
preauth handles and old ceremony state fail closed; no Redis backfill or dual
authority. Drain outstanding replay windows while admission is closed (or prove
their durable fences); do not reset quotas or resurrect grants. The existing
opt-in contact login cannot issue normal sessions in SQL mode; confirm deployment
dependency/disablement before activation. T20 owns its broader retirement.
Rollback retains SQL state, one-use markers and SQL-aware readers or closes affected
routes; it cannot re-enable Redis authority, drop fencing or replay pending writes.
T40B writer activation, T42A token work and T42D failover/restore certification
remain separate. A restored or unfenced primary is not certified by this design.

| Criterion | Evidence required after CP02 approval (not yet observed) |
| --- | --- |
| T16A-F01 / T16A-U01 | Restart-durable normal and preauth; complete policy and fresh-login hook only. Unit matrix covers factor/version combinations, every earliest deadline at equality, original timestamps, revocation, and no TOTP claim from backup. |
| T16A-S01 / T16A-I01 | Two real API instances on one disposable primary, one-winner issuance, restart, live cross-instance revoke and normal/preauth/restricted route isolation. Independently point the authority path at a stale SQL read endpoint and observe denial. |
| T16A-X01 | Real lock wait across expiry; role/revocation races; missing, corrupt or untrusted cache and Redis flush; SQL outage and ambiguous commit. Check committed row counts, one-use state, and no normal issuance, duplicate outcome or hook invocation on denied paths. |
| T16A-B01 | Real browser bootstrap denial for preauth, restricted and stale cookies and same-key disagreement with the pinned subject/SID. Preference changes make no renewal requests. Run GATE02/GATE03 for English and Persian, desktop/tablet/mobile, light/dark, keyboard/focus, privacy clearing, no-JavaScript shells, and structurally masked screenshots. Keep independent manual/platform gates explicit. |
| T16A-D01 / T16A-C01 | Update policy/data/API/client contracts after implementation. Link the approved design and exact-SHA GATE01/GATE02/GATE03 results with gate inventory, failures/skips, artifact identities and disposable-service teardown before closing the task. |

Before approving this design, resolve the concrete ACL and purge protocol, the
shared login/Step-up replay and admission rules at the T21A boundary, the exact
restricted recovery cutover, and the first/cold-bootstrap binding contract. The
decision must identify this artifact revision and explicitly approve T16A CP02;
the T16 schema review and passing workflow runs cannot substitute for it.
