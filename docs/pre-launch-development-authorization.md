# Pre-launch development authorization

The project owner authorizes the documented development and verification scope
of each explicitly selected implementation task during pre-launch. The scope
includes reuse of technically verified foundations under their approved
contracts, transactional writer integration in owned disposable services with
synthetic sinks, task branches, code and tests, necessary additive forward-only
migrations in disposable databases, local and hosted verification, routine
implementation decisions, documentation, commits, pushes and draft pull requests.

Review the current task record, ADRs, earlier decisions, handoffs and conversation
before asking for a decision. Reuse applicable decisions. Open independent or
production criteria allow isolated development when the technical capabilities
are verified and the applicable security and design reviews permit it. This
supersedes earlier task-specific restrictions on obtaining another development
handoff within that scope. Record genuine missing technical prerequisites and
escalate unresolved security boundaries.

Production activation, deployment, production database access and migrations,
real email and SMS, security policy or invariant changes, acceptance waivers,
destructive operations, material architecture changes, merges, publication,
external infrastructure provisioning and unselected tasks require explicit
owner authorization. Independent acceptance retains its own evidence requirements.

## T24 authorization

The owner explicitly authorized T24 from `main` at
`c9e65e42c188bef7ce8d9400a70a959f639f9df3` or a verified compatible successor.
T24 may reuse T15, T22A, T23, T23A, T40B and T41A and integrate transactional
password added, changed and removed intents. Verification may use owned
PostgreSQL, Redis and Docker with disposable data and synthetic sinks.
This resolves the earlier Phase 1 sequencing restriction and permits T24
development before T27A while preserving all applicable invariants. CP04, CP05,
upstream C01, independent acceptance and production requirements retain their
existing status and conditions.
