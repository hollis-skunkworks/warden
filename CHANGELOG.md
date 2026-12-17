# Changelog

All notable changes to warden are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Write the entry for a release here BEFORE cutting its tag: the release workflow
refuses a tag whose CHANGELOG has no heading for it.

## Unreleased

### Added

- Default rule `gateway-use` (S18): agents, sessions and apps get `mcp-gateway.use` and per-upstream read
  scopes (and `mcp-gateway.ops.write`) for themselves at ground tier, up to 30 days, so an app reaches the MCP
  gateway the way an agent does, with no owner card. `mcp-gateway.machine`, other upstreams' write scopes,
  admin or wildcard scopes, user/* data, other principals and device sign-ins are unchanged (critical or
  not ground). See docs/runbook.md "MCP gateway access".
- `warden actor hold` and `client.ActorHolder`: the trusted holder a launcher (Seat Host) runs beside each
  launched session. It enrolls the session principal under the launcher agent with the Ops baseline
  (`ops.read`, `ops.write`; ground tier under the default rules), keeps the session's rotating parent outside
  the model, keeps a file holding a live `aud=ops` access token renewed at two thirds of its life, writes the
  first and current token ids to a status file (for the Registry correlation's `token_jti`), and revokes the
  session's family on `warden actor revoke` (or `--revoke-on-stop`).
- [Follow-up design for subscription launches and actor access](docs/actor-access-renewal.md),
  including cached reads and live checks for side effects.
- [Design proposal for per-launch actor credentials](docs/actor-launch-identity.md), covering
  policy, correlation, revocation and migration. No runtime changes.
- Recovery from a rotation with an unknown outcome, without an operator. The client sends a random
  `mint_id` with each `refresh_token` grant (an optional form field; clients that send none behave as
  before) and keeps it in the in-flight marker. Warden stores its hash with the rotation (migration 00004:
  three additive columns on `parents`: `mint_hash`, `successor`, `minted_jti`). Presenting the same spent
  parent again with the same `mint_id`, within `warden.mint_retry_window` (default 72h, up to 720h; `off`
  turns retries off) and while the successor that rotation issued was never used, answers a fresh
  successor. The unused successor becomes spent, the access token of the lost answer is denied, the family
  stays live, and the retry is audited as `family.mint_retry`. Everything else is reuse, and the family is
  revoked as before: no or another `mint_id`, a used successor, a retry past the window, or a superseded
  successor presented. Discovery advertises `mint_retry_window_seconds`. `client.Minter` retries an
  in-flight marker that carries a mint id at most once per call, paced per marker (5s doubling to 5m). It
  sends the parent only after Warden's discovery document answers with a window. A marker without a mint
  id, a dead marker, and a Warden without a window keep the old behavior. New:
  `Client.RefreshWithMintID`, `Client.Metadata`, `RotationUncertainError.Retrying`/`NextAttempt`.
  `warden secret exec`/`env` keep retrying such a rotation within `--retry-for` instead of failing at once. Wire
  contract for other clients (Surface's `wardentoken`): docs/mint-retry-contract.md. Runbook: "Recovering
  a rotation with an unknown outcome".

- The vault (milestone 2): a durable backend in Warden's data store (migration 00003: `vault_secrets`,
  `vault_readers`), envelope-encrypted under a KEK file (`warden.vault.kek_file`, `old_kek_files`). The owner
  puts and rotates secrets from a 0600 file or stdin (`warden secret put`, `import-env`), allows principals by
  reference or scope (`allow`, `disallow`, `readers`), lists and deletes. A principal fetches what it may read
  with its own parent credential: `warden secret exec -- <command>` (environment, nothing on disk) or
  `warden secret env --out FILE` (0600). A fetch retries an unreachable Warden for `--retry-for` and then fails;
  it never delivers an empty or partial set. Every put, rotation, delete, allow, read and refused read is
  audited by reference and version, never by value. Routes under `/api/v1/vault/`. A KEK that does not load
  leaves the vault off and never stops the issuer. Managing the vault needs `warden.vault.write` (the vault
  operator; critical tier, so an owner-approved grant): it never reads values it was not allowed and cannot
  allow itself. docs/runbook.md: Vault.

### Fixed

- `warden token` (and every command that takes a parent file's `.lock`) exits promptly on SIGINT or
  SIGTERM while waiting for the lock, without writing a marker or sending anything. The Minter's waits for
  the file lock and its in-process lock now end with the caller's context. A blocking `flock` ignored the
  signal until kill -9.

## [0.2.0] - 2026-12-04

### Fixed

- `client.Minter` never presents a parent whose last rotation has an unknown outcome (a lost answer after
  Warden rotated would otherwise replay the spent parent and revoke the family). Under the file lock (plus a
  process-wide mutex per file) it writes a durable `<file>.inflight` marker before sending and removes it
  only once the successor is durably installed (temp, fsync, rename, directory fsync) or the refusal was
  definite (a 4xx with Warden's OAuth error body, a refused redirect, or a request that never left, by
  dial/DNS/TLS errors or by the httptrace showing GetConn without GotConn). An uncertain outcome (transport error
  after sending, 5xx, another 4xx, cut/unreadable 200, failed save) leaves the marker, and every later mint
  on that file, by any audience or process, fails at once with `client.RotationUncertainError`
  (`ErrRotationUncertain`) and no network call. `invalid_grant` marks the parent dead
  (`client.ParentDeadError`, `ErrParentDead`): no further call until the file changes. Installing a new
  parent clears either state; only markers in the client's own format are ever treated as stale. A done
  context writes no marker; once the marker is written the rotation ignores the caller's cancellation and
  runs on `Minter.SendTimeout` (default the HTTP client's timeout, else 30s), so it is saved even if the
  caller gave up. Redirects are refused on `/v1/token`. `client.Definite` and
  `client.DeadParent` classify refresh errors.
  docs/runbook.md: recovery.

### Added

- Connection enrollments (CW-20261120-0182): `POST /v1/enroll` and `/api/v1/enroll` take
  `connection: {audience, scopes}`; a pending one answers with `user_code` and `verification_uri`
  (`/connect?code=...`). The poll that delivers the parent also names the connection `grant_id`. The connect
  page (`GET /connect`) lets the signed-in owner approve or deny; `GET /api/v1/connections/pending` and
  `POST /api/v1/connections/{id}/approve|deny`, and `warden connect pending|approve|deny`. The default
  `verification_uri` is now the connect page.
- Authority seats (CW-20261120-0183): scope `warden.connect`, `POST|GET /api/v1/seats`,
  `POST /api/v1/seats/{id}/revoke` (`revoke_grants`), `warden seat add|list|revoke`. A seat decides at once
  (`floor:seat-direct`) only app enrollments and connection grants outside admin, wildcard, `warden.*` and
  user data; it is refused (403) for the rest. A seat admits new `app:` principals only (never a family for
  an existing principal) and connects itself and the apps it admitted with grants on their existing
  families (`POST /api/v1/requests`). Seat decisions record `decided_by` (the seat id) and `on_behalf_of`
  (`Warden-On-Behalf-Of`) on the request, the grant and the audit log (`seat.decide`, written only when the
  decision changed the request). A seat may revoke the grants it approved; `revoke_grants` also disables
  the principals it admitted. Seats decide (approve or deny) only what they could approve.
- Enrollment refuses a sub whose prefix names another kind (`app:` must be kind app, `user:`/`human:` kind
  human, and so on).
- Migration 00002: `seats` table and `enrollments.user_code` (unique when set).

- Delegated enrollment: a `delegates` block in the rules file lets one configured requester (the
  Registry's principal) enroll principals matching its sub patterns and kinds at ground tier when the first
  grant stays inside its base scope set per audience. Floors still apply; requests carry
  `evidence.delegated_by`, the audit log `enroll.delegated`. With `revoke: true` the delegate may disable
  the principals it enrolled (`POST /api/v1/principals/disable` is now scope `warden.request` and checked
  in the service; owners are unchanged).

### Changed

- Warden's tables go in the named store `data` when it is configured (Postgres in production). The
  default store stays local and holds only the identity module's tables, which it creates at start, so the
  Postgres runtime login needs no DDL rights. `warden db migrate --store data` is the deploy step.
- Default listener and health port 18212 (was 8080, which collides with Gatecrasher's default on a shared host). The deploy descriptors are regenerated from `project.yaml`.

### Added

- Initial scaffold from Folio `substrate-app` 0.1.0 (class 1 app-host, enforced auth, MCP, Cerberus supervision).
- Issuer: Ed25519 key ring with rotation and a 70-minute overlap. JWKS, RFC 8414 metadata and a deny-list endpoint (libs auth format, ETag).
- `POST /v1/token`: refresh with rotate-on-use parent credentials and reuse detection that revokes the family. RFC 8693 token exchange (narrowing only; changing audience needs a Warden token and a grant; `act` chain). RFC 8628 device-code redemption.
- Access tokens: one audience each, with `grant`, `act`, `sid` (family) and `par` claims. TTL 15 minutes for agents, sessions and humans, 60 minutes for apps and machines, bounded by the grant and the family.
- Enrollment: anonymous `POST /v1/enroll` with a poll token and exactly-once delivery, authenticated `/api/v1/enroll`, and agents enrolling their own sessions at ground tier.
- Requests and grants: `/api/v1` API, MCP tools `warden_request`, `warden_request_status` and `warden_grants_list`, and the `warden request|grants|token|enroll|device|whoami` CLI.
- Policy: a libs/security/policy PDP with a declarative rules file and fixed critical floors. Ground is auto-approved; elevated and critical go to Gatecrasher.
- Gatecrasher gate v1 client (`docs/gatecrasher-contract.md`): the RFC 8785 request digest, pinned to Gatecrasher's vectors; a signed-decision verifier bound to the digest, the tier, the owner and no self-approval; and an in-process fake that applies Gatecrasher's submit validation.
- Revocation of grants, families and principals, applied to live tokens through the deny-list. Audit log.
- Vault skeleton: `warden://` references, AES-256-GCM envelope encryption (per-secret DEK, KEK file), Backend interface and memory backend.
- Postgres store: a postgres migration in parity with sqlite (`TestMigrationParity`); the service suite runs on both in CI.
- `client` package: a rotation-aware Minter for libs auth's Refresher, holding an exclusive lock on the parent file.
