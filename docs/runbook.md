# Warden operations

This class 1 app owns its identity and enforces auth on every run. Assign the real `owner` and
`operator` in `project.yaml`; keep passwords, API keys and signing keys outside the repository.
The agentic profile supplies MCP, capabilities and secrets; new tool handlers must use the service
layer and explicit scope authorization. Registry registration waits for the catalog's agreed interface.

## Install and bootstrap

Fleet-install owns the binary and its `~/.local/bin/warden` link. Cerberus supervises
that installed path with the native supervisor (`auto`: launchd on macOS, systemd user on Linux).
The process needs no checkout. `project.yaml` → `settings.runtime` selects the platform, inventory
host, port, binary link, release directory and SQLite backup path. Optional `env_file` is a reference
for operator configuration, never a credential value.

1. Build with the checked-in CI workflow for the selected platform. Review `folio deploy render . --plan`
   after descriptor edits, then use `--write` to refresh the generated deployment files. Resolve authored
   output conflicts deliberately; `--overwrite` explicitly replaces them. Platform edits also need a
   matching CI build target. Descriptor regeneration never changes application auth/code.
2. Review `fleet-install deploy warden --repo hollis-labs/warden --commit <sha> --dry-run`
   and the backup/restart plan before an authorized install. For monorepos, select the root build workflow
   `warden-build.yml` with `--workflow` when locating CI artifacts.
3. Bootstrap the owner offline using the installed binary (`docs/identity-bootstrap.md`). Login/setup
   does not create an owner over HTTP. Issue narrowly scoped machine keys for API/MCP callers.
4. Validate the downloaded `warden.cerberus.yaml`, register it, and apply the resource only
   after reviewing its installed command, credentials, health URL and runtime target. Fleet-install owns
   the binary; do not add Cerberus build_strategy or artifact_path.

## Configuration and state

`SUBSTRATE_CONFIG` explicitly selects an override file. Otherwise the binary discovers
`$XDG_CONFIG_HOME/warden/config.yaml` (fallback `~/.config/warden/config.yaml`).
Discovery creates nothing. Database and signing key live under `$WARDEN_DATA_DIR`, else
`$XDG_DATA_HOME/warden`, else `~/.local/share/warden`. Secret backend state uses
`$XDG_STATE_HOME/warden` or `~/.local/state/warden`. Absolute operator paths are
preserved. If you change the database location, update `settings.runtime.backup_database` to match it.

`serve --managed --addr 127.0.0.1:<port>` uses the projected listener address. Auth downgrade config is
refused even on loopback. Browser login assets remain public; API and MCP calls require verified identity
and scopes. Set allowed_hosts explicitly before exposing an app beyond local development.

## Verify, back up and recover

A healthy response alone does not prove the expected binary is running. Compare the running executable
with the fleet-installed link (Linux `/proc/<pid>/exe`; macOS `lsof -p <pid>`), then exercise authenticated
read/write operations. Check unauthorized requests are refused and identity setup remains offline.

The fleet descriptor preserves the SQLite backup preflight. Retain the database, identity signing key,
operator config and secret backend state together; losing the signing key invalidates issued identities.
Review schema changes before deployment: binary rollback does not automatically restore a database.
Use the fleet-install rollback plan for the previous release; restore a database backup only with the
operator's explicit decision and the service stopped. Never copy a live SQLite file as a backup.

## Releases

Review the changelog and full CI gate before creating a semver tag. Standalone tags are `vX.Y.Z`;
monorepo tags are `./vX.Y.Z` when the location is not `.`. The generated
release workflow validates the project prefix and version, builds the selected target, and publishes
artifacts with SHA256SUMS. Signing can be added when an approved signing facility is available.
Folio generation and `deploy render` never create tags, releases, installations or live services.

## Warden configuration

The `warden:` block of the config file (see `internal/settings/settings.go` for every key):

```yaml
httphost: { addr: "127.0.0.1:18212" }
warden:
  public_url: https://warden.example      # what clients use; also the token issuer (iss) unless `issuer` is set
  allowed_hosts: [warden.example]         # Host names served beyond loopback
  policy_file: ""                         # empty: the embedded starter rules (internal/policy/default-rules.yaml)
  approvals:
    mode: gatecrasher                     # fake (development), gatecrasher, or off (elevated/critical stay pending)
    url: https://gatecrasher.example
    jwks_url: https://gatecrasher.example/api/gate/v1/jwks.json   # or jwks_file: a pinned JWKS
    token_file: ~/.config/warden/gatecrasher.token                 # 0600; the bearer Warden presents
    owner: human:owner                                             # Gatecrasher approvals.owner.sub: the only critical decider
  mint_retry_window: 72h                  # how long a rotation whose answer was lost can be retried (default 72h; off: never)
```

Resource servers trust Warden with the auth module's existing settings: `auth.issuer` = Warden's issuer,
`auth.jwks_url` = `<public_url>/.well-known/jwks.json`, `auth.denylist_url` = `<public_url>/v1/denylist`,
audience = the app's id. Nothing else changes in them.

## State Warden owns

Keep these together, back them up together, and never commit them:

- `$WARDEN_DATA_DIR/warden.db` holds principals, grants, families, hashed parents, requests, the
  deny-list and the audit log.
- `$WARDEN_DATA_DIR/issuer/` holds the signing keys (`<kid>.key`, 0600), `keys.json` and `jwks.json`.
  Losing these invalidates every live token. Clients recover by refreshing once a new key exists, because
  parent credentials do not depend on the signing key.
- `$WARDEN_DATA_DIR/identity-signing.key` and the identity tables hold the owner's sign-in.

Keys rotate automatically every 30 days. Rotate by hand with `POST /api/v1/keys/rotate` (owner): the old
key keeps verifying for 70 minutes.

## Day-two operations (owner)

```sh
export WARDEN_URL=https://warden.example WARDEN_TOKEN_FILE=~/.config/warden/owner.key
warden request list --all --status pending        # what is waiting
warden grants --principal app:surface             # what a principal holds
warden grants revoke grt_…  --reason "rotated"    # revoke; its live tokens are denied at once
warden device approve BCDF-GHJK                   # approve a device sign-in (or --deny)
curl -H "Authorization: Bearer $(cat $WARDEN_TOKEN_FILE)" $WARDEN_URL/api/v1/audit
curl -X POST -H "Authorization: Bearer $(cat $WARDEN_TOKEN_FILE)" -d '{"sub":"agent:x","reason":"leaked"}' $WARDEN_URL/api/v1/principals/disable
```

A replayed parent credential revokes its family on its own. The audit log shows `family.revoke` with
reason `reuse detected`. The legitimate holder re-enrolls, and the owner approves it (re-enrollment is
critical).

## Connections and authority seats

The connect page is `<public_url>/connect` (the default `verification_uri` for device codes too). It is a
static page that calls the guarded API with the owner's identity session; a cookie write needs
`X-Requested-With`, so a cross-site form cannot decide anything.

```sh
warden connect pending                              # open connection enrollments and device sign-ins
warden connect approve req_…                        # or deny; the owner decides directly
warden seat add app:basalisk-v3 --out FILE          # designate a seat; its key (a parent credential) goes to FILE once
warden seat list                                    # designation time, last use, key last use, grants created
warden seat revoke seat_… --revoke-grants           # stop the key at once; optionally revoke what it approved
```

A seat mints its Warden token with `audience=warden` and `scope=warden.connect warden.mcp warden.read
warden.request` (ask for the scopes explicitly: the principal also holds the base grant). Seat calls send
`Warden-On-Behalf-Of: <the signed-in user's id>`; a seat decision without it is refused (400).

A seat **admits new app principals only** (sub `app:<name>`, kind app): it never gets a credential family
for a principal that already exists, itself or one it admitted included, because a new family mints every
grant that principal holds. To connect itself or an app it admitted to another service, it files a grant
(`POST /api/v1/requests`, optional `principal`) on the app's existing family, decided at once inside its
limits. It may not approve or deny re-enrollments or device sign-ins, rotate keys or disable principals.
Every seat decision records the **seat id** as `decided_by`. `warden seat revoke --revoke-grants` revokes
every grant the seat approved and disables every principal it admitted (all their families revoked, their
sub denied). Seat grants and seat families follow the normal lifetimes
(90 days at most), so a seat is re-designated before then.

Rollback: `warden seat revoke <id> --revoke-grants` and revoke connection grants with `warden grants
revoke`. The 00002 migration only adds a table and a column.

## Recovering a rotation with an unknown outcome

Parent credentials rotate on every mint, and presenting a spent parent revokes its whole family (every
audience minted from that file, a seat's included). `client.Minter` therefore never presents a parent
whose last rotation has an unknown outcome, **except as a retry Warden recognizes**. Since mint ids
(docs/mint-retry-contract.md), recovery is automatic: a Minter retries the rotation with the same parent
and the same mint id once Warden answers again, and Warden returns a fresh successor without revoking the
family. An operator is needed only for the cases in the table below: a dead marker, a marker without a
mint id, another tool's marker, a Warden that does not answer retries, or a retry past the window.

What the Minter does:

- It waits for `<file>.lock` interruptibly. A caller whose context ends, or a `warden` command that
  receives SIGINT or SIGTERM, gives up while waiting, before it writes anything or sends anything.
- Under the lock it writes `<file>.inflight` (fsync'd) before sending. The marker holds the start time,
  the audience, the pid, a fingerprint (`sha256:` + 16 hex) of the parent it presented (never the parent
  itself), and the **mint id** sent with the request. The mint id is at the parent's trust level, like
  the file beside it, and is never logged.
- A context that is already done never writes a marker.
- The caller's context is honored only until the marker is written. From then on the rotation runs on the
  Minter's own deadline (`Minter.SendTimeout`, default the HTTP client's `Timeout`, else 30s), detached
  from the caller's cancellation. So a shutdown or a short request deadline mid-refresh still completes and
  saves the rotation, and the caller gets the token. Only an answer slower than that deadline is uncertain.
- It removes the marker once the successor is durably installed (temp file, fsync, rename, directory
  fsync), or when the refusal of a **first** attempt was **definite**:
  - a 4xx **with Warden's OAuth error body** (`invalid_scope`, `invalid_request`,
    `unsupported_grant_type`). Warden mints and rotates in one transaction and writes nothing on a refusal.
    Any other 4xx (a proxy's 403/404, an HTML page) is uncertain;
  - a 3xx: redirects are refused on the token call (a 307/308 would re-POST the parent elsewhere), and
    Warden never redirects;
  - a request that provably never left: it could not be built; the dial or DNS lookup failed; the TLS
    certificate was refused; or the request trace shows the transport was looking for a connection
    (`GetConn`) and **never handed one to the request** (no `GotConn`). A timeout or cancellation by
    itself proves nothing (on HTTP/2 the request can still be flushed after RoundTrip returned), and a
    transport that reports no trace events at all is never "never sent".

  A definite refusal of a **retry** keeps the marker, because the first attempt's outcome is still
  unknown.
- `invalid_grant` (400) means Warden refused the parent itself: spent, replayed (the family is then
  revoked), expired, its principal disabled, or a retry Warden did not accept (past the window, or after
  the successor was used: Warden treats that as reuse). The marker is rewritten with `"state":"dead"`.
  Every later mint fails at once with `client.ParentDeadError` (`errors.Is(err, client.ErrParentDead)`;
  `IsCode(err, "invalid_grant")` still holds) and sends nothing, until a new parent is installed.
- The Client's HTTP client **must not retry** on its own. The Minter cannot see a retrying transport,
  which would present the parent twice. A custom RoundTripper that does not report through
  `net/http/httptrace` is never classified "never sent" (that is conservative). A client `Timeout` or a
  context deadline that fires before the transport reports `GetConn` is uncertain too.
- Everything else is **uncertain**, and the marker stays:
  - a transport error once the request may have left (reset, EOF, timeout);
  - a 5xx, since a proxy in front of Warden can answer 502/504 after Warden committed (this is what
    happened on 2026-12-01 and 2026-12-12 while Warden restarted behind Caddy);
  - a cut or unreadable 200, or a 200 without a next parent;
  - a failure, or a crash, while saving the successor.
- While an uncertain marker with a mint id names the parent on file, a `Mint` by any Minter (any
  audience, any process, after a restart) **retries** at most once per call, paced per marker: 5s after
  the previous attempt, doubling to at most 5 minutes (the `attempts` and `last_attempt_at` fields). Before
  sending the parent it fetches Warden's discovery document. If that fails, or the document advertises no
  `mint_retry_window_seconds`, the parent is not sent and the attempt is counted. A paced or probed call
  fails at once with `client.RotationUncertainError` (`errors.Is(err, client.ErrRotationUncertain)`,
  `Retrying` true, `NextAttempt` set). The error names the file and the marker and carries no credential.
  Warden answers the retry (see docs/mint-retry-contract.md):
  - the first attempt never reached Warden (the 502 case): the parent is still active and rotates normally;
  - it did, and the successor was never used: a fresh successor, the lost one spent, the lost access token
    denied, the family live (audited `family.mint_retry`);
  - the successor was used, or the window (`warden.mint_retry_window`, default 72h from the original
    rotation) has passed: reuse, and the family is revoked. The marker turns dead.
- A marker **without** a mint id (written by a client from before mint ids) or in another tool's format
  keeps the old rule: every mint fails at once with `RotationUncertainError` (`Retrying` false) and sends
  nothing, until an operator recovers it as below. So does a marker whose retries meet a Warden that does
  not answer them (`mint_retry_window_seconds` absent or 0), which keeps probing at the 5-minute cap.

**Do not delete a marker that carries a `mint_id`.** It holds the only key that lets Warden recognize the
retry. Without it, the next mint presents a parent that may be spent with no key, and that revokes the
family.

**Telling the cases apart.** There is no safe probe that uses the parent, because presenting it is the
hazard. Instead:

| What you see | What happened | Do |
|---|---|---|
| A marker with a `mint_id`, `"state":"inflight"` | An uncertain rotation the Minter is retrying | Nothing. It settles on the next mint after Warden answers. If it does not, check that Warden is reachable from the app and that `GET <public_url>/.well-known/oauth-authorization-server` shows `mint_retry_window_seconds` > 0 |
| A marker in this client's format whose fingerprint differs from the file's parent | The file was replaced after the uncertain rotation (recovered, or a crash after the successor was saved) | Nothing: the next mint removes it |
| A marker without a `mint_id`, matching the file, `GET /api/v1/families?principal=<sub>` (owner token) shows the family revoked | The rotation landed and the parent was replayed (by another tool), or the family was revoked | Install a new parent (below) |
| A marker without a `mint_id`, matching the file, the family live, and `GET /api/v1/audit?subject=<sub>` shows no `family.create`/rotation activity at the marker's `started_at` | Most likely the request never landed. Note that rotations themselves are not audited (gap below) | Install a new parent (safe), or delete the marker to try the same parent once more. If it was spent, that one mint revokes the family |
| A marker with `"state":"dead"` | Warden refused the parent (invalid_grant): spent, revoked, expired, or its principal disabled | Install a new parent. If the cause was a disabled principal and the owner re-enabled it (so the parent works again), delete the marker instead: the dead state does not clear on its own while the file is unchanged |
| A marker not in this client's format (not `version` 1 with a `sha256:` + 16 lowercase hex fingerprint), e.g. a timestamp from Surface's/Basalisk's `wardentoken` | Unknown: another tool's uncertain rotation | Same as the "family live" row; it clears only when deleted |

**Recovering** (preferred: always safe):
1. Get a new parent for the principal and write it to the file (0600; `tokenfile.Write` or `warden ...
   --out`). The Minter sees a new fingerprint and clears the marker itself.
   - An enrolled app or agent: re-enroll (`warden enroll --sub <sub> --kind <kind> --out FILE`; the
     owner approves a re-enrollment).
   - An authority seat's key: `warden seat revoke <seat-id>` (optionally `--revoke-grants`), then
     `warden seat add app:<name> --out FILE`. The app's own grants approved through the old seat are
     revoked with `--revoke-grants`; re-grant them through the new seat.
   - A connection made by enrollment (its own family): reconnect it in the app (Settings → Connections:
     Disconnect, then Connect). The app writes the new parent.
2. Revoke the old family if it may still be live: `warden` owner token, `POST /api/v1/families/<id>/revoke`
   (family ids are on the poll/`seat add` answers and in `GET /api/v1/families`).

Deleting the marker without installing a new parent is only for a marker **without** a `mint_id`, and only
for a request you have shown never reached Warden.

**Deploy and rollback.** Mint retries need migration 00004, which only adds three columns to `parents`
(`mint_hash`, `successor`, `minted_jti`, each `TEXT NOT NULL DEFAULT ''`). Existing rows stay valid and keep
their meaning: a rotation recorded without a mint id never matches a retry. Apply it with the usual deploy
step (`warden db migrate --store data` with the migration login). Deploy Warden before updating clients.
A new client facing an old Warden sees no `mint_retry_window_seconds` and never retries. To run an older
binary, first remove the columns with the migration login (the older binary's schema verify is exact):
`ALTER TABLE parents DROP COLUMN minted_jti; ALTER TABLE parents DROP COLUMN successor; ALTER TABLE parents
DROP COLUMN mint_hash; DELETE FROM goose_db_version_data WHERE version_id = 4;` (the data store's version
table). Markers waiting to retry then stay blocked (the old Warden advertises no window) until Warden is
upgraded again or an operator recovers them.

**Proposed server check (not built).** Ordinary rotations are not audited (idempotent retries are:
`family.mint_retry`), so for a marker without a mint id an operator cannot prove a request "never
landed". A family-level, parent-free check would close that gap. For example, `GET
/api/v1/families/{id}` (owner, or the family's own principal on another family) answering `{revoked,
generation, last_rotated_at}`, plus a `parent_fingerprint` of the active parent in the same 64-bit
`sha256:` form the marker uses. With it, "the active parent's fingerprint equals the marker's" proves the
rotation did not land, and the marker can be deleted safely. It needs the parents table to keep that
fingerprint (it keeps a full hash today).

## Pilot: the Surface classifier's llm-gateway key

1. The owner enrolls Surface (approved at once, because the owner asked):
   `warden enroll --token-file owner.key --sub app:surface --kind app --out ~/.config/surface/warden.token`
2. Surface requests its grant, which is ground tier and granted at once:
   `warden request --credential ~/.config/surface/warden.token --audience llm-gateway --scope llm-gateway.decide,llm-gateway.embed`
3. Surface mints 60-minute tokens and the parent file rotates:
   `warden token --credential ~/.config/surface/warden.token --audience llm-gateway`.
   In Go, use `client.Minter{...}.Refresher()`.
4. llm-gateway trusts Warden. This is the llm-gateway owner's change, routed through Cerberus:
   `auth.issuer`, `auth.jwks_url` and `auth.denylist_url` as above, plus scopes `llm-gateway.decide` and
   `llm-gateway.embed`.

Rollback: revoke the grant (`warden grants revoke`) and switch Surface back to its hand-issued key.

## MCP gateway access (agents, sessions and apps)

The default rule `gateway-use` (`internal/policy/default-rules.yaml`) makes a request for the MCP gateway
ground tier for the caller's own principal, whatever its kind (agent, session, app): `mcp-gateway.use`, plus
`mcp-gateway.<upstream>.read` for the listed upstreams and `mcp-gateway.ops.write`. The gateway verifies the
token (signature, audience `mcp-gateway`, expiry, this service's deny-list) and records every call; the scopes
name what the caller may reach. Stays with the owner: `mcp-gateway.machine`, admin or wildcard scopes, user/*
data, a request for another principal, device sign-ins, and a write scope of any upstream not listed in the
rule. Add `mcp-gateway.<id>.read` for each upstream you configure; add a `.write` only when that upstream
cannot hard-delete.

An app, once enrolled (enrollment is unchanged: `enroll-workload`, an approver confirms), connects itself:

```sh
warden request --credential ~/.config/<app>/warden.token --audience mcp-gateway \
  --scope mcp-gateway.use,mcp-gateway.ops.read
warden token   --credential ~/.config/<app>/warden.token --audience mcp-gateway
```

In the live rules file, put the same rule before any rule that sends `mcp-gateway` requests elsewhere, or
add `app` to the `kinds` of the existing agent rule for `mcp-gateway`. Restart Warden to load it. Rollback:
remove the rule (or the `app` kind) and restart; revoke what was granted with
`warden grants revoke <grant> --reason ...` (live tokens are denied at once).

## Delegated enrollment (an intermediary such as the Registry)

An intermediary can enroll principals for the subjects it onboards: with its own Warden token, it calls
`POST /api/v1/enroll` and passes the subject's sub. Without a delegate entry, that enrollment follows the
normal rules (the starter rules make it elevated: `enroll-workload`). The owner opts in per intermediary in
the rules file (`warden.policy_file`):

```yaml
delegates:
  - id: registry-onboarding
    description: the Registry enrolls the agents, services and MCP servers it onboards
    requester: app:registry            # the delegate's own principal (never a human or an owner key)
    principals: ["agent:*", "service:*", "mcp_server:*"]   # exact subs or prefixes ending in *
    kinds: [agent, app]
    grants:                            # the base scope set per audience a first grant may carry
      messaging: [messaging.agent, messaging.mcp]
    revoke: true                       # may disable the principals it enrolled
```

An enrollment from `requester` for a matching sub and kind is **ground tier** (rule
`delegate:<id>`) when the first grant is empty or is inside `grants` for its audience. The fixed floors
still run first: re-enrollment, humans, admin or wildcard scopes and authority over Warden stay critical,
sessions are never delegated, and anything outside the sets falls through to the normal rules and
Gatecrasher. The request records `evidence.delegated_by`, and the audit log has `enroll.delegated`. The
subject collects its parent credential itself with the poll token: the delegate never holds it.

With `revoke: true`, the delegate may `POST /api/v1/principals/disable` for a principal it enrolled
through delegation. The service checks the approved enrollment request, not only the pattern. The audit
row `principal.disable` carries `delegated: true` and the delegate. The delegate can follow its own
requests with `GET /api/v1/requests` (requests it filed or that name it) and `GET /api/v1/requests/{id}`.

To turn it off, remove the `delegates` entry and restart Warden. Principals already enrolled keep their
grants until revoked.

## Postgres

Warden keeps two kinds of data apart:

- **The default store is a small local SQLite file.** It holds the identity module's owner, sessions and
  API keys. The identity module creates its tables itself at start, so this store must allow DDL.
- **The named store `data` holds Warden's own tables** when it is configured: principals, grants,
  families, requests and audit. In production it is Postgres. Its runtime login has no DDL rights, and
  the schema is applied by a deploy step that uses the migration login.

With no `data` store configured, everything stays in the default store. That is the development
setup.

```yaml
database:
  sqlite: { path: warden.db }                  # default store: identity
  stores:
    data:
      driver: postgres                         # required: true and schema_mode: verify are the defaults
      postgres:
        dsn_file: ~/.config/warden/pg-runtime.dsn          # 0600; runtime login (DML only)
        migrate_dsn_file: ~/.config/warden/pg-migrate.dsn  # 0600; migration login, read only by `db migrate`
```

Deploy order:

0. **First install only.** fleet-install rolls back when the health check fails, and a new service is not
   up yet (no owner, schema not migrated). Point the symlink at the new release by hand for the first
   install, then use fleet-install for later ones.
1. Run `warden db migrate --store data` with the migration login. It must become the schema owner, so set
   the role at connection start: add `options=-c role=<owner>` to the migration DSN.
2. Start Warden. It verifies the schema and refuses to start while the schema is behind.

The runtime login needs `USAGE` on the schema, plus `SELECT`, `INSERT`, `UPDATE` and `DELETE` on the
tables and `USAGE` and `SELECT` on the sequences that the owner creates. Grant them as default privileges
for the owner role.

The connection strings are secrets: compose them file to file from the provisioned password files, and
never put them in config or on a command line. Put the schema in the DSN (`search_path=<schema>`). Use
`sslmode=verify-full` with the server's certificate name and `sslrootcert`, not a bare `require`.

Back up the default store, `warden.db` (identity), and the `issuer/` key directory together, in addition
to the Postgres database.

## Vault (milestone 2): provider keys for services

Warden stores a service's third-party keys sealed, and the service fetches them at start with its own
parent credential. No person, keyring or desktop session is involved.

**Storage.** `vault_secrets` (Warden's data store, Postgres in production) keeps every version of every
secret as envelope ciphertext: the value under a fresh AES-256-GCM data key, the data key wrapped by the
key-encryption key (KEK), both bound by AAD to the reference and version. `vault_readers` lists who may read
what. No column holds a value. The KEK is a 0600 file outside the database (`warden.vault.kek_file`), so a
database dump alone opens nothing. Keep an escrow copy of the KEK with the owner: losing it loses every
stored value (the services' keys can be re-put from their providers).

```yaml
warden:
  vault:
    kek_file: ~/.config/warden/vault.kek      # 0600; `warden secret kek-generate --out FILE`
    old_kek_files: []                         # earlier KEKs after a rotation (records sealed under them still open)
```

Without `kek_file` the vault is off: its routes answer 503 and everything else works. A KEK that fails to
load is logged and leaves the vault off; it never stops the issuer.

**References and names.** `warden://<scope>/<name>`, lowercase. A fetch delivers each secret as an
environment variable: the name upper-cased, `-` and `.` as `_` (`warden://design-suite/openai_api_key` →
`OPENAI_API_KEY`). The scope is usually the service's id.

**Vault operator.** Managing the vault needs `warden.vault.write`: put, rotate, delete, allow, disallow and
list readers, nothing else. It never reads a value it was not allowed, cannot allow itself and is not
`warden.admin`. Asking for it is critical tier (authority over Warden), so the owner approves it on a
Gatecrasher card; the owner's own key also covers it, but agents use the operator principal:

```sh
warden enroll --sub app:warden-vault-operator --kind app --audience warden --scope warden.read,warden.vault.write \
  --out ~/.config/warden/vault-operator.parent --wait 72h      # anonymous: raises the owner's card
```

The managing commands below mint with `warden.read warden.vault.write` from `--credential`. Values come
from a 0600 file or stdin, never an argument, and are never printed:

```sh
warden secret put warden://design-suite/openai_api_key --from-file VALUE_FILE   # or: ... < VALUE_FILE
warden secret import-env --scope design-suite --from-file ~/.config/design-suite/secrets.env   # every KEY=value
warden secret allow 'warden://design-suite/*' --principal service:design-suite                 # or one reference
warden secret list [--scope design-suite]      # names, versions, KEK id, times
warden secret readers [--principal service:design-suite]
warden secret disallow 'warden://design-suite/*' --principal service:design-suite
warden secret delete warden://design-suite/openai_api_key                       # every version
```

A second `put` of the same reference is a rotation: a new version, which every later fetch gets. Only the
owner and the vault operator put, rotate, delete and allow. Nobody reads without an allow entry, the owner
and the operator included.

**A service's identity.** Enroll the service once and keep its parent credential in a 0600 file only it
uses (the Minter rotates it on every start):

```sh
warden enroll --token-file owner.key --sub service:design-suite --kind app --out ~/.config/warden/services/design-suite.parent
```

**Starting a supervised service with its keys.** Wrap the resource's command:

```sh
warden secret exec --url http://127.0.0.1:18212 --credential ~/.config/warden/services/design-suite.parent \
  --scope design-suite --require OPENAI_API_KEY -- <the service's command and arguments>
```

`exec` mints a token, fetches the secrets the principal may read, and replaces itself with the command,
the secrets in its environment (they replace inherited variables of the same name). Nothing is written to
disk. `warden secret env --out FILE` writes a 0600 env file instead, for a program that only reads files.

**When Warden is down at service start.** `exec` retries an unreachable or unavailable Warden with backoff
for `--retry-for` (default 2 minutes), then exits non-zero; the supervisor restarts it. It never starts
the command with an empty or partial set: no readable secret, or a `--require` name missing, is an error.
A refusal (401/403/404) is not retried. Use the loopback URL on Warden's own host: a refused connection is a
definite "never sent" for the parent credential, whereas a reverse proxy's 502 during a Warden restart
leaves the parent's rotation uncertain, and the Minter then stops that file until it is recovered
("Recovering a rotation with an unknown outcome").

**Audit.** `vault.put`, `vault.rotate`, `vault.delete`, `vault.allow`, `vault.disallow`, `vault.read`,
`vault.read.denied` and `vault.read.failed`, each with the actor, the reference (subject) and the version
or principal. No value is ever in a row: `GET /api/v1/audit?subject=warden://design-suite/openai_api_key`.

**KEK rotation.** Generate a new KEK, set it as `kek_file` and move the old one to `old_kek_files`, restart.
New versions are sealed under the new KEK; old records open under the old one until rotated.

**Rollback.** The 00003 migration only adds `vault_secrets` and `vault_readers`. To run an older binary,
first remove them with the migration login (the older binary's schema verify is exact):
`DROP TABLE vault_readers; DROP TABLE vault_secrets; DELETE FROM goose_db_version_data WHERE version_id = 3;` (the data store's version table).
Services started with `warden secret exec` need their 0600 env files back before that.

API: `POST /api/v1/vault/fetch` and `GET /api/v1/vault/secrets` need `warden.read` (every principal's base
scope; the service checks the allow list). `POST /api/v1/vault/secrets`, `/vault/secrets/delete`,
`GET|POST /api/v1/vault/readers` and `/vault/readers/delete` need `warden.vault.write`. MCP has no vault tool: a
value never goes through a model transcript.

## Defining an audience for a resource server

An audience is a resource server's app id; its scopes are `<audience>.<verb>`. Warden needs no registration
for either: the rules file decides who gets which grant at which tier, and the resource server trusts
Warden through `auth.issuer`, `auth.jwks_url`, `auth.denylist_url` and its own audience. Give spend-bearing
calls their own verb (for example `<audience>.generate`), separate from `.read` and `.write`, so a grant
or a later budget can single them out. The owner grants seats directly (owner-direct, decided at once):

```sh
warden request --token-file owner.key --principal agent:<seat> --audience <audience> --scope <audience>.read,<audience>.generate
```

## Launched actors: `warden actor hold`

A launcher (Seat Host) runs one `warden actor hold` per launched session, outside the model
([design](actor-access-renewal.md)). The launcher is an enrolled **agent** with its own parent credential.

```sh
warden actor hold --url https://warden.example --credential LAUNCHER.parent \
  --sub session:<id> --parent agent:<launcher> --state-dir DIR --token-out DIR/ops.token --status-file DIR/status.json
```

- First run enrolls `session:<id>` under the launcher with audience `ops`, scopes `ops.read ops.write`
  (`--audience`, `--scope`) for `--grant-ttl` (default 24h). The default rules make this ground tier: the
  launcher is the session's parent (`enroll-own-session`). A custom `policy_file` must keep that rule or an
  equivalent, or the enrollment waits for an approver and the holder fails after two minutes.
- The session's parent credential lives in `--state-dir/session.parent` (0700 directory) and rotates on
  every mint under the usual lock and retry contract. The model gets only `--token-out`, a short access
  token (15 minutes), replaced atomically before expiry.
- `--status-file` holds `{sub, family, jti, first_jti, expires_at, seq, state}`: identifiers only. Record
  `first_jti` as the Registry correlation's `token_jti`.
- SIGTERM or SIGINT stops renewal and removes the token file; the session keeps its credentials, so a launcher
  that restarts can start the holder again. `--revoke-on-stop` also revokes. A closed session is ended with
  `warden actor revoke --sub session:<id> --state-dir DIR --status-file FILE`, which uses only the session's
  own parent: it revokes the family (every outstanding token is denied by `sid` on the deny-list; Ops honours
  that within its refresh window). A sibling session has its own family and is unaffected. `--once` issues
  one token and exits.
