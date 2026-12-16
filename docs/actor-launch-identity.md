# Actor credentials for a launch

**Proposed design for review.** This note changes no grants, tokens, endpoints or deployment settings.

See [subscription launches and actor access](actor-access-renewal.md) for the updated
launch, direct authentication, renewal and closure requirements.

A recipe describes what a worker can do. An actor is one invocation of that recipe for a job.
Running the same recipe twice creates two independent sessions. Ending either session must
leave the other one working. A lead role, display name or workstream ID confers no authority.

## Two ways to start

**Independent caller.** Any authenticated app or agent can call Registry directly to ensure a
workstream and register a correlation. Registry issues both IDs. A caller supplies its own stable
session and run references and retries with the same idempotency key. Registry derives attribution
from the authenticated principal. It must accept these operations without a dispatcher, launcher,
task, Ops call or managed session. Within the same Registry identity domain, the same project and
logical key resolve to the same canonical workstream across clients. Separate authority namespaces
remain isolated. Anonymous calls fail. Registration grants no publication, editing or administrative
rights. This requires a Registry change wherever an application binding is mandatory.

**Managed launch.** Ops coordinates subscription launches. The enrolled agent
uses its own authenticated Registry identity to ensure the workstream, then registers the launch
correlation with the run and session references. It reuses any existing IDs. If Registry is unavailable,
retry the request without inventing IDs or releasing an untracked managed launch. An application
can consume those IDs without acquiring the launching client's credentials.

## From a recipe to a grant

The proposed input to Warden is a verified recipe revision, the applicable published policy
references and revisions, the job's resource bounds and the authenticated parent agent. A recipe
is separate from the existing Warden authority seat that can approve certain app connections.
A recipe cannot grant itself that power.

1. Resolve the policy records in Registry. The policy engine checks the requested action,
   resources, conditions and standing approvals. Pin the revisions and decision evidence.
   Reject an unverified recipe, a conflicting rule or a request outside these bounds.
2. Start with a broad baseline of ordinary scopes plus role-specific scopes from the recipe.
   For each audience, intersect that set with the requested scopes, applicable policy and
   approved grant ceiling. Require the full requested set to fit. Pass an explicit nonempty
   list to Warden. An omitted scope list can select everything on the matching grant today.
   Enforce resource restrictions at the service even when two resources share a scope.
3. Use the agent's own session enrollment path. Warden already requires an enrolled agent
   parent for a session. The proposed addition is to materialize time-limited session grants
   from valid recipe and policy decisions. Store the source revisions with each grant.
   Preapproved actions inside the fixed floors need no new human step or grant request by
   the actor. A policy record cannot lower a [fixed floor](../internal/policy/policy.go).
4. The proposed Ops policy check returns the decision, reason, policy revision, applicable
   runbook and missing scope or gate. Verify the token and recheck policy at the action.
   A prior check is advisory. Apply recovery safeguards to destructive or irreversible changes
   and obtain a budget decision before excess spend. For elevated and critical credential
   requests that require a new approval, verify a signed
   [Gatecrasher decision](gatecrasher-contract.md) before proceeding.

For example, an approved job can read a report and has no export permission. The actor gets
a read token for the reporting service. An export request fails even if a different invocation
of the same recipe has export rights. The read grant remains usable.

## Issue and trace

Allocate one session principal and one credential family per launch. A delegated job gets a
distinct family and a child correlation. Record the link to its parent and evaluate the child
independently within the delegator's authority. Keep rotating parents in a trusted credential
manager outside the worker, serialize refreshes and follow the [mint retry contract](mint-retry-contract.md).

Mint one access token per audience when needed. Use short lifetimes with transparent renewal
or the reviewed lease-bound fallback. Cap lifetime at the earliest of Warden's configured
session limit (15 minutes by default), grant expiry, family expiry, policy expiry
and launch lease expiry. Renew only while the session is active and the current policy still
allows the action. Restrict minting, refresh and exchange to the same bounds. On a lost
response, recover the original launch binding before issuing another family.

Before releasing the worker, bind the first access token's opaque `jti` to the correlation's
`token_jti` through a conditional update. Verify the link on retry. A conflict or partial
failure stops release and revokes any unbound family. Keep the first identifier stable.
Append a separate issuance event for every additional audience, retry replacement, refresh
and exchange. Record the following in restricted audit storage.

| Event | Evidence |
| --- | --- |
| Launch and issuance | Workstream, correlation, actor subject, parent reference, family ID, grant ID, token ID, audience, scopes, expiry and decision revisions |
| Action | Correlation, verified token ID, operation, resource reference, gate decision, outcome and timestamp |
| Closure | Correlation, family ID, termination reason, revocation receipt and any unresolved cleanup |

A verifier joins the presented token's verified issuer and token ID to the issuance event.
Treat caller-provided correlation fields as descriptive only. Never log bearer values, parents,
secret inputs or full tool payloads.

## End the session

On exit, cancellation, lease expiry or replacement, mark the session closed and stop issuing
and refreshing tokens. Revoke the family and retire the session grants. A failed cleanup
remains pending for an idempotent reaper. Parent termination also closes dependent children.
The reaper needs a narrowly scoped way to close the recorded launch. Today's family revocation
is restricted to the principal itself or an administrator. Do not give a launcher admin access.

[Family revocation](../internal/service/tokens.go) already denies outstanding tokens by `sid`.
Pure reads use cached verification and may continue until invalidation or token expiry. Check
live session state before writes and other effects, including deferred execution. Never commit
an effect when session state cannot be verified. Cancel active streams and queued work on closure.

## Migrate one audience at a time

1. Inventory every protected route, including writes, streams and background jobs. Record
   the verifier, issuer, audience, scopes, revocation behavior and a test result. Track static
   seat tokens, gateway-only identity, API keys and unverified services as migration gaps.
2. Map legacy identities and grants to reviewed recipes and policies. Compare decisions in
   shadow, including denials. Never copy a long-lived grant into a new recipe by default.
3. Pilot Ops first and Artifacts second. Validate issuer, signature, audience, expiry, scopes
   and revocation behavior by operation. Exercise a direct independent caller separately.
   Keep legacy traffic identifiable during migration. Never retry a rejected managed token
   with a broader legacy credential.
4. After parity and closure tests pass, drain legacy sessions and revoke superseded grants.
   On regression pause new launches, close affected families and restore the last verified
   configuration for still-authorized callers. Revoked credentials stay revoked.

**Acceptance tests for rollout.** Repeat direct registration from an app and an agent with all
orchestration clients absent. Verify canonical reuse within a domain, isolation between domains,
conflict detection and anonymous rejection. Launch two actors from the same recipe, trace an
allowed action through a token rotation, and reject a wrong audience, a widened scope and a
withdrawn policy. Kill one worker during a verifier refresh delay. Its renewal and queued
effects must stop on closure. Verify the bounded read window while its sibling still succeeds.
Confirm every action joins to one correlation and the audit contains no credential material.
