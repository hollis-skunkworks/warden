# Subscription launches and actor access

**Design proposal.** This updates the [launch identity proposal](actor-launch-identity.md).
It changes no live credentials, approval rules, token lifetimes or launch controls.

## Who can request a launch

Any authenticated actor can ask Ops to launch a job. The request needs no owner step.
Ops checks the published launch policy, available subscription capacity, token budget and
model recommendations. Start with subscriptions only. If no eligible slot is available,
queue the request or return a capacity decision. Do not silently switch to paid inference.
Pilot Nanite and API-based agents separately after the subscription path works.

Record the verified requester, job reference, decision and launcher separately on the
Registry correlation. One Ops service identity can launch and close only its own launches.
Check ownership against the recorded launch, even when two jobs share a recipe. This
identity has no power to approve grants, operate as the requester or close unrelated jobs.
Ops can use Tether on Fleet hosts directly without the Torque scheduler. Registry remains
independently accessible to authenticated applications and agents.

## How an actor calls Ops

Ops arranges Warden issuance for the session. Ops verifies the presented Warden token
directly, including its signature, issuer, Ops audience, time bounds, scopes and revocation
state. The lead uses its own token just like any other actor. A forwarded identity header
cannot establish the caller. No shared operator credential or gateway is required.

Start with broad ordinary verbs for every actor, including discovery, work updates, status
and launch requests. Add role-specific scopes from the verified recipe. The effective grant
must still fit the applicable policy and resource bounds. Use `ops_policy_check` with the
current `policy/1` records and token scopes to recognize standing approvals without asking
again. Record why a narrower scope is needed before tightening the baseline.

Ordinary work proceeds after authorization. Reserve additional action gates for destructive
or irreversible changes and spending beyond token budgets. For changes, prepare the relevant
backup, deployment procedure and recovery path. For excess spend, present the estimate and
obtain the budget decision before committing funds. Continue once the safeguards and authority
are in place. Runbooks and hints guide behavior. They cannot authorize or veto an operation.
Existing credential issuance floors and privacy and repository rules remain in force.

## Keep credentials outside the model

Ops, a multiplexer or a harness shim holds each session's rotating parent and access tokens.
Heartbeats extend the session lease across long jobs. A heartbeat never changes the expiry
of an already signed token. The holder renews before expiry while the lease remains live,
serializes rotations and follows the [mint retry contract](mint-retry-contract.md).

Prefer short tokens when renewal is transparent. If automatic refresh is unavailable at
rollout, provision a longer access lifetime bounded by the lease and approved credential
limits. Arrange replacement before the original lease boundary when extending the session.
Changing an issuer limit requires separate review. Never hand the actor a parent credential
or ask the model to refresh. On a temporary renewal failure, hold affected operations and
recover in the holder. Reconcile uncertain writes by operation ID before retrying.

Keep the first opaque token ID in the correlation's `token_jti`. Append an issuance event
for each rotation linked to the same session, job, requester and correlation. Keep token
values out of prompts, logs, tracker data and tool results.

## What closure guarantees

Classify operations by their effects, including work hidden behind a read-shaped request.

| Operation | Verification |
| --- | --- |
| Pure read | Use cached token verification and revocation data. Check expiry on each use. A closed session can still read until cache invalidation or token expiry, whichever comes first. |
| Write, launch, charge or other effect | Require current session state before committing the effect. If state is unavailable, defer the operation. A valid cached token alone is insufficient. |
| Queued or streaming work | Recheck at execution and before subsequent effects. Revalidate pure reads as above. Prior admission cannot authorize later effects. |

On closure stop renewal, revoke the family, invalidate caches and cancel outstanding work.
An expired lease also prevents renewal and new effects. A longer token can increase the
remaining read window. Measure that window during the pilot.

## Rollout checks

1. Pilot Ops without gateway forwarding or shared operator credentials. Launch two actors
   from one recipe. Verify ordinary work without a new grant request, reject a wrong audience
   and refuse a launcher attempting to close another launcher's job.
2. Run one actor across token rotation and lease extension without model-visible expiry.
   Repeat using the longer lifetime fallback. Trace the original and replacement token IDs
   to the same requester, job, session and correlation.
3. Delay cache invalidation and close one session. Verify that refresh, writes, launches and
   queued effects stop while its sibling continues. Exercise the remaining read window and
   its cutoff. Simulate unavailable session state during a write and verify no effect.
4. Migrate Artifacts second. Test reads, publishing, streams and background jobs independently.
   Retire each static seat token only after its clients pass the route checks. Repeat the
   inventory and verification for each remaining service.
