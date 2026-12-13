# Mint retries: the wire contract

A client that rotates a parent credential and loses the answer (a proxy 502 while Warden restarts, a cut
connection, a crash before saving the successor) does not know whether the parent is spent. Presenting it
again would be a replay, and a replay revokes the family. Before this contract the client stopped and
waited for an operator. Now the client sends a random **mint id** with each rotation and, when the outcome
is unknown, retries the same rotation with the same parent and the same mint id. Warden recognizes the
retry and answers it without revoking anything.

This file is the contract a client implementation follows. The Go client (`client.Minter`) is the
reference. Surface's `core/internal/wardentoken` can adopt it as written.

## Request

`POST /v1/token`, `grant_type=refresh_token`, form-encoded or JSON, with one new optional field:

| Field | Value |
|---|---|
| `mint_id` | 22 to 128 characters of `A-Z a-z 0-9 - _`, with at least 128 bits of randomness. The Go client sends `wdn_m_` followed by 43 base64url characters (256 bits). The prefix is a convention (scanners and redaction recognize it). Warden does not require it. |

- Generate a **fresh** mint id for each new rotation, meaning each time you are about to present a parent
  you know is unspent. Reuse it **only** to retry that same rotation (same parent).
- Keep it beside the parent, at the parent's trust level: in the in-flight marker (0600), until the
  outcome is certain. Never log it and never put it in an error.
- Omitting `mint_id` is allowed. That refresh behaves exactly as before, and it cannot be retried.
- A malformed `mint_id` is refused with `400 invalid_request` before anything is read or written. The
  parent is not spent.

## What Warden does

Warden stores `sha256("warden-mint-id\0" + mint_id)` with the rotation, never the id itself. It also
records the successor that rotation issued and the jti of the access token it minted. Presenting a parent:

| Parent | Request | Answer |
|---|---|---|
| active | any (with or without `mint_id`) | Rotates as always: `200` with a token and the next parent. The mint id's hash is recorded. |
| spent by a rotation with this `mint_id`, within the window, and that rotation's successor never used | same `mint_id` | **Idempotent retry**: `200` with a new token and a **fresh** successor. The unused successor becomes spent (presenting it later is a replay). The access token in the lost answer is denied. The family stays live. Audited as `family.mint_retry`. |
| spent, and its successor was used | same `mint_id` | `400 invalid_grant`. The family is revoked (`reuse detected: mint retry after the successor was used`). |
| spent | no `mint_id`, or another one | `400 invalid_grant`. The family is revoked (`reuse detected`), unchanged from before. |
| spent, more than the window ago | same `mint_id` | `400 invalid_grant`. The family is revoked (`reuse detected: mint retry after the retry window`). |
| a successor that a retry superseded | anything | `400 invalid_grant`. The family is revoked (`reuse detected: a superseded successor was presented`). |
| family revoked, parent expired, principal disabled | anything | `400 invalid_grant`, as before. |

A retry whose mint Warden refuses (`invalid_scope`: no live grant for the audience asked) changes nothing,
as on a first attempt. A later retry for a covered audience still recovers. A retry may ask for a
different audience or scopes than the lost attempt did; the parent could mint those anyway.

**The window** is measured from the original rotation, and retries do not extend it. The default is 72
hours, set by `warden.mint_retry_window` (`72h`, `90m`, … up to `720h`; `off` or `0` turns retries off).
72 hours covers the 2026-12-12 outage (about 15 hours stuck) several times over, and a client that is itself
down over a weekend. Past the window the outcome is what it was before this contract: the family is
revoked and the parent must be replaced.

## Discovery

`GET /.well-known/oauth-authorization-server` carries `mint_retry_window_seconds`:

- `> 0`: this Warden answers retries, for that long after a rotation.
- `0`: retries are turned off.
- absent: this Warden predates mint ids.

**A client must check it before every retry.** It is free (open endpoint, no credential), and it proves
Warden is up before the parent is sent. Retrying against a Warden that does not advertise a window is a
plain replay, and a replay revokes the family. With a window, a client that only sends the retry after
this check never revokes a family because of an outage.

## The in-flight marker

`<parent file>.inflight`, JSON, written durably (temp file, fsync, rename, directory fsync), mode 0600:

```json
{"version":1,"state":"inflight","started_at":"2026-12-12T06:33:07Z","audience":"warden",
 "parent_fingerprint":"sha256:0123456789abcdef","pid":4242,
 "mint_id":"wdn_m_…","attempts":2,"last_attempt_at":"2026-12-12T06:33:12Z"}
```

`mint_id`, `attempts` and `last_attempt_at` are new and optional, and `version` stays 1. A reader from
before mint ids ignores them and keeps blocking, which is safe. A marker without `mint_id` (written before
this contract) is never retried.

## Client algorithm

Under the parent file's exclusive lock (`<parent file>.lock`, flock). Wait for the lock interruptibly,
and give up without writing anything when the caller's context ends or the process is signalled:

1. Read the parent and the marker.
   - No marker: generate a mint id. Write the marker (`inflight`, the mint id, `attempts` 1,
     `last_attempt_at` now). Send.
   - A marker in this format naming **another** parent: it is stale (the file was replaced). Remove it and
     continue as if there were none.
   - `state` `dead`: fail. Send nothing.
   - `inflight` naming this parent, with a valid `mint_id`: **retry**.
     1. If now < `last_attempt_at` + delay(`attempts`), fail at once and send nothing. The delay is 5s,
        doubling per attempt, capped at 5 minutes.
     2. GET discovery. If that fails, or `mint_retry_window_seconds` is not > 0, add 1 to `attempts`, set
        `last_attempt_at`, rewrite the marker, and fail. Send nothing.
     3. Add 1 to `attempts`, set `last_attempt_at`, rewrite the marker, and send with the **same** mint id.
   - Anything else (no `mint_id`, another tool's format): fail and send nothing. An operator recovers it.
2. Classify the answer:
   - `200` with a `refresh_token`: save the successor durably, then remove the marker.
   - `400 invalid_grant`: rewrite the marker as `state` `dead`.
   - Another definite refusal (a 4xx with Warden's OAuth body, a refused redirect, a request that provably
     never left): on a **first** attempt, remove the marker (the parent is unspent). On a **retry**, keep
     it: the first attempt's outcome is still unknown.
   - Anything else (5xx, transport error after sending, a cut 200, a failed save): keep the marker.

## Why a stolen parent gains nothing

- **A thief holding a spent parent but not the mint id** can only present it with no mint id or with a
  guess. Either way the result is reuse, and the family is revoked, exactly as before. The id has at least
  128 random bits and Warden keeps only a hash of it, so a database read does not reveal it.
- **A thief holding the parent and the mint id** (it read the marker beside the parent) is at the parent
  file's trust level. It could have copied the parent before it was spent. Within the window it can get a
  successor, but only while the real one is unused. Once the legitimate holder presents its own successor,
  that successor has been superseded, so the presentation is a replay and the family is revoked. That is
  the same detection a stolen live parent triggers today. If the legitimate holder used its successor
  first, the thief's retry is the replay.
- **The lost answer** may have been seen by someone on the path. Its successor becomes spent (presenting
  it revokes the family) and its access token is denied.
- **Past the window** a retry is reuse. Warden never revives an old rotation.

## Rollout

1. Deploy Warden first (migration 00004 is additive). Old clients keep working unchanged.
2. Then update clients. A new client against an old Warden sees no `mint_retry_window_seconds` and never
   retries, which is the old behavior.
