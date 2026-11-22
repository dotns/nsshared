# Snapshot refresh hint contract

- **status**: completed
- **createdAt**: 2026-11-22 19:50
- **approvedAt**: 2026-11-22 19:50
- **relatedTask**: 20261122-1950-snapshot-refresh-hint

## Context

NSD holds the publication stream response until every selected producer has
captured for the new subscriber. Directory, consumer Subnet and Exit readiness
own Snapshot-channel content, so their committed bytes cannot be sent on the
stream. Without a hint, a commit after the first poll waits for the next
periodic poll.

## Proposal

Add an opt-in `snapshot_refresh_v1` subscription capability and a signed
`config.snapshot.refresh` hint carried in the SSE event
`config-snapshot-refresh.v1`. The payload binds the active boot and attempt,
one requested scope, the SHA-256 of the current signed source binding and a
positive per-connection sequence. The hint only asks for the existing signed
`config.snapshot` poll and carries no publication data.

## Risks

A hint must never establish authority or cross a subscription attempt. The
validator authenticates the carrier through the existing response domain, pins,
clock and replay facts, then checks issuer, recipient, attempt, scope and source
binding digest. Stale sequences are typed so consumers can drop them.

## Scope

Shared codec, validator, producer framing helper, independent vectors, tests,
specification text and a 0.21.0 package version. NSD and ns adopt it separately.

## Alternatives

Sending Snapshot-owned bytes on the stream would break channel ownership.
Shortening the periodic poll costs every subscriber continuous load.

## Verification

The new tests failed to compile before the module existed and pass with the
implementation. Full `just qa` passed with 710 workspace tests, 83 script
tests, doctests, and the vector, API and supply-chain checks.
