# ADR: Bounded future issue time for signed publications

Status : Accepted
Date   : 2026-11-30
Sunset : none

## Context

Publication validity was `issued_seconds <= now_seconds < expires_seconds` with
no skew. NSD signs each subscriber's publications with its current time when a
session starts, so a consumer whose clock trails NSD by even one second refused
the fresh events. Source-bound snapshots report such a refusal as `Field`, and
the consumer repeatedly dropped and re-established its Account membership.
Phones and emulators commonly run 0.5 to 2 seconds behind.

## Decision

- Accept `issued_seconds <= now_seconds + PUBLICATION_CLOCK_SKEW_SECONDS`
  (60 seconds, inclusive, saturating), the same allowance as the control
  envelope (`CONTROL_CLOCK_SKEW_SECONDS`).
- Keep expiry exact and exclusive: `now_seconds >= expires_seconds` is refused,
  and nothing is renewed locally.

## Consequences

- An event can take effect up to 60 seconds before its signed issue time on a
  slow clock. Versions, not times, order publications, so no older authority is
  revived.
- Consumers with their own copies of the issue-time check must apply the same
  bound.
