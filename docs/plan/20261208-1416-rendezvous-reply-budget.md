# Rendezvous reply budget admission

- **status**: completed
- **createdAt**: 2026-12-08 14:16
- **approvedAt**: 2026-12-08 14:16
- **relatedTask**: 20261208-1416-rendezvous-reply-budget

## Context

The shared mailbox currently uses a raw queue byte ceiling that can admit
unacknowledged messages whose compact JSON reply exceeds the transport limit.
The mock broker adds its own trial-encoding checks.

## Proposal

Use the approved precommit rule for open, join and send. Derive fixed JSON
overhead from the response encoder and account for the exact variable-length
fields. Use the shared rule with the mock broker's configured reply budget.
Verify the invariant with real encodings across legal traces and boundaries.

## Risks

A refused operation must preserve sequence numbers, activity, indexes and
wake-ups. Closing and acknowledgment must preserve the reply-size invariant.

## Scope

The rendezvous contract, shared mailbox state machine and mock broker.

## Alternatives

The approved rule sizes complete replies at admission.
