# Early Service replay capability

- **status**: completed
- **createdAt**: 2026-12-03 02:12
- **approvedAt**: 2026-12-03 02:12
- **relatedTask**: 20261203-0212-service-replay-early-capability

## Context

The signed subscription already carries capabilities with canonical ordering.
Snapshot refresh hints establish the opt-in convention. Service control has
its own event authentication and application rules.

## Proposal

Export the new capability from the publication module. Specify early replay
and first-poll behavior, add a subscription vector and a test for the public
constant, and record the change in the changelog.

## Risks

Subscribers must tolerate either order and preserve the per-attempt Snapshot
barrier for publication events. A timeout or 503 requires re-polling the same
attempt while its stream is open. A failed capture must end the stream and
preserve its refusal status on every poll, including re-polls.

## Scope

The shared contract, subscription fixture and regression coverage.

## Annotations

The owner approved early Service replay before publication capture on December 3.
