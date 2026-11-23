# 20261123-1518-order-long-lease-admission Order long Service lease admission

- **status**: completed
- **createdAt**: 2026-11-23 15:18
- **approvedAt**: 2026-11-23 15:18
- **relatedTask**: 20261123-1518-order-long-lease-admission

## Context

A bind ID stays constant during a live bind. Unsequenced authentication could
overwrite a later capability withdrawal even if both exchanges verify.

## Proposal

Only the signed v2 declaration changes long admission. Compare the current
bind and the last committed declaration before advancing admission. Preserve
evidence across same-custody live binds and allocate it once on v2 adoption.

## Risks

Preserve the existing authentication behavior for unrelated capabilities and
distinguish an exact declaration retry from a new accepted snapshot.

## Scope

The shared contract, ordering check, signed vectors and regression gate.

## Annotations

The review follow-up selected a single sequenced admission carrier.
