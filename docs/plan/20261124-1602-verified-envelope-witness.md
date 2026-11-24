# 20261124-1602-verified-envelope-witness Decode control requests from a verified envelope

- **status**: completed
- **createdAt**: 2026-11-24 16:02
- **approvedAt**: 2026-11-24 16:02
- **relatedTask**: 20261124-1602-verified-envelope-witness

## Context

Ingress verifies the shared carrier before authority selection. The Service pending request repeats verification and its ordinary message validator repeats it once more. Publication Snapshot request decoding also verifies again after ingress.

## Proposal

Return a witness that immutably borrows the authenticated envelope. Add witness-based constructors for pending Service and Publication Snapshot requests. Keep one shared ordinary Service payload validator. Expose a clock-only freshness check for callers that await routing before local dispatch.

## Risks

A decoder must enforce its own direction, operation and exact recipient because ingress can authenticate multiple operations. Keep legacy refusal ordering, payload and correlation checks. Replay tracking and authorization remain with the caller.

## Scope

The shared envelope and two request decoders, regression tests and tracking records.

## Alternatives

The existing verifying constructors serve callers with a raw envelope. The witness entry points serve callers that authenticate the same carrier at ingress.

## Annotations

The witness carries the exact borrow. Each typed decoder binds its own request context to the authenticated fields.
