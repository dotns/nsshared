# 20261206-1653-relay-liveness-kinds Define authenticated relay liveness kinds

- **status**: completed
- **createdAt**: 2026-12-06 16:53
- **approvedAt**: 2026-12-06 16:53
- **relatedTask**: 20261206-1653-relay-liveness-kinds

## Context

The NSR2 codec recognizes types 1 through 8. The existing session MAC
transcript already authenticates the header slots and unsigned body. The
legacy unknown-kind fixture for type 9 records pre-extension behavior.

## Proposal

Use type 9 for terminal UDP drain, type 10 for the DATA probe, and type 11
for the DATA echo. Add independent capability tokens and reuse the existing
control and reply MAC contexts. Require canonical fields, matching sequence
and incarnation, and a mode-specific positive result. Document the carrier
binding, refusal rules and participant accounting exemption.

## Risks

Downstream exhaustive Rust matches need the new variants. Runtime
negotiation and binding checks belong to the relay and client implementations.
Keep the original fixture bytes and test unknown kinds above the new range.

## Scope

Shared codec, session MACs, wire specification and vectors. Verify against
the base and run the workspace quality gate. Release as a minor version.

## Alternatives

The accepted design uses dedicated wire kinds to preserve type-6 metering.

## Annotations

The wire design and implementation scope were approved before dispatch.
