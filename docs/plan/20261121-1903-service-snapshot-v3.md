# Service snapshot v3 contract

- **status**: completed
- **createdAt**: 2026-11-21 19:03
- **approvedAt**: 2026-11-21 19:03
- **relatedTask**: 20261121-1903-service-snapshot-v3

## Context

The v2 consumer route and lease result identify the Service and listener but
carry no publisher runtime. Publisher snapshots also carry inbound policy
grants for their own listeners with consumer identities other than the target.

## Proposal

Require snapshot schema 3 and the Service-session capability. Put readiness and
publisher incarnation on each consumer route, and bind successful consumer
leases to the same incarnation. Validate exact signed shapes and complete
resource, route and grant relationships.

## Risks

Session admission and snapshot store migration must accompany the protocol
cutover. A failed lease reply and a waiting route authorize zero forwarding.

## Scope

Shared codecs, protocol documentation, independent vectors, regression tests
and minor release preparation.

## Alternatives

The approved cutover uses a single live snapshot format. Old stored snapshots
serve as migration input; new revisions come from current authority.

## Annotations

Approved for implementation. Consumer fencing starts at authenticated observation.

## Verification

The original codec accepted an unbound consumer success and refused the v3
waiting route and signed acquire refusal. The targeted Service suite passes
with strict shape, scope, protocol, transition and vector coverage.
