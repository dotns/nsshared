# Carried Service successor head

- **status**: completed
- **createdAt**: 2026-11-22 12:55
- **approvedAt**: 2026-11-22 12:20
- **relatedTask**: 20261122-1255-service-successor-head

## Context

A publisher restart leaves a consumer holding a lease for the old runtime.
NSD answers its next acquire with the signed `publisher-not-ready` refusal for
the Ready predecessor proof, and the consumer closes the lease. The waiting
successor head travels separately on the subscription stream and can arrive
later. In that gap the consumer has neither a lease nor a waiting route, so it
refuses new openings instead of holding them.

## Proposal

Let the refusal carry the consumer's complete successor head. The Error body
becomes `{code: "publisher-not-ready", successor}` with the exact
`snapshot.push` body. The reply envelope signature covers it. It is
negotiated by the runtime capability `service_successor_head.v1`. The
carrier correlates the head with the refused acquire: same subject, NSD and
Network scope, a revision newer than the acquire proof, and a waiting route
for the requested Service. A helper derives the push the stream would deliver
on the acquire's session and checks it against the stream binding. Consumers
apply the refusal and the head in one transition.

## Risks

The body is a new Rust enum variant and needs a minor release. Old decoders
refuse the new field, so NSD must honour the capability. A head that breaks
correlation fails the whole reply rather than degrading to a bare refusal.

## Scope

Shared codec, carrier validation, specification, independent Python vectors,
property and regression tests, and 0.22.0 release preparation. NSD production
and ns adoption follow in their repositories.

## Alternatives

A nested signed stream envelope would add a second nonce, clock and replay
record for no additional authority. A new message kind would split one signed
outcome into two. Treating the bare refusal as waiting would admit openings
without a verified head.

## Annotations

Owner approved the ordered handoff on 2026-11-22: contract first, then NSD,
then ns; planning tags the release after review.

## Verification

The independent vectors were added first and refused by the 0.20.0 decoder
(`UnsupportedField`). The implementation accepts them, keeps every existing
vector and refuses each correlation, scope, digest and shape mutation.
