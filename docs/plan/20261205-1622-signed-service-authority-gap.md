# 20261205-1622-signed-service-authority-gap Signal a temporary Service authority gap

- **status**: completed
- **createdAt**: 2026-12-05 16:22
- **approvedAt**: 2026-12-05 16:22
- **relatedTask**: 20261205-1622-signed-service-authority-gap

## Context

The signed information tuple has fixed arity and already accepts unknown
capability tokens. An empty long-lease and v2 bind advertisement can describe
either a temporary authority gap or a definitive capability decision.

## Proposal

Add the presence-only token `service_authority_not_current.v1` to the existing
capability list and expose a typed response query. Reject a gap that also
advertises long leases or v2 binds on both encoding and decoding. Use existing
paced discovery retries within the bind budget and carried deadline.

## Risks

A caller that does not recognize the token retains legacy negotiation behavior.
A caller that recognizes it can spend more of its bind budget on discovery.

## Scope

The information codec, canonical vectors, tests, information and runtime bind
specification, changelog, and workspace minor version.

## Alternatives

A new tuple item would require compatibility negotiation with existing
fixed-arity readers. The token fits the existing signed representation and
uses the caller's existing retry policy.

## Annotations

The additive signed discovery contract was approved on 2026-12-05.

The 2026-12-05 review follow-up approved scoping the signal to the client bind
route, selecting gap and positive capabilities from one authority observation,
and reserving the v1 response window before scheduling another discovery read.
The changelog records the producer-first switch. The caller owns the scheduling
calculation.
