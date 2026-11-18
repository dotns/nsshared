# Guard consumer Subnet admission provenance

- **status**: proposed
- **createdAt**: 2026-11-18 02:34
- **approvedAt**: 2026-11-18 (explicit review-fix authorization)
- **relatedTask**: 20261118-0234-subnet-producer-provenance

## Context

Public admission/route fields allow a Gateway entry to be relabeled automatic.
The producer must derive admission from checked input provenance and retain exact
route custody. The approved two-field wire entry contains no provider class;
its ServiceRef and signed source cannot identify Gateway provenance. Requiring
decoder rejection of a re-signed Gateway route therefore needs independent
trusted provenance input or a separately approved wire change. Clarification is
pending; no new authority source may be inferred from identifiers or CIDR shape.

## Proposal

Correct the v1-only consumer documentation now. Constrain producer construction
using exact checked provenance and immutable admission. Add the reviewer's
explicit Gateway and related negative cases once the provenance boundary is
specified. Preserve every v1 fixture and the exact approved v2 wire.

## Risks

A public boolean or renamed enum cannot establish provider custody. A decoder
cannot distinguish provenance absent from its bytes and arguments. Do not claim
that a producer-only guard rejects arbitrary re-signed wire data at consumers.

## Scope

Consumer producer API, tests/new vectors, consumer specs and tracking; unchanged
wire and 0.17.0 candidate. Product custody remains caller-owned.

## Alternatives

A mandatory independent provenance input requires its trusted source to be
specified for both NSD and ns. Adding provenance to bytes changes the approved
contract. Neither can be silently invented as a local implementation detail.

## Verification

Use RED/GREEN regressions, preserve all legacy bytes, run just qa with six build
jobs in an owned target, review and push the resulting changes to the open PR.

## Current evidence and completed independent work

The consumer sequence and API inventory now direct v2 adopters to
`decode_consumer_subnet_payload`, preserve V1/V2 admission and signed validity,
and explicitly identify `decode_subnet_payload` as legacy v1-only. The approved
wire and all generated vector bytes are unchanged.

The producer and decoder provenance changes are awaiting the independently
trusted source contract. Adding a public role flag, inferring a role from the
fixture identity, or rejecting only the Gateway fixture's literal key would not
fix the authority boundary. No such workaround is implemented. A decoder-side
mandatory provenance argument would change the consumer integration contract;
a new wire field would change the approved wire. Clarification was requested.

## Verification and handoff

The documentation correction passes full just qa with CARGO_BUILD_JOBS=6 and an
owned external target: 686 workspace tests, 83 script tests and 3 doctests, plus
all static/API/documentation gates. One preexisting example is ignored. All 56
legacy fixtures and the new corpus remain byte-identical; no vector regeneration
is needed for this documentation correction. Passing these existing tests does
not resolve the producer finding.

Blocked: define independently trusted producer provenance and its consumer-side
authority source before adding a mandatory checked-context decoder or changing
wire semantics. No sound provenance builder/decoder implementation or requested
Gateway rejection vectors are delivered in this partial correction. The approved
wire contains no provider class, and a public role flag is not authority. The
open PR explicitly retains this blocker. The planning D5a now states the required
checked producer construction rule without claiming its implementation.
