# Consumer subnet-routes v2 admission

- **status**: completed
- **createdAt**: 2026-11-18 02:20
- **approvedAt**: 2026-11-18 (explicit owner authorization)
- **relatedTask**: 20261118-0220-consumer-subnet-routes-v2

## Context

SubnetRoute and SubnetPublication also encode provider grant details. The shared
publication decision currently accepts only v1. Capability lists are open strings;
there is no shared parser capability enumeration. The root interface describes a
separate relay contract and must remain intact.

## Proposal

Add a consumer-only v2 wrapper and version-aware result that normalizes every
v1 entry to SelectionRequired. Keep the legacy decoder explicit and refusing v2.
Use the version-aware decoder at all shared consumer validation boundaries.
Generate canonical bytes and deterministic signatures independently in Python,
with a reusable testkit corpus and all AC01-AC23 descriptions. Amend the Subnet
planning interface and document adoption obligations. Prepare 0.17.0.

## Risks

Never infer automatic authority or inherit tags from prior payloads. Invalid
updates must fail closed without withdrawal. Runtime support proof, provider
custody and host application cannot be established by a codec. Preserve existing
fixtures byte for byte and keep account/envelope/provider schemas unchanged.

## Scope

Shared codecs, publication/context validation, spec, canonical vectors, testkit,
release metadata and file-based tracking. Product integration is separate.

## Alternatives

Changing SubnetRoute would alter provider grants. A separate sidecar would require
a new independently ordered authority join. Both are outside the approved design.

## Verification

Establish RED against current validation; add strict roundtrip, context, signature,
version normalization, malformed input and bounds checks. Run just qa and review
the complete diff and unchanged fixture inventory before publishing the PR.

RED: the original shared decision refuses canonical signed v2 empty data. GREEN:
all six consumer tests pass, covering 61 independent codec and 50 signed mocks.
The first full gate exposed a legacy generic envelope fixture using scope-a.
Preserve v1's original decoder scope contract; require strict v2 envelope context
and use existing routing membership validation for both versions. No fixture
bytes are changed. File-based tracking is the only task state used here.

The complete Account suite passes after the compatibility correction: 237 tests.
The shared corpus SHA-256 is
`0946d49774f5eff947216d5e0ad22420fc56d90fa3f5d66d43378f9a2cf37c7b`;
the planning copy is byte-identical and all original baseline fields/cases are
retained. All 56 existing repository fixture files remain byte-identical.

Final verification: full just qa exits 0 with CARGO_BUILD_JOBS=6 and an isolated
build target. All 686 workspace tests, 83 script tests and 3 doctests pass; one
preexisting example is ignored. Formatting, Clippy, supply-chain/dependency-use,
spelling, independent vectors, API compatibility against v0.16.1 and warning-free
documentation pass. All 56 preexisting vector files are byte-identical.

Review covers all changed human-written source, tests, generator and specs, plus
baseline corpus preservation and generated signatures. No blocking correctness,
security or compatibility findings remain. The original v1 envelope scope contract
is preserved, v2 is strict, provider grant decoding stays v1, and no cached tag
state exists. No deviation from the approved amendment. Product lifecycle and
mounted/native qualification remain the specified downstream obligations.

Subsequent review identifies an unresolved producer provenance issue: public
entry fields permit explicit Gateway data to be relabeled automatic, and the
existing decoder arguments have no independent provider provenance. The prior
no-findings statement describes the earlier review only; it does not resolve
this finding. Follow-up tracking records the consumer contract clarification.

The provenance follow-up is now resolved by the approved signed per-route class
and strict three-field v2 shape. Gateway + OrdinaryAutomatic is refused even
with valid source/envelope signatures; v1 has no class claim. AC24-AC32 and all
new vectors pass the full quality gate with the 56 legacy fixtures unchanged.
