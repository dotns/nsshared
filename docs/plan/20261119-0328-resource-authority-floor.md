# ResourceAuthority retirement floor

- **status**: completed
- **createdAt**: 2026-11-19 03:28
- **approvedAt**: 2026-11-19 (owner approval of design option C, floor contract and capability-gated rollout)
- **relatedTask**: 20261119-0328-resource-authority-floor

## Context

`ResourceAuthority` (family 6) retains every retired token of a recipient in each
signed snapshot, bounded only by 8,192 entries. A production recipient reached
7,764 entries. The approved design replaces unbounded history with a signed
retirement floor: a token at or below the floor is retired unless it is
explicitly active. `GrantPublication::validate_successor` consumes the retired
list directly and must use the same predicate.

## Proposal

- Wire: schema 2 `[2, 6, issuer, recipient, revision, floor, active, retired]`
  with a 16-byte floor. Schema 1 decodes with a zero floor. Retired entries
  must not be covered by the floor (`Ordering`). A zero floor covers no token,
  so schema 1 keeps its exact current semantics.
- API: `ResourceAuthority { schema_version, floor, .. }`, `is_retired`.
  `canonical` writes schema 2 when the floor is nonzero or schema 2 is requested.
- `ResourceAuthority::validate_successor`: floor never decreases, schema 2
  never returns to schema 1, previous explicit retirements stay retired,
  removed claims are retired explicitly or by the floor, new active claims are
  not covered by the previous floor (`RetiredIncarnation`).
- `GrantPublication::validate_successor(previous, &ResourceAuthority)` uses the
  floor predicate, validates the authority and requires its issuer/recipient.
- Spec: grants.md layout, retirement, withdrawal, renewal, common encoding and
  producer obligation; profile.md registry note.
- Vectors: schema 2 accept and refusals, successor decisions with named
  predecessors. Tests for every case in design section 5. Version 0.18.0.

## Risks

Breaking public API (struct fields and argument type), allowed by the 0.x minor
bump. Consumers that construct snapshots must set the new fields. Floors only
rise, so a producer or consumer rollback cannot continue a schema-2 chain; the
chain reset is a producer obligation outside this crate. Existing vector bytes
must remain unchanged.

## Scope

nsshared-control grants family, its tests and vectors, the vector producer,
grants and profile specs, version metadata and tracking. No NSD or nsgw change.

## Alternatives

A deadline horizon and an epoch reset were evaluated in the design and
rejected: the horizon does not bound churn, the reset re-mints live claims.

## Verification

RED: new schema-2 vectors and successor tests fail against 0.17.0. GREEN: the
focused grant tests pass. Full `just qa`, unchanged legacy vector bytes and
API compatibility against v0.17.0 with the breaking bump.

RED: the floor vectors and tests fail to compile against 0.17.0 (no
`schema_version`, `floor` or `is_retired`; grant successors take a retired
list). GREEN: all 17 focused grant tests pass, including 12 successor vectors
with named predecessors and 13 schema 2 decode vectors.

Final verification: full `just qa` exits 0 with six build jobs: 695 workspace
tests, 83 script tests, doctests, formatting, Clippy, supply chain, spelling,
vectors-check and API compatibility against v0.17.0 (major change allowed by
0.18.0). The only vector change is 139 appended lines in grant-authority.vec;
every legacy fixture is byte-identical.

Deviation note: a zero floor covers no token, so schema 1 keeps its exact rules
for every token, including the all-zero token. The grant renewal check also
validates the supplied authority and requires its issuer and recipient (`Scope`).
