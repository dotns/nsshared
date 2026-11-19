# Resource authority floor follow-up vectors

- **status**: completed
- **createdAt**: 2026-11-19 03:57
- **approvedAt**: 2026-11-19 (planning follow-up after the approved review of #49)
- **relatedTask**: 20261119-0357-resource-authority-floor-vectors

## Context

0.18.0 added the family 6 retirement floor. Review asked for evidence of the
migration path, floor boundaries at active tokens and the all-zero token, and
for the error precedence when several rules fail.

## Proposal

- N1: a schema 1 recipient with 8,192 explicit entries (at the bound, plus an
  over-limit refusal) migrates to schema 2: full collapse, partial collapse,
  premature floor, collapse with withdrawal, a fresh claim and a revival.
- N2: floor equal to active tokens: kept, removed, new claim at and above the
  previous floor, explicit entry at the floor.
- N3: the all-zero token in schema 1 and in schema 2 with a zero floor,
  explicit and active, then collapsed or kept by a floor of one.
- N4: decode and successor vectors with several failing rules; a refusal
  precedence section in grants.md, including schema versus arity.
- Align the design proposal's floor wording with the zero-floor rule.

## Risks

None to behavior: no code changes. The vector file grows to about 3 MB.

## Scope

Vector producer and fixture, grant authority tests, grants.md, tracking and
changelog. The design proposal outside the repository is aligned in place.

## Alternatives

Generating the 8,192-entry history only in Rust would leave consumers without
independent bytes for the migration path.

## Verification

Focused grant tests and full `just qa`; legacy vector bytes unchanged.

Result: 22 new successor vectors (34 in total) and 13 new decode vectors; the
existing code already satisfies every expected outcome, so no code changes.
Full `just qa` exits 0: 697 workspace tests, 83 script tests, doctests and all
static and API gates. The fixture change is 214 appended lines; every earlier
vector is byte-identical.
