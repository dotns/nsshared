# Node route clear-except contract

- **status**: completed
- **createdAt**: 2026-11-20 18:17
- **approvedAt**: 2026-11-20 18:17
- **relatedTask**: 20261120-1817-node-route-clear-except

## Context

NSD serializes writes by source, stores receipts under the exact signed binding
and request ID, and rejects a second selection ID for the same resource.
Machine retirement already uses end_selection to retire route and payer custody.
ns reuses the committed selection ID when switching providers. Historic
selections under lost IDs still conflict, and the mounted API currently groups
resource conflicts with other route refusals.

## Proposal

Add a versioned control operation and an action tag to the existing route
command. Reuse the selection-ID field for the optional kept ID, with zero
encoding absence for this action. Add a source-scoped decision and a receipt
outcome with generation zero. Keep signed envelope and request replay rules.

## Risks

The store must use the exact signed binding for every affected row and commit
the receipt with all custody changes. Client serialization must prevent a
delayed sweep from ending a later select. Existing exhaustive Rust matches
require updates on adoption, so prepare the next pre-1.0 minor version.

## Scope

Shared codecs, decisions, tests, package metadata and an integration interface
for NSD and ns.

## Alternatives

A list-and-clear sequence requires round trips and a separate consistency
mechanism. A single source transaction handles unknown selection IDs.

## Verification

The new command wire test failed against the original decoder and passed
after implementation. Full `just qa` passed with 701 workspace tests, 83
script tests, three doctests, and the vector and API checks.

## Review decision

NSD and ns adopt clear-except together and require the operation. The shared
route decoder retains its existing unknown-action refusal, covered by a wire
test.
