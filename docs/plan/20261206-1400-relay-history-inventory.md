# 20261206-1400-relay-history-inventory Define relay history inventory

- **status**: completed
- **createdAt**: 2026-12-06 14:00
- **approvedAt**: 2026-12-06 14:00
- **relatedTask**: 20261206-1400-relay-history-inventory

## Context

Participant frames recognize kinds 1 through 12. Existing signed projections carry
issuer, recipient, attribution epoch and issue time but do not identify original
participant custody or generation.

## Proposal

Add authenticated history requests and pages with an exclusive numeric cursor, a
fixed snapshot head, original custody and projection bytes. Check replay signatures
and issuance consistency without exposing a live roster generation or changing live
floors. Document the historical seal authorization and existing settlement rules.

## Risks

Bind pages to the pending request and the stable participant. Bound framing and counts
before allocation. Require complete journal coverage and a pre-enrollment anchor for
any empty seal based on origin evidence.

## Scope

Shared protocol and release metadata only. Preserve existing wire encodings and vectors.

## Alternatives

Reuse per-epoch seals to retain current settlement semantics for each issued custody.

## Annotations

An origin attestation describes first enrollment secret consumption and may be sent
on later pages or sessions for unchanged generation-1 custody.
