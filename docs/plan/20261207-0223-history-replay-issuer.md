# 20261207-0223-history-replay-issuer Isolate history replay issuer validation

- **status**: completed
- **createdAt**: 2026-12-07 02:23
- **approvedAt**: 2026-12-07 02:23
- **relatedTask**: 20261207-0223-history-replay-issuer

## Context

The replay-issuer projection declares the alternate fixture key as issuer.
Its signature uses the session issuer's seed. History replay compares the
issuer before verifying the signature, masking the fixture defect.

## Proposal

Use a single seed to derive the roster issuer and sign the roster.
Authenticate the fixture using its declared issuer, then expect the
authority refusal from history replay. Run the test on the original fixture,
with the issuer comparison temporarily removed, and with the full validator.

## Risks

The regenerated vector changes deterministic signature bytes for replay-issuer.

## Scope

The vector producer, its generated history fixture, and the history test.

## Alternatives

A runtime-only fixture would leave the published replay-issuer vector with
an invalid signature.

## Annotations

The requested scope includes the fixture, refusal assertion, and mutation check.
