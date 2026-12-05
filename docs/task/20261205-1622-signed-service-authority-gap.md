# 20261205-1622-signed-service-authority-gap Signal a temporary Service authority gap

- **status**: completed
- **priority**: P1
- **owner**: 20261205-1622-signed-service-authority-gap
- **createdAt**: 2026-12-05 16:22

## Description

Distinguish temporary Service authority gaps from definitive capability
withholding in signed information responses. Preserve interoperability with
existing producers and consumers. Validate the signal and its conflicts.

## ActiveForm

Defining and verifying the signed Service authority gap signal.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

- Scope approved on 2026-12-05.

- complete: The conflict tests failed with the base codec and passed with shared validation. The signed gap and legacy information vectors round-tripped.

- Review follow-up: refined the route-scoped producer decision and the
  discovery cutoff arithmetic. Recorded the NSD-first switch order. The
  follow-up changes specification and rollout text.
