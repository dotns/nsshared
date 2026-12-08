# Rendezvous reply budget admission

- **status**: completed
- **priority**: P1
- **owner**: rendezvous-stage-one
- **createdAt**: 2026-12-08 14:16

## Description

Enforce the encoded reply budget before accepting mailbox state changes and
share the same admission checks with the mock broker.

## ActiveForm

Checking rendezvous reply sizes before committing mailbox changes.

## Dependencies

None.

## Notes

The mock broker currently checks reply sizes by cloning and encoding changed
views. The shared mailbox can admit oversized views.

- complete: Published the v1 reply budget and shared admission checks. The mock broker uses the same check with its configured budget.
