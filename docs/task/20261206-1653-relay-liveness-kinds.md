# 20261206-1653-relay-liveness-kinds Define authenticated relay liveness kinds

- **status**: completed
- **priority**: P1
- **owner**: relay-liveness-kinds
- **createdAt**: 2026-12-06 16:53

## Description

Specify and implement the three NSR2 liveness kinds and their session MACs.
Verify the new kinds and preserve the existing wire fixtures.

## ActiveForm

Defining authenticated relay liveness kinds.

## Dependencies

- **blocked by**: (none)
- **blocks**: Relay and client adoption

## Notes

The approved design covers UDP drain notices and local DATA path proof.

- complete: The relay suite passes and all existing vector bytes are preserved.
