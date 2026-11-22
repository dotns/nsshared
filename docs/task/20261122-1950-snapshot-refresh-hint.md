# Snapshot refresh hint contract

- **status**: completed
- **priority**: P1
- **owner**: snapshot-refresh
- **createdAt**: 2026-11-22 19:50

## Description

Define and verify the opt-in signed Snapshot refresh hint that lets a
subscriber repeat its signed `config.snapshot` poll after a producer commit.

## ActiveForm

Implementing and verifying the Snapshot refresh hint codec and validator.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD stream first delivery and ns refresh receiver adoption

## Notes

The shared contract, tests, vectors, version bump and specification are in scope.

- complete: Full just qa passed with 710 workspace tests, 83 script tests, doctests and all static gates.
