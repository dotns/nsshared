# Early Service replay capability

- **status**: completed
- **priority**: P1
- **owner**: publication-contract
- **createdAt**: 2026-12-03 02:12

## Description

Define the signed subscription opt-in for early Service replay. Specify stream
ordering, the initial Snapshot poll budget and capture refusal handling.

## ActiveForm

Defining and verifying the early Service replay contract.

## Dependencies

The producer and subscriber adopt this shared contract in that order.

## Notes

The existing subscription capability list carries the opt-in.

- complete: The focused regression passed with the public capability and the generated subscription fixture.
