# Service snapshot v3 contract

- **status**: completed
- **priority**: P1
- **owner**: service-snapshot-v3
- **createdAt**: 2026-11-21 19:03

## Description

Define and verify the Service snapshot and lease wire contract for publisher
restart continuity and prepare the next minor release.

## ActiveForm

Implementing and verifying the Service snapshot v3 contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD projection and consumer adoption

## Notes

The approved scope covers the shared wire contract, vectors and release metadata.

- complete: The targeted Service suite passed all 34 tests.

## Review follow-up

Specify the signed grant continuity floor and cover rejection of a publisher
success with an incarnation and a push with noncanonical snapshot content.

Completed with full `just qa` coverage and the existing wire format.
