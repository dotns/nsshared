# ResourceAuthority retirement floor

- **status**: completed
- **priority**: P1
- **owner**: floor-session
- **createdAt**: 2026-11-19 03:28

## Description

Add family 6 schema 2 with a signed 16-byte retirement floor, the floor
retirement predicate, option C successor rules and the authority-based grant
renewal check. Update the grants and profile specifications, vectors and tests.
Prepare 0.18.0 without a tag. The owner approved the design and PR delivery up
front; producer and consumer adoption are separate tasks.

## ActiveForm

Implementing and verifying the resource authority retirement floor contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD floor producer, nsgw floor consumer adoption

## Notes


- complete: Full just qa passed: 695 workspace tests, 83 script tests, doctests, all static and API gates; legacy vectors byte-identical.
