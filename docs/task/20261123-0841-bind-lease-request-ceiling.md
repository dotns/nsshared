# 20261123-0841-bind-lease-request-ceiling Bind the Service lease ceiling to each request

- **status**: completed
- **priority**: P1
- **owner**: lease-contract/vxzm3h7u
- **createdAt**: 2026-11-23 08:41

## Description

Resolve the long Service lease contract review by authenticating the caller's
lease ceiling in each request and enforcing it against the correlated reply.

## ActiveForm

Binding lease ceilings to signed requests and verifying mixed-version behavior.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD, gateway and Node adoption

## Notes

Cover home runtime admission, heartbeat receipt lifetime and epoch fencing.

- complete: Both signed request and reply boundary tests reproduced the review findings on the prior head and passed with the change on pdev.
