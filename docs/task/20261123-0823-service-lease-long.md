# 20261123-0823-service-lease-long Long Service leases

- **status**: completed
- **priority**: P1
- **owner**: lease-contract/vxzm3h7u
- **createdAt**: 2026-11-23 08:23

## Description

Implement the shared contract for the approved long Service lease option. Verify
the new wire ceiling and caller-side enforcement of the legacy limit.

## ActiveForm

Implementing and verifying the long Service lease contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD, gateway and Node adoption

## Notes

Scope is proposal section 4.3 step 1.

- complete: Both regression tests reproduced the former wire ceiling on main and passed with the codec change on pdev. The release candidate is subject to the per-change gate.
