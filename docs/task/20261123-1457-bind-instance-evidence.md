# 20261123-1457-bind-instance-evidence Bind-instance evidence for long Service leases

- **status**: completed
- **priority**: P1
- **owner**: lease-contract/vxzm3h7u
- **createdAt**: 2026-11-23 14:57

## Description

Require authenticated bind-instance evidence before admitting a long Service
lease. Cover delayed first delivery across a lapsed same-fence rebind.

## ActiveForm

Specifying and checking signed bind-instance correlation.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD, gateway and Node adoption

## Notes

Prepare version 0.24.0 for review.

- complete: The legacy decoder rejected the new bind vector. The delayed first delivery test failed without the bind ID comparison and passed with it on pdev.
