# 20261123-0852-cap-service-renewal-jitter Cap Service renewal delay after jitter

- **status**: completed
- **priority**: P1
- **owner**: lease-contract/vxzm3h7u
- **createdAt**: 2026-11-23 08:52

## Description

Specify a hard 30-second ceiling for the renewal delay of long Service leases.

## ActiveForm

Specifying bounded renewal jitter in the shared contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD, gateway and Node adoption

## Notes

The review addendum specifies subtracting up to 10% of the capped delay.

- complete: Specified the one-sided jitter formula and verified the documentation diff.
