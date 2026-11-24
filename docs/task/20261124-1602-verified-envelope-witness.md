# 20261124-1602-verified-envelope-witness Decode control requests from a verified envelope

- **status**: completed
- **priority**: P1
- **owner**: carrier-control/witness-1124
- **createdAt**: 2026-11-24 16:02

## Description

Issue an immutable witness after authenticated envelope verification. Reuse it to decode Service unary and Publication Snapshot requests while retaining existing validation, correlation and wire formats.

## ActiveForm

Implementing and verifying the authenticated control request decoders.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD adoption at shared carrier ingress

## Notes

Validate refusal parity and the number of outer signature checks in the scoped gate.

- complete: In the routed test fixture, outer signature checks fell from three to one for Service and from two to one for Publication Snapshot. The focused verification and refusal suite passed.
