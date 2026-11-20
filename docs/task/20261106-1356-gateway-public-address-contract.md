# 20261106-1356-gateway-public-address-contract Report public ingress host independently of WG transport

- **status**: completed
- **priority**: P1
- **owner**: codex/public-ingress-20261106
- **createdAt**: 2026-11-06 13:56

## Description

Extend the Campaign gateway observation with a distinct optional public ingress host. Validate DNS-name or IP-literal syntax and preserve absence separately from WG transport. The gateway producer checks that an advertised IP is globally routable.

Acceptance: a configured domain wins over IP; IP is reported when no domain exists; the accepted value is visible in the public address UI; WG remains unavailable without a WG listener.

## ActiveForm

Implementing the Campaign public ingress address report.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Coordinated with the matching 20261106-1356 tasks in nsshared, nsgw, and nsd.

- complete: PR #24 merged; NSGW PR #91 and NSD PR #564 consumed the contract; production NSD stores 35.187.156.210 independently of WG availability.
