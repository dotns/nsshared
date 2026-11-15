# 20261115-0338-public-ingress-usage-contract Public ingress usage contract

- **status**: completed
- **priority**: P1
- **owner**: public-ingress-contract
- **createdAt**: 2026-11-15 03:38

## Description

Add the approved clientless public usage profile, immutable route billing binding,
capability negotiation and independent canonical vectors without changing existing bytes.

## ActiveForm

Implementing the public ingress usage contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: Public ingress producer and consumer adoption

## Notes

Scope and payer/quantity/lifetime decisions approved before implementation.

Behavioral RED on unchanged main: the existing UsageReport, UsageProfilePublication
and FamilyRegistry APIs reject/lack the new contract (three failing executable
support probes). Identical probes pass on the implementation. New independent
vectors also cover historical payer/source reuse, exact row attribution and
signed complete-set scope/version/channel joins. All 54 existing fixture files
remain byte-identical. Final complete quality-gate verification passed.

- complete: Full just qa passed on pdev: 661 tests, doctests/docs and all static gates. Independent baseline support probes: RED 3 failures, GREEN 3 passes. Old-peer compatibility probe passed 16 checks. 77 new vectors; all 54 existing fixtures byte-identical.
