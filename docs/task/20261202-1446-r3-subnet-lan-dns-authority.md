# 20261202-1446-r3-subnet-lan-dns-authority Define recipient-scoped R3 Subnet LAN DNS authority

- **status**: pending
- **priority**: P0
- **owner**: (unassigned)
- **createdAt**: 2026-12-02 14:46 UTC

## Description

Define the shared authority contract required for an authenticated R3 Node
to resolve managed Subnet names. The Linux qualification has confirmed
signed Subnet routes, live LAN traffic and bilateral ACLs while the current
managed names fail before reaching the healthy LAN DNS listener.

## ActiveForm

Defining and verifying the R3 Subnet LAN DNS authority contract.

## Dependencies

- **blocked by**: Shared repository implementation and publication vectors
- **blocks**: NS task 20261117-1305-r3-subnet-provider-dataplane LAN DNS release qualification

## Notes

See [the protocol proposal](../plan/20261202-1446-r3-subnet-lan-dns-authority.md).
A Node identity DNS alias and a Subnet LAN DNS name have separate authority.
