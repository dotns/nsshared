# 20261202-1446-r3-subnet-lan-dns-authority Define recipient-scoped R3 Subnet LAN DNS authority

- **status**: in_progress
- **priority**: P0
- **owner**: codex/r3-lan-dns-20261202
- **createdAt**: 2026-12-02 14:46 UTC

## Description

Define the shared authority contract required for an authenticated R3 Node
to resolve managed Subnet names. The Linux qualification has confirmed
signed Subnet routes, live LAN traffic and bilateral ACLs while the current
managed names fail before reaching the healthy LAN DNS listener.

## ActiveForm

Defining and verifying the R3 Subnet LAN DNS authority contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: NS task 20261117-1305-r3-subnet-provider-dataplane LAN DNS release qualification

## Notes

See [the protocol proposal](../plan/20261202-1446-r3-subnet-lan-dns-authority.md).
A Node identity DNS alias and a Subnet LAN DNS name have separate authority.

### Shared implementation

The maintainer authorized implementation in an isolated branch and a
pull request. The implementation registers the Snapshot kind, validates
recipient and Network against the signed envelope and NSD against the
accepted membership, and encodes a bounded canonical payload. Route
references use SHA-256 of the existing route item. An encoded empty pair
of arrays is the scoped replacement, whereas an absent body is refused.

The registration test failed at the parent registry. After the change,
all 336 `nsshared-control` tests passed, including the independently
encoded vector and the signed refusal and withdrawal cases. Workspace
`just dev-check` passed. NSD publication, NS's installed-route join and
native peer exchange, and bilateral real LAN qualification remain
integration work.
