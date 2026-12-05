# 20261205-1031-relay-data-rate Raise the relay per-Node DATA budget

- **status**: completed
- **createdAt**: 2026-12-05 10:31
- **approvedAt**: 2026-12-05 10:31
- **relatedTask**: 20261205-1031-relay-data-rate

## Context

The 12.5 MiB/s budget counts DATA datagram bytes. At an inner MTU of 1420
bytes, the relay and tunnel headers raise the charged length to 1481 bytes,
which puts estimated inner TCP goodput below 100 Mbit/s.

## Proposal

Set the byte rate and burst to 14155776 and 28311552 bytes. At 1481 bytes
per packet, the new rate requires about 9558 packets/s, within 5% of the
current 10000 packets/s cap. Scale its rate and burst by the same 8% to
10800 packets/s and 21600 packets. Update the quick protocol coverage rows
and verify the constants and mock forwarder's burst and refill behavior.

## Risks

A Node can forward more DATA through each relay. The global DATA and
per-destination handshake-initiation budgets retain their current bounds.

## Scope

Relay budget defaults, their integration tests, the mock relay test, the
quick protocol coverage table, and the changelog.

## Annotations

The 13.5 MiB/s default and conditional packet-budget increase were approved
on 2026-12-05.
