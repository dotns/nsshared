# 20261123-0823-service-lease-long Long Service leases

- **status**: completed
- **createdAt**: 2026-11-23 08:23
- **approvedAt**: 2026-11-23 08:23
- **relatedTask**: 20261123-0823-service-lease-long

## Context

Consumer and publisher replies share the M6 lease result validator. The Service
runtime bind and liveness receipts carry no explicit lease duration.

## Proposal

Allow lease results up to 120 seconds on the wire. Require NSD and callers to
enforce the bound for the authenticated runtime capability. Specify gateway
authentication admission, renewal timing, and runtime liveness.

## Risks

Legacy runtimes reject replies over 30 seconds. NSD must gate issuance per
bound runtime and continue to cap consumer grants by the publisher deadline.

## Scope

Shared Service contract, boundary tests, and minor release preparation.

## Annotations

The owner approved option B. This implements its shared contract step.
