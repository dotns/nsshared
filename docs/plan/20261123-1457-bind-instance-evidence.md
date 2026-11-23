# 20261123-1457-bind-instance-evidence Bind-instance evidence for long Service leases

- **status**: completed
- **createdAt**: 2026-11-23 14:57
- **approvedAt**: 2026-11-23 14:57
- **relatedTask**: 20261123-1457-bind-instance-evidence

## Context

The public runtime fence and logical bind request ID can survive a lapsed
rebind. A delayed declaration may still have a fresh sequence and nonce.

## Proposal

Add a versioned bind pair returning an opaque NSD-issued bind ID. Require its
echo in versioned runtime declarations and capability-bearing authentication,
and compare it with the live bind in the admission transaction.

## Risks

Preserve the strict wire shapes of legacy exchanges. Exact retries of a live
bind preserve evidence. Rebinding after lapse assigns a distinct ID.

## Scope

Shared codec, carrier validation, conformance vectors and release preparation.

## Annotations

The review follow-up approved adding bind-instance evidence.
