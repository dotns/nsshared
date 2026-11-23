# 20261123-0841-bind-lease-request-ceiling Bind the Service lease ceiling to each request

- **status**: completed
- **createdAt**: 2026-11-23 08:41
- **approvedAt**: 2026-11-23 08:41
- **relatedTask**: 20261123-0841-bind-lease-request-ceiling

## Context

Runtime admission can precede a caller receiving the first heartbeat receipt.
Gateway home runtimes can rebind with the same runtime pair and epoch.

## Proposal

Carry the accepted ceiling in the signed lease request and compare each success
against the retained request. Define the scope and lifetime of home runtime
admission and per-heartbeat acknowledgement.

## Risks

Older decoders refuse an extra field. Send the optional field after verifying
authority wire support, and preserve exact bytes for the 30-second request.

## Scope

Service request codec, reply validation, conformance vectors and contract text.

## Annotations

Use the per-request ceiling from the lease contract review.
