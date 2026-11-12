# 20261112-1500-relay-component-report Relay component report contract

- **status**: completed
- **createdAt**: 2026-11-12 15:00
- **approvedAt**: 2026-11-12 15:00
- **relatedTask**: 20261112-1500-relay-component-report

## Context

Relays report their build to NSD as a JSON body whose structure is written twice, in NSD and in relayd, kept in step only by a relayd test against a 1024-byte limit. The health view also needs the relay's start time, advertised name, enabled capabilities, region member id, served certificate expiry and admission and deployment modes.

## Proposal

Add `ComponentReport` with the existing fields and the new optional ones, strict JSON decoding (`from_json`), validation (commit, version, build capabilities, canonical relay id, ordered enabled capabilities) and closed enums for capabilities and modes. Derive the longest valid encoding from the bounds and use its next power of two (4096) as the body limit. Release as 0.14.0.

## Risks

Receivers built on the old structure refuse the new fields with 400; relays must send them only after NSD accepts them. Reporting is independent of relay forwarding.

## Scope

nsshared contract, tests, spec and version. NSD and relayd adopt it in separate pull requests.

## Alternatives

Keeping the 1024-byte limit leaves less room than NSD's own field bounds allow (32 feature tokens alone take 2145 bytes).

## Annotations

Owner-approved 2026-11-12: relay report fields for the NSD health view; no `/status`, no counters, no recipient.
