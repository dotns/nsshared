# 20261117-1350-relay-custody-report Relay custody acquisition contract

- **status**: completed
- **createdAt**: 2026-11-17 13:50
- **approvedAt**: 2026-11-17 13:50 (explicit implementation authorization with approved design)
- **relatedTask**: 20261117-1350-relay-custody-report

## Context

The private NodeRecordReportRequest only accepts root records with no relays. NetworkIdentityProof and NetworkNodeRecord already provide canonical verified evidence. BootstrapEnvelope, SignedSourceBinding and NodeRuntimeFence provide the existing authenticated report pattern. NSD main now routes reports through nsd-api/envelope; ns constructs its durable Network envelope before relay clients but publishes to Registry only after confirmation.

## Proposal

Add node.relay.custody.report.v1, capability relay_payload_custody_v1, a canonical signed request containing exact registration/source/runtime, immutable Network evidence, directory reference and bounded signed binding witnesses, revision condition and derived idempotency digest. Add committed receipts, pending/unqualified/refused responses, pure context/evidence/deadline validators and independent Python-generated vectors exposed through testkit. Freeze consumer storage/fence/startup/rollout and acceptance obligations in interface.md. Bump the compatible workspace release to 0.16.1 without a tag.

## Risks

Decoding never supplies current authority, directory mapping, durable floors, COMMIT or qualification. The evidence helper requires independently loaded exact publication and authoritative matching slots; consumers must recheck all state after lock waits. Historical receipts cannot imply current eligibility. Stage one requires NSD publication at expiry.

## Scope

Shared contracts, tests/vectors, testkit fixtures, contract and PMA documentation, workspace version/lock. NSD and ns are read-only reference clones. No nsgw changes, product integrations, migration execution, deployment or tag.

## Alternatives

Reuse of the root report would loosen its security contract. Full directory uploads can exceed the bounded report; use an exact retained PublicationEvent reference with existing source authentication. The Registry reader alternative is not selected.

## Annotations

Contract choices that specialize underspecified design text are recorded under Open points in interface.md. They do not block the authorized delivery.


## Verification and review

Initial test-first RED was the missing public contract (E0432). The focused suite
passes 10 tests, including independent Python signatures and exact bytes, all 16
failure codes, 13 malformed/join rejection vectors, every deadline minimum and
boundary, carrier substitution/replay, revision/digest correlation and capacity.
The expired-binding negative fixture was corrected to preserve a valid signed
lifetime before testing expiry; the original failed focused run is retained in
the execution record.

Full `just qa` exits 0: 679 workspace tests pass with no skips, 83 script tests
pass, 3 doctests pass and the existing nonexecuting testkit example remains
ignored. Formatting, Clippy, dependency/advisory/license policy, dependency usage,
spelling, all 54 generated fixture files, API compatibility against v0.16.0 and
warning-free rustdoc pass. Builds use eight jobs, incremental compilation disabled
and dedicated targets on pdev; targets are removed after verification.

Local review covers all added request/evidence/response code, immutable nested
signature APIs, envelope/source/context boundaries, independent generator,
consumer transcripts, tests and frozen interface. No confirmed correctness or
security findings remain. Business/source/runtime freshness, record/version floors,
serialized COMMIT, product integrations and C10 are explicit consumer obligations,
not mocked claims of successful integration. No new external dependencies, changed
existing wire forms, nsgw changes, release tag, deployment or merge.
