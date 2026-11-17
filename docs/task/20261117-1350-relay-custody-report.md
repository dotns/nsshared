# 20261117-1350-relay-custody-report Define relay custody acquisition contracts

- **status**: completed
- **priority**: P1
- **owner**: custody-contract-session
- **createdAt**: 2026-11-17 13:50

## Description

Freeze the approved stage-one acquisition/projection interface against fresh nsshared, NSD and ns main revisions. Implement the additive bounded relay custody report, explicit outcomes, immutable receipt, pure evidence validation, independent vectors and reusable consumer fixtures. Keep all existing encodings and the strict private root report unchanged.

## ActiveForm

Implementing and verifying the relay custody report contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: NSD and ns custody integration

## Notes

The approved design and owner decisions authorize implementation and pull request delivery. Production integration, deployment and the independent relay deadline belong to later work. Gate: just qa, on pdev with eight Cargo jobs and an owned target directory, removed after verification.

Investigation and proposal recorded before implementation. Initial RED: missing public operation exports (E0432). Focused tests: 10 passed after correcting the expired-binding test fixture to retain a structurally valid signed lifetime. Independent vectors contain the golden acquisition/retry transcript, 16 explicit failures and 13 rejection cases. Full just qa is running.

- complete: Full just qa passed (679 workspace tests, 83 script tests, doctests and all static/API gates). Scoped correctness/security review completed; consumer integration and C10 remain separate acceptance obligations.
