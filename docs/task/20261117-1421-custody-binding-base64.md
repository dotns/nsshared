# 20261117-1421-custody-binding-base64 Correct custody transcript binding encoding

- **status**: completed
- **priority**: P1
- **owner**: custody-binding-fix-session
- **createdAt**: 2026-11-17 14:21

## Description

Fix the positive custody transcript's directory bindings to use the unchanged
standard padded Base64 encoding. Regenerate dependent signatures, digests and
receipts. Add an ns-compatible existing binding decoder regression, validate the
actual unchanged ns directory decoder and rerun the full quality gate.

## ActiveForm

Correcting and verifying the custody consumer transcript.

## Dependencies

- **blocked by**: (none)
- **blocks**: consumer transcript adoption

## Notes

The review reproduces invalid binding base64 with the unchanged ns decoder.
The requested correction, verification and same-branch delivery are approved.
Builds run on pdev with six jobs and an owned external target removed afterwards.

RED established with the new compatibility regression: STANDARD rejected the original golden binding at underscore byte 95, offset 72. The generator now uses standard padded Base64; complete dependent fixture regeneration and consumer/gate verification follow.

GREEN: all 11 focused custody tests pass. An isolated harness imports the unchanged ns AccountRelayV2 module at 9431554ce717cae89394f62a285466286a7af101: both exact golden bindings decode successfully and the old URL-safe form is rejected. Full just qa is running with six jobs.

- complete: Full just qa passed with six jobs: 680 workspace tests, 83 script tests, 3 doctests and all static/API gates. Actual unchanged ns decoder accepted the corrected golden payload and rejected URL-safe bindings.
