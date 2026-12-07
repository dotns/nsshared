# 20261207-0223-history-replay-issuer Isolate history replay issuer validation

- **status**: completed
- **priority**: P3
- **owner**: history-replay-issuer
- **createdAt**: 2026-12-07 02:23

## Description

Give the wrong-issuer history replay vector a valid roster signature and
assert the authority refusal independently of signature validity.

## ActiveForm

Isolating the issuer check in history replay coverage.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Preserve every other vector and run full workspace QA on the delivery commit.

- complete: The original signature fails verification. Without the issuer comparison the corrected fixture passes replay, and all six history tests pass with the comparison restored.
