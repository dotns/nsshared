# Allow gateway certificate refusal observations

- **status**: completed
- **priority**: P1
- **owner**: delivery/certificate-refusal
- **createdAt**: 2026-11-25 22:55

## Description

Keep the wire shape and allow empty metadata only with a nonempty reason and no activation ACK. Verify the encoder and decoder with independent vectors.

## ActiveForm

Verifying gateway certificate refusal reporting.

## Dependencies

- **blocked by**: (none)
- **blocks**: (none)

## Notes

Run just qa.

- complete: The new decoder vector reproduced the old refusal. Both encoder and decoder vectors and the full shared quality gate passed, including 725 workspace tests.
