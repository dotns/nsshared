# Allow gateway certificate refusal observations

- **status**: implementing
- **createdAt**: 2026-11-25 22:55
- **approvedAt**: 2026-11-25
- **relatedTask**: 20261125-2255-certificate-refusal-observation

## Context

Gateway reports reject empty issuer and fingerprint before the authority can record the refusal.

## Proposal

Keep the wire shape and allow empty metadata only with a nonempty reason and no activation ACK. Verify the encoder and decoder with independent vectors.

## Risks

Deploy an updated authority before gateways emit the new refusal form.

## Scope

Allow gateway certificate refusal observations. Run just qa.
