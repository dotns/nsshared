# 20261117-1421-custody-binding-base64 Standard Base64 custody transcript

- **status**: completed
- **createdAt**: 2026-11-17 14:21
- **approvedAt**: 2026-11-17 14:21 (explicit review-fix authorization)
- **relatedTask**: 20261117-1421-custody-binding-base64

## Context

The independent generator uses URL-safe unpadded Base64 for directory JSON
bindings. Current NSD emits STANDARD.encode and ns AccountRelayV2 requires
STANDARD.decode followed by SignedDirectoryBinding::decode and canonical byte
comparison. Pure custody evidence validation intentionally leaves product JSON
decoding to its caller, so previous golden tests missed this consumer boundary.

## Proposal

Use Python base64.b64encode with its standard padding. Add a failing Rust
regression decoding the golden payload with validated Directory, STANDARD and the
unchanged SignedDirectoryBinding decoder. Regenerate all dependent vectors and
consumer transcripts, verify the actual unchanged ns decoder in an isolated local
harness, and run just qa with six jobs before pushing the existing branch.

## Risks

Every publication signature and transitive digest/receipt/carrier changes, so
consumers must move to the corrected commit together. The wire contract and public
API remain unchanged. Preserve all unrelated vector bytes and repository files.

## Scope

Generator, generated transcript, focused regression and PMA/changelog records.
No product implementation, dependency change, version change or interface change.

## Alternatives

Loosening ns's decoder or translating fixtures at runtime would hide the producer
encoding defect. Generate the existing standard representation directly.


## Verification and review

RED: the new regression fails on the previous golden payload because STANDARD
rejects underscore byte 95 at offset 72. GREEN: all 11 focused custody tests pass
with the regenerated transcript. The unchanged ns AccountRelayV2 module at
9431554ce717cae89394f62a285466286a7af101 accepts both exact golden bindings and
rejects the old URL-safe representation in an isolated consumer harness.

Full just qa exits 0 with CARGO_BUILD_JOBS=6 and CARGO_INCREMENTAL=0 on pdev:
680 workspace tests pass with zero skips, 83 script tests pass, 3 doctests pass
and one existing example remains ignored. Formatting, Clippy, supply-chain and
dependency-use policy, spelling, all 54 fixture files, API compatibility against
v0.16.0 and warning-free documentation pass. Dedicated build targets, including
the API gate's auxiliary target, are removed after verification.

The standard Base64 representation and every transitive signature/digest/receipt
change were checked; original source/proof/Network record/binding bytes are
preserved. Scoped review confirms the regression exercises the same decoding
chain as ns. No production decoder or shared wire/API/interface change is needed.
Consumer integration and C10 qualification remain separate acceptance work.
