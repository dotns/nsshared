# Consumer subnet-routes v2 admission

- **status**: completed
- **priority**: P1
- **owner**: subnet-v2-session
- **createdAt**: 2026-11-18 02:20

## Description

Implement the approved consumer-only v2 codec and publication validation,
independent signed fixtures and all 23 shared case descriptions. Preserve all
legacy provider grant, inventory, report and Gateway bytes. Prepare 0.17.0
without a tag. The owner authorized implementation and PR delivery up front.

## ActiveForm

Implementing and verifying the approved consumer admission contract.

## Dependencies

- **blocked by**: (none)
- **blocks**: matching consumer and producer adoption

## Notes

Use only the existing just qa gate with six build jobs and an owned target.
Product runtime negotiation, host application and mounted LAN qualification
remain consumer integration obligations; fixtures do not claim their completion.

- complete: Full just qa passed: 686 workspace tests, 83 script tests, 3 doctests, all static and API gates. All 56 preexisting vector files are byte-identical.

Review reopened acceptance: the mutable producer entry permits relabeling an
explicit Gateway route as OrdinaryAutomatic. Follow-up producer provenance work
and the decoder trust-boundary clarification are tracked separately. Prior QA
results do not resolve this review finding.

The provenance follow-up is now resolved by the approved signed per-route class
and strict three-field v2 shape. Gateway + OrdinaryAutomatic is refused even
with valid source/envelope signatures; v1 has no class claim. AC24-AC32 and all
new vectors pass the full quality gate with the 56 legacy fixtures unchanged.
