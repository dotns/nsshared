# Guard consumer Subnet admission provenance

- **status**: completed
- **priority**: P1
- **owner**: subnet-class-session
- **createdAt**: 2026-11-18 02:34

## Description

Address the consumer v2 review: prevent Gateway producer input from receiving
OrdinaryAutomatic, bind ordinary admission evidence to exact route details, add
negative vectors, and correct the consumer sequence/API inventory. Preserve the
approved wire format and all 56 legacy fixtures. Rerun just qa and update the PR.

## ActiveForm

Investigating checked producer provenance and fixing consumer documentation.

## Dependencies

- **blocked by**: (none)
- **blocks**: producer and consumer adoption

## Notes

The review fixes and PR delivery are explicitly authorized. Existing v2 bytes,
ServiceRef and source binding contain no provider class. A re-signed Gateway
route is indistinguishable from an ordinary route at the current shared decoder
boundary. Do not invent a resource/provider classifier or change approved bytes.

Consumer sequence/API correction is complete and full just qa passes (686
workspace tests, 83 script tests, 3 doctests and all static/API gates). All 56
legacy fixtures and the new corpus remain byte-identical. Producer and decoder
provenance fixes plus Gateway negative siblings remain blocked on the trusted
provenance contract; no false acceptance claim or wire change is made.

- unclaim: P2 documentation is corrected and verified. P1 remains blocked on an independently trusted provenance contract; existing wire and decision arguments cannot distinguish a re-signed Gateway origin. Return to pending for contract clarification.

Resolution: the approved Provenance (2026-11-18) decision replaces draft v2 entries
with [admission, provider_class, routeV1]. Gateway=0 requires SelectionRequired;
OrdinaryNode=1 permits OrdinaryAutomatic only for IPv4 whole-prefix Explicit.
Implement this signed assertion, reject the two-field draft, expose no v1 class,
and add AC24-AC32. No independent provider catalogue or extra consumer lookup is
required; NSD mounted tests prove classification at its signing boundary.

- complete: Resolved by approved signed provider_class: exact three-field v2, Gateway+automatic rejection in construction/codec/shared decisions, AC24-32, v1 class None. Full just qa passed: 690 workspace tests, 83 script tests, 3 doctests; all 56 legacy fixtures byte-identical.
