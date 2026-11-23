# 20261123-1546-registration-receipt-exchange Shared registration receipt exchange

- **status**: completed
- **createdAt**: 2026-11-23 15:46
- **approvedAt**: 2026-11-23 15:46
- **relatedTask**: 20261123-1545-registration-receipt-exchange

## Context

The gateway supplies a signed installation key, an approved operation locator and a shared recovery query on the original named-map carrier. NSD looks up the consumed operation and copies the original signed acceptance, Account and registration condition from the saved result. It observes current authority separately. Gateway recovery compares Account context against an independently retained predecessor, including across restarts.

## Proposal

Add machine.registration_receipt.v2 to the existing confidential BootstrapEnvelope endpoint and advertise that exact token in signed info.get. Use schema 1 request and response arrays, with the original canonical RegistrationRecoveryQuery and RegistrationRecoveryAttachment. Bind the carrier to the pinned NSD, the staged installation and a fresh correlated nonce. Parse the canonical registration condition, normalized Account context and unsigned seconds for consumption, authority observation and exclusive recovery expiry. Preserve verifiable revoked history without returning a current condition. The producer and callers keep their current acceptance, lifecycle, source floor and custody checks.

## Risks

Historical acceptance bytes must remain exact and must never become current admission. Cross-carrier negotiation must require authenticated information. A restarted or rolled-back gateway must preserve the predecessor Account bytes even when comparing their normalized value on the new route.

## Scope

Shared contract, codec, independent signed vectors and pdev verification. Prepare 0.25.0 on a branch for review. The NSD producer and gateway switch are separate deliveries.

## Alternatives

Retaining the old receipt codec in a gateway crate would keep the predecessor protocol live. Option B chooses the shared carrier. Typed Account equality compares the normalized predecessor fields while the original journal bytes remain readable by old binaries.

## Annotations

The 2026-11-23 owner decision and implementation dispatch approve step one of option B and allow either a versioned predecessor Account encoding or defined normalized equivalence.

The contract review requires the registered kind and public machine locator in
the signed result, freshness at each current-condition use and a recovery mode
that verifies against durable predecessor facts. The staged plan supplies the
operation, request and expected kind. Previously accepted custody supplies the
source floors and the contribution that a replacement must retire. NSD assigns
the new machine locator and source tuple, so recovery compares an independent
public ID when one exists and validates the new signed tuple against the
retained bounds and transition.
