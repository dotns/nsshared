#![allow(clippy::unwrap_used, clippy::panic)]

use nsshared_control::account::{
    control::{
        BootstrapEnvelope, EnvelopeDirection, EnvelopeExpectation, EnvelopePins, INFO_GET,
        InformationResponse, MACHINE_REGISTRATION_RECEIPT_V2, RegistrationAcceptance,
        RegistrationReceiptAccountIdentity, RegistrationReceiptRequest,
        RegistrationReceiptResponse, RegistrationRecoveryExpectation, RegistrationRequest,
    },
    node::{EnrollmentDecision, RebindAuthorization},
};
use nsshared_testkit::fixture::identity_hex;

#[test]
fn signed_historical_registration_receipt_vectors() {
    let vectors = nsshared_testkit::vectors!("account/control/registration-receipt");
    let issuer = BootstrapEnvelope::decode(&vectors[0].hex("response"))
        .unwrap()
        .signer;
    let mut fresh = None;
    for vector in vectors.iter().filter(|v| v.get("kind") == "exchange") {
        let name = vector.name();
        let result = vector.get("result");
        let now_seconds = vector.get("now").parse().unwrap();
        let request = BootstrapEnvelope::decode(&vector.hex("request")).unwrap();
        let response = BootstrapEnvelope::decode(&vector.hex("response")).unwrap();
        let original = RegistrationRequest::decode(&vector.hex("registration")).unwrap();
        let retained = RegistrationAcceptance::decode(&vector.hex("acceptance")).unwrap();
        let installation = original.enrollment.binding.identity;
        let request_pins =
            EnvelopePins::intersect(&[vector.get("installation_pin").into()], &[]).unwrap();
        let request_expected = EnvelopeExpectation {
            pins: &request_pins,
            direction: EnvelopeDirection::Request,
            recipient: issuer,
            kind: MACHINE_REGISTRATION_RECEIPT_V2,
            now_seconds,
            previous_acceptance_seconds: (name == "request-replay").then_some(now_seconds),
        };
        let read = RegistrationReceiptRequest::from_envelope(
            &request,
            &request_expected,
            vector.hex("nsd").try_into().unwrap(),
        );
        if result == "request-refused" {
            assert!(read.is_err(), "{name}");
            continue;
        }
        let read = read.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(read.canonical().unwrap(), request.payload, "{name}");
        assert_eq!(request.canonical().unwrap(), vector.hex("request"));
        assert_eq!(response.canonical().unwrap(), vector.hex("response"));
        assert_eq!(request.signer, installation);

        let response_pins =
            EnvelopePins::intersect(&[vector.get("issuer_pin").into()], &[]).unwrap();
        let response_expected = EnvelopeExpectation {
            pins: &response_pins,
            direction: EnvelopeDirection::Response,
            recipient: installation,
            kind: MACHINE_REGISTRATION_RECEIPT_V2,
            now_seconds,
            previous_acceptance_seconds: (name == "response-replay").then_some(now_seconds),
        };
        let retained_source = &retained.source_binding.binding;
        let retained = (!matches!(
            name,
            "lost-response" | "capability-update" | "identity-replacement"
        ))
        .then_some(&retained);
        let receipt = RegistrationReceiptResponse::from_envelope(
            &response,
            &response_expected,
            &request,
            &original,
            retained,
        );
        if result == "response-refused" {
            assert!(receipt.is_err(), "{name}");
            continue;
        }
        let receipt = receipt.unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(receipt.canonical().unwrap(), response.payload, "{name}");
        assert_eq!(receipt.recovery.query, read.query, "{name}");
        assert_eq!(
            receipt.recovery.acceptance.canonical().unwrap(),
            vector.hex("acceptance"),
            "{name}"
        );
        assert_eq!(receipt.consumed_at, 500);
        assert_eq!(receipt.account.owner_user_id, [6; 16]);
        assert_eq!(
            receipt.current_condition(now_seconds).is_some(),
            result == "current",
            "{name}"
        );
        assert!(
            receipt
                .current_condition(receipt.recovery_expires_at)
                .is_none(),
            "{name}"
        );
        let committed =
            fresh
                .as_ref()
                .and_then(|(before, _): &(RegistrationReceiptResponse, _)| {
                    matches!(name, "capability-update" | "identity-replacement")
                        .then_some(&before.recovery.acceptance.enrollment.binding)
                });
        assert_eq!(
            receipt
                .recovery
                .validate(&RegistrationRecoveryExpectation {
                    query: &read.query,
                    request: &original,
                    committed,
                    rebind: RebindAuthorization::Denied,
                    source: retained_source,
                    epoch_floor: 2,
                    generation_floor: 3,
                })
                .unwrap(),
            receipt.recovery.acceptance.decision,
            "{name}",
        );
        if name == "fresh" {
            assert_eq!(
                receipt.recovery.acceptance.decision,
                EnrollmentDecision::Initial
            );
            assert_eq!(
                receipt.account.identity,
                RegistrationReceiptAccountIdentity::Directory { identity: [7; 16] }
            );
            fresh = Some((receipt, request.nonce));
            continue;
        }
        let (before, first_nonce) = fresh.as_ref().unwrap();
        match name {
            "retained" | "lost-response" | "revoked" => {
                assert_ne!(&request.nonce, first_nonce);
                assert_eq!(receipt.recovery, before.recovery);
                assert_eq!(receipt.condition, before.condition);
                assert_eq!(receipt.account, before.account);
            }
            "capability-update" => {
                assert_eq!(
                    receipt.recovery.acceptance.decision,
                    EnrollmentDecision::Equal
                );
                assert_eq!(
                    receipt.recovery.acceptance.enrollment.binding,
                    before.recovery.acceptance.enrollment.binding
                );
                assert_ne!(
                    receipt.recovery.query.operation,
                    before.recovery.query.operation
                );
                assert_eq!(receipt.condition.node_id, before.condition.node_id);
                assert_eq!(
                    receipt.condition.activation_generation,
                    before.condition.activation_generation
                );
                assert_ne!(
                    receipt.condition.credential_incarnation,
                    before.condition.credential_incarnation
                );
                assert_eq!(receipt.account, before.account);
            }
            "identity-replacement" => {
                assert_eq!(
                    receipt.recovery.acceptance.decision,
                    EnrollmentDecision::IdentityReplacement
                );
                assert_ne!(
                    receipt.recovery.acceptance.enrollment.binding.identity,
                    before.recovery.acceptance.enrollment.binding.identity
                );
                assert_ne!(
                    receipt.recovery.acceptance.enrollment.binding.wg_key,
                    before.recovery.acceptance.enrollment.binding.wg_key
                );
                assert_ne!(
                    receipt.recovery.query.operation,
                    before.recovery.query.operation
                );
                assert_ne!(receipt.condition, before.condition);
                assert_eq!(receipt.account, before.account);
            }
            "local-history" => {
                assert_eq!(
                    receipt.account.identity,
                    RegistrationReceiptAccountIdentity::Local {
                        network: [3; 16],
                        user: [6; 16],
                    }
                );
                assert_ne!(receipt.account, before.account);
            }
            _ => {}
        }
    }
}

#[test]
fn signed_information_negotiates_the_additive_route() {
    let vectors = nsshared_testkit::vectors!("account/control/registration-receipt");
    let node = identity_hex("8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c");
    for vector in vectors.iter().filter(|v| v.get("kind") == "info") {
        let envelope = BootstrapEnvelope::decode(&vector.hex("bytes")).unwrap();
        let pins = EnvelopePins::intersect(&[vector.get("pin").into()], &[]).unwrap();
        envelope
            .verify(&EnvelopeExpectation {
                pins: &pins,
                direction: EnvelopeDirection::Response,
                recipient: node,
                kind: INFO_GET,
                now_seconds: 501,
                previous_acceptance_seconds: None,
            })
            .unwrap();
        let info = InformationResponse::decode(&envelope.payload).unwrap();
        assert_eq!(
            info.capabilities
                .iter()
                .any(|token| token == MACHINE_REGISTRATION_RECEIPT_V2),
            vector.name() == "shared-info",
        );
        assert_eq!(info.canonical().unwrap(), envelope.payload);
    }
}
