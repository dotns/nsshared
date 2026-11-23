#![allow(clippy::unwrap_used, clippy::panic)]

use nsshared_control::account::{
    control::{
        BootstrapEnvelope, EnvelopeDirection, EnvelopeExpectation, EnvelopePins, INFO_GET,
        InformationResponse, MACHINE_REGISTRATION_RECEIPT_V2, RegistrationAcceptance,
        RegistrationCondition, RegistrationReceiptAcceptance, RegistrationReceiptAccountIdentity,
        RegistrationReceiptExpectation, RegistrationReceiptKind, RegistrationReceiptRequest,
        RegistrationReceiptResponse, RegistrationRequest,
    },
    node::EnrollmentDecision,
};
use nsshared_testkit::fixture::identity_hex;

#[test]
fn signed_historical_registration_receipt_vectors() {
    let vectors = nsshared_testkit::vectors!("account/control/registration-receipt");
    let issuer = identity_hex("8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394");
    let mut fresh: Option<(RegistrationReceiptResponse, RegistrationCondition, [u8; 16])> = None;
    for vector in vectors.iter().filter(|v| v.get("kind") == "exchange") {
        let name = vector.name();
        let result = vector.get("result");
        let now_seconds = vector.get("now").parse().unwrap();
        let request = BootstrapEnvelope::decode(&vector.hex("request")).unwrap();
        let response = BootstrapEnvelope::decode(&vector.hex("response")).unwrap();
        let original = RegistrationRequest::decode(&vector.hex("registration")).unwrap();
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
        // A recovery vector supplies the staged request, operation and kind only.
        let retained;
        let acceptance = match vector.get("mode") {
            "retained" => {
                retained = RegistrationAcceptance::decode(&vector.hex("acceptance")).unwrap();
                RegistrationReceiptAcceptance::Retained(&retained)
            }
            "initial" => RegistrationReceiptAcceptance::Recover { predecessor: None },
            "transition" => RegistrationReceiptAcceptance::Recover {
                predecessor: Some(&fresh.as_ref().unwrap().0.recovery.acceptance),
            },
            mode => panic!("unknown plan mode {mode}"),
        };
        let kind = match vector.get("expected_kind") {
            "0" => RegistrationReceiptKind::Connector,
            "1" => RegistrationReceiptKind::Gateway,
            kind => panic!("unknown kind {kind}"),
        };
        let machine_id = vector.get("expected_id");
        let receipt = RegistrationReceiptResponse::from_envelope(
            &response,
            &response_expected,
            &request,
            &RegistrationReceiptExpectation {
                operation: vector.hex("operation").try_into().unwrap(),
                original: &original,
                kind,
                machine_id: (machine_id != "-").then_some(machine_id),
                acceptance,
            },
        );
        if result == "response-refused" {
            assert!(receipt.is_err(), "{name}");
            continue;
        }
        let receipt = receipt.unwrap_or_else(|error| panic!("{name}: {error}"));
        let history = receipt.history();
        let decoded = RegistrationReceiptResponse::decode(&response.payload).unwrap();
        assert_eq!(&decoded, history, "{name}");
        assert_eq!(decoded.canonical().unwrap(), response.payload, "{name}");
        assert_eq!(history.recovery.query, read.query, "{name}");
        if vector.get("mode") == "retained" {
            assert_eq!(
                history.recovery.acceptance.canonical().unwrap(),
                vector.hex("acceptance")
            );
        }
        assert_eq!(history.observation.consumed_at, 500);
        assert_eq!(history.account.owner_user_id, [6; 16]);
        assert_eq!(history.kind, kind, "{name}");
        let current = receipt.current_condition(now_seconds);
        assert_eq!(current.is_some(), result == "current", "{name}");
        assert!(
            receipt
                .current_condition(history.observation.recovery_expires_at)
                .is_none(),
            "{name}"
        );
        if name == "fresh" {
            let signed_at = response.unix_seconds;
            assert!(signed_at + 61 < history.observation.recovery_expires_at);
            assert!(receipt.current_condition(signed_at + 60).is_some());
            assert!(receipt.current_condition(signed_at + 61).is_none());
            assert_eq!(history.machine_id, "g-original");
            assert_eq!(
                history.recovery.acceptance.decision,
                EnrollmentDecision::Initial
            );
            assert_eq!(
                history.account.identity,
                RegistrationReceiptAccountIdentity::Directory { identity: [7; 16] }
            );
            fresh = Some((history.clone(), current.unwrap().clone(), request.nonce));
            continue;
        }
        let (before, old_condition, first_nonce) = fresh.as_ref().unwrap();
        match name {
            "retained" | "lost-response" | "revoked" => {
                assert_ne!(&request.nonce, first_nonce);
                assert_eq!(history.recovery, before.recovery);
                assert_eq!(history.account, before.account);
                if result == "current" {
                    assert_eq!(current, Some(old_condition));
                }
            }
            "capability-update" => {
                let condition = current.unwrap();
                assert_eq!(
                    history.recovery.acceptance.decision,
                    EnrollmentDecision::Equal
                );
                assert_eq!(
                    history.recovery.acceptance.enrollment.binding,
                    before.recovery.acceptance.enrollment.binding
                );
                assert_ne!(
                    history.recovery.query.operation,
                    before.recovery.query.operation
                );
                assert_eq!(condition.node_id, old_condition.node_id);
                assert_eq!(
                    condition.activation_generation,
                    old_condition.activation_generation
                );
                assert_ne!(
                    condition.credential_incarnation,
                    old_condition.credential_incarnation
                );
                assert_eq!(history.account, before.account);
            }
            "identity-replacement" => {
                let condition = current.unwrap();
                let source = &history.recovery.acceptance.source_binding.binding;
                let floor = &before.recovery.acceptance.source_binding.binding;
                assert_eq!(
                    history.recovery.acceptance.decision,
                    EnrollmentDecision::IdentityReplacement
                );
                assert_ne!(
                    history.recovery.acceptance.enrollment.binding.identity,
                    before.recovery.acceptance.enrollment.binding.identity
                );
                assert_ne!(
                    history.recovery.acceptance.enrollment.binding.wg_key,
                    before.recovery.acceptance.enrollment.binding.wg_key
                );
                assert_ne!(
                    history.recovery.query.operation,
                    before.recovery.query.operation
                );
                assert_ne!(condition.node_id, old_condition.node_id);
                assert_ne!(
                    condition.credential_incarnation,
                    old_condition.credential_incarnation
                );
                assert_ne!(source.contribution, floor.contribution);
                assert!(source.source_generation > floor.source_generation);
                assert_eq!(history.machine_id, "g-successor");
                assert_eq!(history.account, before.account);
            }
            "local-history" => {
                assert_eq!(
                    history.account.identity,
                    RegistrationReceiptAccountIdentity::Local {
                        network: [3; 16],
                        user: [6; 16],
                    }
                );
                assert_ne!(history.account, before.account);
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
