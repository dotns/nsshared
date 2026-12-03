#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ed25519_dalek::Signer as _;
use nsshared_control::service::{
    Grant, LeaseAcquire, LeaseBatchRefusalAction, MAX_LEASE_MS, Message, MessageBody, Protocols,
    PublisherIncarnation, PublisherNotReady, PublisherState, Resource, Route, ServiceLeaseRef,
    ServiceRef, Snapshot, SnapshotPush,
};
use nsshared_control::{
    account::control::BootstrapEnvelope, account::control::EnvelopeDirection,
    account::control::EnvelopeExpectation, account::control::EnvelopePins,
    account::control::PendingRequest, account::control::SERVICE_CONTROL,
    account::control::ServiceControlBinding, account::control::ServiceControlError,
    account::control::StreamExpectation, account::control::UnaryReply,
    account::control::carried_successor, account::control::validate_reverse_result,
    account::control::validate_stream_event, account::control::validate_unary_reply,
    account::control::validate_unary_request, account::control::validate_unary_request_batch,
    account::publication::PublicationSubscriptionRequest,
};
use nsshared_identity::keys::{IdentityKey, IdentitySecret};
use proptest::prelude::*;

/// The stream binding of the pending request's own session.
fn session_binding(message: &Message) -> ServiceControlBinding {
    ServiceControlBinding {
        nsd_id: message.nsd_id,
        network_id: message.network_id,
        runtime_generation: message.runtime_generation.unwrap_or(1),
        runtime_id: message.runtime_id.unwrap_or([6; 16]),
        authority_epoch: message.authority_epoch.unwrap_or(1),
        session_seq: message.session_seq.unwrap_or(1),
        session_request_id: [7; 16],
    }
}

fn check_carried(
    name: &str,
    carried: Option<&str>,
    pending: &PendingRequest,
    reply: &UnaryReply,
    stream: &StreamExpectation<'_>,
) {
    let result = carried_successor(pending, reply, stream);
    let Some(expected) = carried else {
        assert!(matches!(result, Ok(None)), "{name}: {result:?}");
        return;
    };
    let push = result
        .unwrap_or_else(|e| panic!("{name}: {e:?}"))
        .unwrap_or_else(|| panic!("{name}: no carried successor"));
    assert_eq!(
        push.encode().unwrap(),
        nsshared_testkit::hex::unhex(expected),
        "{name}"
    );
    let mut other = stream.binding.clone();
    other.session_seq += 1;
    let moved = StreamExpectation {
        binding: &other,
        ..*stream
    };
    assert!(carried_successor(pending, reply, &moved).is_err(), "{name}");
    let foreign = StreamExpectation {
        authority: stream.subject,
        ..*stream
    };
    assert!(
        carried_successor(pending, reply, &foreign).is_err(),
        "{name}"
    );
}

#[test]
fn contribution_network_sessions() {
    check_vectors(|name| {
        !name.starts_with("lease-bound-")
            && !name.starts_with("stream-attestation-")
            && !name.starts_with("lease-batch-")
            && !name.starts_with("lease-single-")
    });
}

#[test]
fn batched_lease_requests() {
    check_vectors(|name| name.starts_with("lease-batch-request-"));
}

#[test]
fn batched_lease_replies() {
    check_vectors(|name| {
        name.starts_with("lease-batch-reply-") || name.starts_with("lease-single-reply-")
    });
}

#[test]
fn signed_stream_attestation_requests() {
    check_vectors(|name| name.starts_with("stream-attestation-request-"));
}

#[test]
fn signed_stream_attestation_replies() {
    check_vectors(|name| name.starts_with("stream-attestation-reply-"));
}

#[test]
fn signed_lease_request_bounds() {
    check_vectors(|name| name.starts_with("lease-bound-request-"));
}

#[test]
fn signed_lease_reply_bounds() {
    check_vectors(|name| name.starts_with("lease-bound-reply-"));
}

/// An Unbatch refusal keeps the refusal its reply would otherwise get: an
/// undecodable item, or a decoded reply above the ceiling (`bound`), for
/// another Service, sequence or snapshot (`context`), or out of request order
/// or with a repeated Service (`order`).
fn check_unbatch_cause(
    name: &str,
    cause: Option<&str>,
    result: &Result<UnaryReply, ServiceControlError>,
) {
    let Err(error) = result else {
        assert_eq!(cause, None, "{name}");
        return;
    };
    if error.lease_batch_action().is_none() {
        assert_eq!(cause, None, "{name}");
        return;
    }
    let matched = match (cause, error) {
        (None, ServiceControlError::LeaseBatchItem(_)) => true,
        (Some(cause), ServiceControlError::LeaseBatchReply(inner)) => matches!(
            (cause, &**inner),
            ("bound", ServiceControlError::LeaseBound)
                | ("context", ServiceControlError::Context)
                | ("order", ServiceControlError::Message(_))
        ),
        _ => false,
    };
    assert!(matched, "{name}: {cause:?} {error:?}");
}

fn check_vectors(select: impl Fn(&str) -> bool) {
    let vectors = nsshared_testkit::vectors!("account/control/service-control");
    for v in &vectors {
        if !select(v.name()) {
            continue;
        }
        let node = IdentityKey::from_bytes(&v.hex_array("node")).unwrap();
        let authority = IdentityKey::from_bytes(&v.hex_array("authority")).unwrap();
        let node_pins = EnvelopePins::intersect(&[v.get("node_pin").into()], &[]).unwrap();
        let authority_pins =
            EnvelopePins::intersect(&[v.get("authority_pin").into()], &[]).unwrap();
        let request_expected = EnvelopeExpectation {
            pins: &node_pins,
            direction: EnvelopeDirection::Request,
            recipient: authority,
            kind: SERVICE_CONTROL,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let expected = EnvelopeExpectation {
            pins: &authority_pins,
            direction: EnvelopeDirection::Response,
            recipient: node,
            kind: SERVICE_CONTROL,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let bytes = v.hex("bytes");
        let accepted = v.get("decision") == "accepted";
        let batch = v.opt("batch") == Some("yes");
        match v.get("mode") {
            "subscription" => {
                let value = PublicationSubscriptionRequest::decode(&bytes).unwrap();
                assert_eq!(value.canonical().unwrap(), bytes);
                assert!(value.service_control.is_some());
            }
            "request" => {
                if v.opt("message_valid") == Some("yes") {
                    let envelope = BootstrapEnvelope::decode(&bytes).unwrap();
                    Message::decode(&envelope.payload).unwrap();
                }
                let result = BootstrapEnvelope::decode(&bytes).ok().and_then(|envelope| {
                    if batch {
                        // Batches need the explicit opt-in of an authority that implements them.
                        assert!(
                            PendingRequest::from_envelope(&envelope, &request_expected).is_err(),
                            "{}",
                            v.name()
                        );
                        assert!(
                            validate_unary_request(&envelope, &request_expected).is_err(),
                            "{}",
                            v.name()
                        );
                        let pending =
                            PendingRequest::from_envelope_batch(&envelope, &request_expected);
                        let witnessed = envelope
                            .verify_with_witness(&request_expected)
                            .map_err(ServiceControlError::from)
                            .and_then(|verified| {
                                PendingRequest::from_verified_envelope_batch(&verified)
                            });
                        assert_eq!(
                            format!("{witnessed:?}"),
                            format!("{pending:?}"),
                            "{}",
                            v.name()
                        );
                        let ordinary = validate_unary_request_batch(&envelope, &request_expected);
                        assert_eq!(
                            ordinary.as_ref().ok(),
                            pending.as_ref().ok().map(PendingRequest::message),
                            "{}",
                            v.name()
                        );
                        return ordinary.ok();
                    }
                    let pending = PendingRequest::from_envelope(&envelope, &request_expected);
                    let witnessed = envelope
                        .verify_with_witness(&request_expected)
                        .map_err(ServiceControlError::from)
                        .and_then(|verified| PendingRequest::from_verified_envelope(&verified));
                    assert_eq!(
                        format!("{witnessed:?}"),
                        format!("{pending:?}"),
                        "{}",
                        v.name()
                    );
                    let ordinary = validate_unary_request(&envelope, &request_expected);
                    assert_eq!(
                        ordinary.as_ref().ok(),
                        pending.as_ref().ok().map(PendingRequest::message),
                        "{}",
                        v.name()
                    );
                    ordinary.ok()
                });
                assert_eq!(result.is_some(), accepted, "{}: {result:?}", v.name());
                if let Some(message) = result {
                    let envelope = BootstrapEnvelope::decode(&bytes).unwrap();
                    assert_eq!(message.encode().unwrap(), envelope.payload, "{}", v.name());
                }
            }
            "reply" => {
                let request = BootstrapEnvelope::decode(&v.hex("request")).unwrap();
                let pending = if batch {
                    PendingRequest::from_envelope_batch(&request, &request_expected)
                } else {
                    PendingRequest::from_envelope(&request, &request_expected)
                }
                .unwrap_or_else(|e| panic!("{} request: {e:?}", v.name()));
                assert_eq!(
                    pending.message().encode().unwrap(),
                    request.payload,
                    "{}",
                    v.name()
                );
                let envelope = BootstrapEnvelope::decode(&bytes).unwrap();
                let result = validate_unary_reply(&envelope, &expected, &pending);
                assert_eq!(result.is_ok(), accepted, "{}: {result:?}", v.name());
                assert_eq!(
                    result
                        .as_ref()
                        .err()
                        .and_then(ServiceControlError::lease_batch_action),
                    (v.opt("unbatch") == Some("yes")).then_some(LeaseBatchRefusalAction::Unbatch),
                    "{}: {result:?}",
                    v.name()
                );
                check_unbatch_cause(v.name(), v.opt("unbatch_cause"), &result);
                if v.opt("over_bound") == Some("yes") {
                    let refusal = match &result {
                        Err(ServiceControlError::LeaseBatchReply(cause)) => Some(&**cause),
                        other => other.as_ref().err(),
                    };
                    assert!(
                        matches!(refusal, Some(ServiceControlError::LeaseBound)),
                        "{}",
                        v.name()
                    );
                }
                if let Ok(reply) = result {
                    let binding = session_binding(pending.message());
                    let stream = StreamExpectation {
                        authority,
                        subject: node,
                        binding: &binding,
                    };
                    check_carried(v.name(), v.opt("carried"), &pending, &reply, &stream);
                    match reply {
                        UnaryReply::Receipt => assert_eq!(v.get("outcome"), "receipt"),
                        UnaryReply::Failure(message) => {
                            assert_eq!(v.get("outcome"), "failure");
                            assert_eq!(message.encode().unwrap(), envelope.payload);
                        }
                        UnaryReply::Message(message) => {
                            assert_eq!(v.get("outcome"), "message");
                            assert_eq!(message.encode().unwrap(), envelope.payload);
                        }
                    }
                    let replay = EnvelopeExpectation {
                        previous_acceptance_seconds: Some(100),
                        ..expected
                    };
                    assert!(validate_unary_reply(&envelope, &replay, &pending).is_err());
                    let mut invalid = envelope.clone();
                    invalid.signature[0] ^= 1;
                    assert!(validate_unary_reply(&invalid, &expected, &pending).is_err());
                }
            }
            "event" => {
                let subscription =
                    PublicationSubscriptionRequest::decode(&v.hex("binding")).unwrap();
                let stream = StreamExpectation {
                    authority,
                    subject: node,
                    binding: subscription.service_control.as_ref().unwrap(),
                };
                let data = URL_SAFE_NO_PAD.encode(&bytes);
                if let Some(independent) = v.opt("data") {
                    assert_eq!(data, independent);
                }
                let result = validate_stream_event(SERVICE_CONTROL, &data, &expected, &stream);
                assert_eq!(result.is_ok(), accepted, "{}: {result:?}", v.name());
                if let Ok(message) = result {
                    for runtime in [true, false] {
                        let mut invalid_binding = stream.binding.clone();
                        if runtime {
                            invalid_binding.runtime_id = [0; 16];
                        } else {
                            invalid_binding.session_request_id = [0; 16];
                        }
                        let invalid_stream = StreamExpectation {
                            binding: &invalid_binding,
                            ..stream
                        };
                        assert!(
                            validate_stream_event(
                                SERVICE_CONTROL,
                                &data,
                                &expected,
                                &invalid_stream
                            )
                            .is_err()
                        );
                    }
                    assert_eq!(
                        message.encode().unwrap(),
                        BootstrapEnvelope::decode(&bytes).unwrap().payload
                    );
                    assert!(
                        validate_stream_event("config.stream", &data, &expected, &stream).is_err()
                    );
                    assert!(
                        validate_stream_event(
                            SERVICE_CONTROL,
                            &(data.clone() + "="),
                            &expected,
                            &stream
                        )
                        .is_err()
                    );
                    let replay = EnvelopeExpectation {
                        previous_acceptance_seconds: Some(100),
                        ..expected
                    };
                    assert!(
                        validate_stream_event(SERVICE_CONTROL, &data, &replay, &stream).is_err()
                    );
                }
            }
            "reverse" => {
                let operation = Message::decode(&v.hex("operation")).unwrap();
                let result = Message::decode(&bytes).unwrap();
                assert_eq!(
                    validate_reverse_result(&operation, &result).is_ok(),
                    accepted,
                    "{}",
                    v.name()
                );
            }
            other => panic!("unknown mode {other}"),
        }
    }
}

const NODE: u8 = 1;
const AUTHORITY: u8 = 2;

fn secret(seed: u8) -> IdentitySecret {
    IdentitySecret::from_seed([seed; 32])
}

fn pins(key: IdentityKey) -> EnvelopePins {
    use sha2::{Digest as _, Sha256};
    let x = URL_SAFE_NO_PAD.encode(key.as_bytes());
    let jwk = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}");
    EnvelopePins::intersect(
        &[URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes()))],
        &[],
    )
    .unwrap()
}

fn signed(message: &Message, response: bool) -> BootstrapEnvelope {
    let (from, to) = if response {
        (AUTHORITY, NODE)
    } else {
        (NODE, AUTHORITY)
    };
    let mut envelope = BootstrapEnvelope {
        direction: if response {
            EnvelopeDirection::Response
        } else {
            EnvelopeDirection::Request
        },
        signer: secret(from).public(),
        recipient: Some(secret(to).public()),
        kind: SERVICE_CONTROL.into(),
        unix_seconds: 100,
        nonce: [9; 16],
        payload: message.encode().unwrap(),
        signature: [0; 64],
    };
    sign(&mut envelope, from);
    envelope
}

fn sign(envelope: &mut BootstrapEnvelope, signer: u8) {
    envelope.signature = secret(signer)
        .signing_key()
        .sign(&envelope.signing_input().unwrap())
        .to_bytes();
}

#[test]
fn verified_pending_request_enforces_service_context() {
    let message = acquire(1);
    let correct = signed(&message, false);
    let pins = pins(correct.signer);
    let recipient = correct.recipient.unwrap();
    let mut wrong_direction = correct.clone();
    wrong_direction.direction = EnvelopeDirection::Response;
    let mut wrong_kind = correct.clone();
    wrong_kind.kind = "config.snapshot".into();
    let mut missing_recipient = correct;
    missing_recipient.recipient = None;
    let wrong_subject = signed(
        &Message {
            subject_identity: *recipient.as_bytes(),
            ..message
        },
        false,
    );
    for mut envelope in [
        wrong_direction,
        wrong_kind,
        missing_recipient,
        wrong_subject,
    ] {
        sign(&mut envelope, NODE);
        let expected = EnvelopeExpectation {
            pins: &pins,
            direction: envelope.direction,
            recipient,
            kind: &envelope.kind,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let verified = envelope.verify_with_witness(&expected).unwrap();
        assert!(matches!(
            PendingRequest::from_verified_envelope(&verified),
            Err(ServiceControlError::Context)
        ));
        assert!(matches!(
            PendingRequest::from_envelope(&envelope, &expected),
            Err(ServiceControlError::Context)
        ));
    }
}

#[test]
fn verified_pending_request_retains_the_complete_floor() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("../../vectors/service/floor.json")).unwrap();
    let encoded = nsshared_testkit::hex::unhex(vectors["message_cbor"].as_str().unwrap());
    let floor = nsshared_control::service::FloorReportMessage::decode(&encoded).unwrap();
    let mut context = floor.context().clone();
    context.subject_identity = *secret(NODE).public().as_bytes();
    let MessageBody::ReportReplace(body) = &mut context.body else {
        panic!("expected report.replace fixture");
    };
    body.report.publisher_identity = context.subject_identity;
    let content = &floor.report().report;
    let floor = context
        .clone()
        .with_floor(content.metadata.clone(), content.exit_profiles.clone())
        .unwrap();
    let mut envelope = signed(&context, false);
    envelope.payload = floor.encode().unwrap();
    sign(&mut envelope, NODE);
    let pins = pins(envelope.signer);
    let expected = EnvelopeExpectation {
        pins: &pins,
        direction: EnvelopeDirection::Request,
        recipient: envelope.recipient.unwrap(),
        kind: SERVICE_CONTROL,
        now_seconds: 100,
        previous_acceptance_seconds: None,
    };
    let verified = envelope.verify_with_witness(&expected).unwrap();
    let pending = PendingRequest::from_verified_envelope(&verified).unwrap();
    assert_eq!(
        pending,
        PendingRequest::from_envelope(&envelope, &expected).unwrap()
    );
    assert_eq!(pending.message(), &context);
    assert_eq!(pending.floor_report(), Some(&floor));
}

fn service(id: u8) -> ServiceRef {
    ServiceRef {
        nsd_id: [3; 16],
        network_id: [4; 16],
        service_id: [id; 16],
    }
}

fn head(revision: u64, state: PublisherState, id: u8, generation: u64) -> Snapshot {
    let both = Protocols {
        tcp: true,
        udp: true,
    };
    Snapshot {
        target_identity: *secret(NODE).public().as_bytes(),
        nsd_id: [3; 16],
        network_id: [4; 16],
        snapshot_revision: revision,
        resources: vec![Resource {
            service_ref: service(id),
            service_label: "web".into(),
            publisher_identity: [16; 32],
            listener_revision: 1,
            intent_digest: [8; 32],
            port: 40_001,
            protocols: both,
            node6: [17; 16],
        }],
        routes: vec![Route {
            service_ref: service(id),
            destination_identity: [16; 32],
            destination_node6: [17; 16],
            port: 40_001,
            publisher_state: state,
            publisher_incarnation: PublisherIncarnation {
                runtime_id: [18; 16],
                generation,
            },
        }],
        grants: vec![Grant {
            service_ref: service(id),
            consumer_identity: *secret(NODE).public().as_bytes(),
            allowed_protocols: both,
            policy_version: 1,
            policy_digest: [8; 32],
        }],
        listeners: vec![],
        withdrawals: vec![],
    }
}

fn acquire(revision: u64) -> Message {
    Message {
        nsd_id: [3; 16],
        network_id: [4; 16],
        subject_identity: *secret(NODE).public().as_bytes(),
        runtime_generation: Some(1),
        runtime_id: Some([6; 16]),
        authority_epoch: Some(2),
        request_id: [7; 16],
        session_seq: Some(3),
        body: MessageBody::LeaseAcquire(LeaseAcquire {
            max_lease_ms: MAX_LEASE_MS,
            stream_attestation: None,
            consumer_seq: 1,
            snapshot_revision: revision,
            snapshot_digest: [8; 32],
            services: vec![ServiceLeaseRef {
                service_ref: service(11),
                listener_revision: 1,
                intent_digest: [8; 32],
            }],
        }),
    }
}

proptest! {
    /// A carried head is admitted exactly when it is strictly newer than the
    /// acquire proof and names a waiting successor for the refused Service.
    /// The derived push is the stream message on the acquire's session.
    #[test]
    fn carried_successor_correlates_with_the_refused_acquire(
        proof in 1_u64..16,
        revision in 1_u64..16,
        waiting in any::<bool>(),
        same_service in any::<bool>(),
        generation in 1_u64..u64::MAX,
    ) {
        let node = secret(NODE).public();
        let authority = secret(AUTHORITY).public();
        let (node_pins, authority_pins) = (pins(node), pins(authority));
        let request = acquire(proof);
        let state = if waiting {
            PublisherState::WaitingSuccessor
        } else {
            PublisherState::Ready
        };
        let successor = head(revision, state, if same_service { 11 } else { 12 }, generation);
        let reply = Message {
            session_seq: None,
            body: MessageBody::PublisherNotReady(PublisherNotReady {
                successor: SnapshotPush { snapshot: successor.clone() },
            }),
            ..request.clone()
        };
        let request_expected = EnvelopeExpectation {
            pins: &node_pins,
            direction: EnvelopeDirection::Request,
            recipient: authority,
            kind: SERVICE_CONTROL,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let pending = PendingRequest::from_envelope(&signed(&request, false), &request_expected)
            .unwrap();
        let expected = EnvelopeExpectation {
            pins: &authority_pins,
            direction: EnvelopeDirection::Response,
            recipient: node,
            kind: SERVICE_CONTROL,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let result = validate_unary_reply(&signed(&reply, true), &expected, &pending);
        let admitted = revision > proof && waiting && same_service;
        prop_assert_eq!(result.is_ok(), admitted, "{:?}", result);
        if let Ok(reply) = result {
            let binding = session_binding(&request);
            let stream = StreamExpectation { authority, subject: node, binding: &binding };
            let push = carried_successor(&pending, &reply, &stream).unwrap().unwrap();
            prop_assert_eq!(&push.body, &MessageBody::SnapshotPush(SnapshotPush { snapshot: successor }));
            prop_assert_eq!(Message::decode(&push.encode().unwrap()).unwrap(), push.clone());
            prop_assert_eq!(
                Message { body: request.body.clone(), ..push },
                request
            );
        }
    }
}

/// A Service-specific code answering a whole batch would fan one Service's
/// refusal out to every Service; such a reply carries no verdict.
#[test]
fn item_only_codes_never_fail_a_whole_batch() {
    let vectors = nsshared_testkit::vectors!("account/control/service-control");
    let mut checked = 0;
    let mut accepted = Vec::new();
    for v in vectors.iter().filter(|v| {
        v.name()
            .starts_with("lease-batch-reply-item-code-as-error-")
    }) {
        let node = IdentityKey::from_bytes(&v.hex_array("node")).unwrap();
        let authority = IdentityKey::from_bytes(&v.hex_array("authority")).unwrap();
        let node_pins = EnvelopePins::intersect(&[v.get("node_pin").into()], &[]).unwrap();
        let authority_pins =
            EnvelopePins::intersect(&[v.get("authority_pin").into()], &[]).unwrap();
        let request_expected = EnvelopeExpectation {
            pins: &node_pins,
            direction: EnvelopeDirection::Request,
            recipient: authority,
            kind: SERVICE_CONTROL,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let expected = EnvelopeExpectation {
            pins: &authority_pins,
            direction: EnvelopeDirection::Response,
            recipient: node,
            kind: SERVICE_CONTROL,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let request = BootstrapEnvelope::decode(&v.hex("request")).unwrap();
        let pending = PendingRequest::from_envelope_batch(&request, &request_expected).unwrap();
        let reply = BootstrapEnvelope::decode(&v.hex("bytes")).unwrap();
        checked += 1;
        if validate_unary_reply(&reply, &expected, &pending).is_ok() {
            accepted.push(v.name().to_owned());
        }
    }
    assert_eq!(checked, 7);
    assert!(
        accepted.is_empty(),
        "accepted as whole-batch failures: {accepted:?}"
    );
}
