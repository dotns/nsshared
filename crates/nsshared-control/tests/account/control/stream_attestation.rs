//! Once-per-stream runtime attestation: heartbeat references, refusals and the stream check.
#![allow(clippy::unwrap_used, clippy::panic)]
use nsshared_control::account::{AccountError, control::*};
use nsshared_control::service::{
    LeaseRefusalAction, Message, MessageBody, STREAM_ATTESTATION_CAPABILITY,
    STREAM_ATTESTATION_STALE, STREAM_NOT_ATTESTED, StreamAttestationRef, classify_lease_refusal,
};
use nsshared_identity::keys::IdentityKey;

fn vector(group: &[nsshared_testkit::vectors::Vector], name: &str) -> Vec<u8> {
    group
        .iter()
        .find(|v| v.name() == name)
        .unwrap_or_else(|| panic!("missing vector {name}"))
        .hex("bytes")
}

fn other_identity() -> IdentityKey {
    IdentityKey::from_bytes(
        &ed25519_dalek::SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap()
}

fn attested_heartbeat() -> NodeHeartbeatRequest {
    let vectors = nsshared_testkit::vectors!("account/control/stream-attestation");
    NodeHeartbeatRequest::decode(&vector(&vectors, "attested")).unwrap()
}

#[test]
fn heartbeat_reference_uses_the_eight_item_form() {
    let vectors = nsshared_testkit::vectors!("account/control/stream-attestation");
    let mut accepted = 0;
    for v in vectors.iter().filter(|v| v.get("kind") == "heartbeat") {
        let bytes = v.hex("bytes");
        let decoded = NodeHeartbeatRequest::decode(&bytes);
        match (v.get("error"), &decoded) {
            ("none", Ok(request)) => {
                accepted += 1;
                assert_eq!(request.canonical().unwrap(), bytes, "{}", v.name());
                assert_eq!(
                    request.stream_attestation,
                    Some(StreamAttestationRef {
                        bind_id: [10; 16],
                        declaration_seq: 11,
                    }),
                    "{}",
                    v.name()
                );
            }
            ("cbor", Err(AccountError::Cbor(_))) | ("field", Err(AccountError::Field)) => {}
            (expected, result) => panic!("{}: expected {expected}, got {result:?}", v.name()),
        }
    }
    assert_eq!(accepted, 3);

    // Removing the reference restores the legacy forms byte for byte.
    let legacy = nsshared_testkit::vectors!("account/control/node-liveness");
    for name in ["node.heartbeat-0", "udp-true", "observations-all"] {
        let bytes = vector(&legacy, name);
        let request = NodeHeartbeatRequest::decode(&bytes).unwrap();
        assert_eq!(request.stream_attestation, None);
        let mut attested = request.clone();
        attested.stream_attestation = Some(StreamAttestationRef {
            bind_id: [10; 16],
            declaration_seq: 11,
        });
        let encoded = attested.canonical().unwrap();
        assert_eq!(encoded[0], 0x88, "{name}");
        assert_eq!(NodeHeartbeatRequest::decode(&encoded).unwrap(), attested);
        attested.stream_attestation = None;
        assert_eq!(attested.canonical().unwrap(), bytes, "{name}");
    }

    let mut invalid = attested_heartbeat();
    invalid.stream_attestation = Some(StreamAttestationRef {
        bind_id: [0; 16],
        declaration_seq: 11,
    });
    assert!(matches!(invalid.canonical(), Err(AccountError::Field)));
    invalid.stream_attestation = Some(StreamAttestationRef {
        bind_id: [10; 16],
        declaration_seq: 0,
    });
    assert!(matches!(invalid.canonical(), Err(AccountError::Field)));
}

#[test]
fn heartbeat_attestation_refusal_is_typed_and_correlated() {
    let vectors = nsshared_testkit::vectors!("account/control/stream-attestation");
    let unattested = NodeHeartbeatRequest::decode(&vector(
        &nsshared_testkit::vectors!("account/control/node-liveness"),
        "node.heartbeat-0",
    ))
    .unwrap();
    let mut pending = attested_heartbeat();
    // The refusal vectors share the legacy heartbeat's membership, fence and ID.
    pending.scope = unattested.scope.clone();
    pending.fence = unattested.fence.clone();
    pending.heartbeat = unattested.heartbeat.clone();
    let mut accepted = 0;
    for v in vectors.iter().filter(|v| v.get("kind") == "refusal") {
        let bytes = v.hex("bytes");
        let decoded = NodeLivenessRefusal::decode(&bytes);
        assert_eq!(
            decoded.is_ok(),
            v.get("expect") == "accept",
            "{}: {decoded:?}",
            v.name()
        );
        let Ok(refusal) = decoded else { continue };
        accepted += 1;
        assert_eq!(refusal.canonical().unwrap(), bytes);
        assert_eq!(refusal.operation, NodeLivenessOperation::Heartbeat);
        assert_eq!(refusal.code, NodeLivenessRefusalCode::AttestationRequired);
        assert_eq!(refusal.code.as_str(), v.get("code"));
        assert_eq!(refusal.reason.as_str(), v.get("reason"));
        assert_eq!(refusal.code.http_status(), 409);
        assert_eq!(
            classify_lease_refusal(refusal.code.as_str()),
            LeaseRefusalAction::Retry
        );
        refusal.validate_for_heartbeat(&pending).unwrap();
        // Only a heartbeat that named an attestation can receive this refusal.
        assert!(matches!(
            refusal.validate_for_heartbeat(&unattested),
            Err(AccountError::Field)
        ));
        let mut posture = refusal.clone();
        posture.operation = NodeLivenessOperation::Posture;
        assert!(matches!(posture.canonical(), Err(AccountError::Field)));
    }
    assert_eq!(accepted, 2);

    let mut checked = 0;
    for v in vectors
        .iter()
        .filter(|v| v.get("kind") == "refusal-envelope")
    {
        let envelope = BootstrapEnvelope::decode(&v.hex("bytes")).unwrap();
        let pins = EnvelopePins::intersect(&[v.get("pin").into()], &[]).unwrap();
        let context = NodeReportContext {
            scope: pending.scope.clone(),
            subject: IdentityKey::from_bytes(&v.hex_array("subject")).unwrap(),
            authority: IdentityKey::from_bytes(&v.hex_array("authority")).unwrap(),
        };
        let expected = EnvelopeExpectation {
            pins: &pins,
            direction: EnvelopeDirection::Response,
            recipient: context.subject,
            kind: v.get("operation"),
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        let nonce = v.hex_array("nonce");
        let refusal = context
            .validate_liveness_refusal(&envelope, &expected, nonce, 409)
            .unwrap();
        refusal.validate_for_heartbeat(&pending).unwrap();
        assert!(
            context
                .validate_liveness_refusal(&envelope, &expected, nonce, 403)
                .is_err()
        );
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn stream_attestation_refusals_retry_after_attesting_again() {
    for code in [
        STREAM_NOT_ATTESTED,
        STREAM_ATTESTATION_STALE,
        "attestation_required",
    ] {
        assert_eq!(classify_lease_refusal(code), LeaseRefusalAction::Retry);
    }
    assert_eq!(
        STREAM_ATTESTATION_CAPABILITY,
        "service_stream_attestation.v1"
    );
    assert_eq!(
        StreamAttestationRefusal::NotAttested.service_code(),
        STREAM_NOT_ATTESTED
    );
    assert_eq!(
        StreamAttestationRefusal::Stale.service_code(),
        STREAM_ATTESTATION_STALE
    );
    assert_eq!(
        StreamAttestationRefusal::NotAttested.liveness_reason(),
        NodeLivenessRefusalReason::StreamNotAttested
    );
    assert_eq!(
        StreamAttestationRefusal::Stale.liveness_reason(),
        NodeLivenessRefusalReason::AttestationStale
    );
}

fn declaration(name: &str) -> RuntimeDeclarationRequestV2 {
    let vectors = nsshared_testkit::vectors!("account/control/runtime-declaration");
    let v = vectors
        .iter()
        .find(|v| v.name() == "same-fence-lapsed-rebind")
        .unwrap();
    RuntimeDeclarationRequestV2::decode(&BootstrapEnvelope::decode(&v.hex(name)).unwrap().payload)
        .unwrap()
}

#[test]
fn stream_check_names_the_current_bind_and_committed_declaration() {
    let current = declaration("current_declaration");
    let subject = current.declaration.binding.identity;
    let receipt = RuntimeDeclarationAccepted::for_request_v2(&current).unwrap();
    let stream = StreamAttestation::accepted(subject, &current, &receipt).unwrap();
    assert_eq!(
        stream.reference(),
        StreamAttestationRef {
            bind_id: current.bind_id,
            declaration_seq: current.declaration.declaration_seq,
        }
    );
    let runtime = AttestedRuntime {
        subject: &subject,
        scope: &current.declaration.scope,
        fence: &current.declaration.fence,
    };
    let live = CurrentBind {
        bind_id: current.bind_id,
        declaration: Some(&receipt),
    };
    let reference = stream.reference();
    StreamAttestation::check(Some(&stream), reference, runtime, live).unwrap();

    use StreamAttestationRefusal::{NotAttested, Stale};
    assert_eq!(
        StreamAttestation::check(None, reference, runtime, live),
        Err(NotAttested)
    );
    let other = other_identity();
    let mut scope = current.declaration.scope.clone();
    scope.network_id[0] ^= 1;
    let mut fences = vec![current.declaration.fence.clone(); 3];
    fences[0].runtime_id[0] ^= 1;
    fences[1].runtime_generation += 1;
    fences[2].authority_epoch += 1;
    let mut mismatches = vec![
        AttestedRuntime {
            subject: &other,
            ..runtime
        },
        AttestedRuntime {
            scope: &scope,
            ..runtime
        },
    ];
    mismatches.extend(
        fences
            .iter()
            .map(|fence| AttestedRuntime { fence, ..runtime }),
    );
    for changed in mismatches {
        assert_eq!(
            StreamAttestation::check(Some(&stream), reference, changed, live),
            Err(NotAttested),
            "{changed:?}"
        );
    }
    // A reference the stream did not attest, such as a newer declaration sent
    // on another stream, needs an attestation on this stream.
    for changed in [
        StreamAttestationRef {
            declaration_seq: reference.declaration_seq + 1,
            ..reference
        },
        StreamAttestationRef {
            bind_id: [21; 16],
            ..reference
        },
    ] {
        assert_eq!(
            StreamAttestation::check(Some(&stream), changed, runtime, live),
            Err(NotAttested)
        );
    }
    // A replacement bind, a newer committed declaration or a cleared one
    // makes the stream's attestation stale.
    let newer = RuntimeDeclarationAccepted {
        declaration_seq: receipt.declaration_seq + 1,
        request_digest: [1; 32],
    };
    for changed in [
        CurrentBind {
            bind_id: [21; 16],
            ..live
        },
        CurrentBind {
            declaration: Some(&newer),
            ..live
        },
        CurrentBind {
            declaration: None,
            ..live
        },
    ] {
        assert_eq!(
            StreamAttestation::check(Some(&stream), reference, runtime, changed),
            Err(Stale),
            "{changed:?}"
        );
    }
}

#[test]
fn stream_record_requires_the_exact_committed_receipt() {
    let current = declaration("current_declaration");
    let subject = current.declaration.binding.identity;
    let receipt = RuntimeDeclarationAccepted::for_request_v2(&current).unwrap();
    let mut wrong = receipt.clone();
    wrong.request_digest[0] ^= 1;
    assert!(matches!(
        StreamAttestation::accepted(subject, &current, &wrong),
        Err(ExchangeError::Binding)
    ));
    // The legacy digest domain does not name the v2 request and its bind.
    let legacy = RuntimeDeclarationAccepted::for_request(&current.declaration).unwrap();
    assert!(StreamAttestation::accepted(subject, &current, &legacy).is_err());
    let other = other_identity();
    assert!(StreamAttestation::accepted(other, &current, &receipt).is_err());
}

#[test]
fn lease_requests_carry_the_reference_only_with_the_long_ceiling() {
    let vectors = nsshared_testkit::vectors!("account/control/service-control");
    for kind in ["lease.acquire", "listener.ready", "lease.refresh"] {
        let envelope = BootstrapEnvelope::decode(&vector(
            &vectors,
            &format!("stream-attestation-request-{kind}-valid"),
        ))
        .unwrap();
        let message = Message::decode(&envelope.payload).unwrap();
        let (bound, attestation) = match &message.body {
            MessageBody::LeaseAcquire(body) => (body.max_lease_ms, body.stream_attestation),
            MessageBody::ListenerReady(body) | MessageBody::LeaseRefresh(body) => {
                (body.max_lease_ms, body.stream_attestation)
            }
            body => panic!("{kind}: {body:?}"),
        };
        assert_eq!(bound, 120_000, "{kind}");
        assert_eq!(
            attestation,
            Some(StreamAttestationRef {
                bind_id: [90; 16],
                declaration_seq: 5,
            }),
            "{kind}"
        );
        assert_eq!(message.encode().unwrap(), envelope.payload);
        let mut legacy = message.clone();
        match &mut legacy.body {
            MessageBody::LeaseAcquire(body) => body.max_lease_ms = 30_000,
            MessageBody::ListenerReady(body) | MessageBody::LeaseRefresh(body) => {
                body.max_lease_ms = 30_000;
            }
            _ => unreachable!(),
        }
        assert!(legacy.encode().is_err(), "{kind}");
        let mut zero = message.clone();
        match &mut zero.body {
            MessageBody::LeaseAcquire(body) => {
                body.stream_attestation.as_mut().unwrap().bind_id = [0; 16]
            }
            MessageBody::ListenerReady(body) | MessageBody::LeaseRefresh(body) => {
                body.stream_attestation.as_mut().unwrap().declaration_seq = 0;
            }
            _ => unreachable!(),
        }
        assert!(zero.encode().is_err(), "{kind}");
    }
}

#[test]
fn re_attestation_is_bounded_to_once_per_request_per_stream() {
    use StreamAttestationRefusal::{NotAttested, Stale};
    use StreamRefusalResponse::{AttestAndRetry, PerOperation};

    assert_eq!(
        StreamAttestationRefusal::from_service_code(STREAM_NOT_ATTESTED),
        Some(NotAttested)
    );
    assert_eq!(
        StreamAttestationRefusal::from_service_code(STREAM_ATTESTATION_STALE),
        Some(Stale)
    );
    for code in [
        "stale-session",
        "publisher-not-ready",
        "attestation_required",
        "",
    ] {
        assert_eq!(StreamAttestationRefusal::from_service_code(code), None);
    }
    assert_eq!(
        StreamAttestationRefusal::from_liveness(
            NodeLivenessRefusalCode::AttestationRequired,
            NodeLivenessRefusalReason::StreamNotAttested
        ),
        Some(NotAttested)
    );
    assert_eq!(
        StreamAttestationRefusal::from_liveness(
            NodeLivenessRefusalCode::AttestationRequired,
            NodeLivenessRefusalReason::AttestationStale
        ),
        Some(Stale)
    );
    assert_eq!(
        StreamAttestationRefusal::from_liveness(
            NodeLivenessRefusalCode::RuntimeRebindRequired,
            NodeLivenessRefusalReason::LeaseElapsed
        ),
        None
    );
    for refusal in [NotAttested, Stale] {
        assert_eq!(
            StreamAttestationRefusal::from_service_code(refusal.service_code()),
            Some(refusal)
        );
        assert_eq!(
            StreamAttestationRefusal::from_liveness(
                NodeLivenessRefusalCode::AttestationRequired,
                refusal.liveness_reason()
            ),
            Some(refusal)
        );
    }

    let context = |attested_unchanged, reattested_for_request| StreamRefusalContext {
        attested_unchanged,
        reattested_for_request,
    };
    // The full decision table.
    for (refusal, attested_unchanged, reattested, expected) in [
        (NotAttested, true, false, PerOperation),
        (NotAttested, false, false, AttestAndRetry),
        (NotAttested, true, true, PerOperation),
        (NotAttested, false, true, PerOperation),
        (Stale, true, false, AttestAndRetry),
        (Stale, false, false, AttestAndRetry),
        (Stale, true, true, PerOperation),
        (Stale, false, true, PerOperation),
    ] {
        assert_eq!(
            refusal.caller_response(context(attested_unchanged, reattested)),
            expected,
            "{refusal:?} {attested_unchanged} {reattested}"
        );
    }

    // A pooled path that never keeps the attestation: the first refusal after
    // a successful attestation already ends references on the stream, so it
    // costs at most one extra request and no re-attestation.
    assert_eq!(
        NotAttested.caller_response(context(true, false)),
        PerOperation
    );
    // A pinned stream whose bind or declaration changed at the authority
    // attests again once. Whatever the retry returns, a second refusal for the
    // same logical request ends references on that stream.
    assert_eq!(Stale.caller_response(context(true, false)), AttestAndRetry);
    for second in [NotAttested, Stale] {
        assert_eq!(second.caller_response(context(true, true)), PerOperation);
    }
    // Every refusal keeps the permit to its original deadline.
    for refusal in [NotAttested, Stale] {
        assert_eq!(
            classify_lease_refusal(refusal.service_code()),
            LeaseRefusalAction::Retry
        );
    }
}
