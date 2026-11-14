#![allow(clippy::unwrap_used)]

use nsshared_codec::{
    cbor::value::Value, cbor::value::decode_canonical, cbor::value::encode_canonical,
};
use nsshared_control::{
    service::BackendHost, service::ContractError, service::Declaration, service::Grant,
    service::LeaseAcquire, service::LeaseResult, service::ListenerIntent, service::Message,
    service::MessageBody, service::PortMode, service::PortProposal, service::PortResult,
    service::Protocols, service::ReadyProof, service::ReportAccepted, service::ReportBinding,
    service::ReportContent, service::ReportReplace, service::Resource, service::Route,
    service::RuntimeBind, service::RuntimeFloorResult, service::ServiceLeaseRef,
    service::ServiceRef, service::Snapshot, service::SnapshotAck, service::SnapshotPush,
    service::SnapshotWireVersion, service::Withdrawal,
};

fn reference(service: u8) -> ServiceRef {
    ServiceRef {
        nsd_id: [1; 16],
        network_id: [2; 16],
        service_id: [service; 16],
    }
}

fn report() -> ReportContent {
    ReportContent {
        publisher_identity: [3; 32],
        nsd_id: [1; 16],
        network_id: [2; 16],
        strict_mode: true,
        declarations: vec![Declaration {
            declaration_key: "one".into(),
            display_name: None,
            description: None,
            enabled: true,
            protocols: Protocols {
                tcp: true,
                udp: true,
            },
            backend_host: BackendHost::Ipv4([127, 0, 0, 1]),
            backend_port: 8080,
            port_mode: PortMode::Auto,
        }],
    }
}

fn listener() -> ListenerIntent {
    ListenerIntent {
        service_ref: reference(1),
        publisher_identity: [3; 32],
        listener_revision: 1,
        port: 8080,
        protocols: Protocols {
            tcp: true,
            udp: true,
        },
        backend_host: BackendHost::Ipv4([127, 0, 0, 1]),
        backend_port: 8080,
        enforcement_policy_version: 1,
        enforcement_policy_digest: [4; 32],
    }
}

fn proposal() -> PortProposal {
    PortProposal {
        service_ref: reference(1),
        listener_revision: 1,
        intent_digest: listener().canonical().unwrap().1,
        allocation_round: 1,
        proposal_seq: 1,
        proposal_id: [5; 16],
        port: 8080,
    }
}

fn snapshot() -> Snapshot {
    Snapshot {
        target_identity: [3; 32],
        nsd_id: [1; 16],
        network_id: [2; 16],
        snapshot_revision: 1,
        resources: vec![Resource {
            service_ref: reference(1),
            service_label: "web".into(),
            publisher_identity: [3; 32],
            listener_revision: 1,
            intent_digest: listener().canonical().unwrap().1,
            port: 8080,
            protocols: Protocols {
                tcp: true,
                udp: true,
            },
            node6: [6; 16],
        }],
        routes: vec![Route {
            service_ref: reference(1),
            destination_identity: [3; 32],
            destination_node6: [6; 16],
            port: 8080,
        }],
        grants: vec![Grant {
            service_ref: reference(1),
            consumer_identity: [7; 32],
            allowed_protocols: Protocols {
                tcp: true,
                udp: true,
            },
            policy_version: 1,
            policy_digest: [4; 32],
        }],
        listeners: vec![nsshared_control::service::PublisherListener {
            intent: listener(),
            proposal: Some(proposal()),
        }],
        withdrawals: vec![Withdrawal {
            service_ref: reference(2),
            listener_revision: 1,
        }],
    }
}

fn message(body: MessageBody) -> Message {
    let floor = matches!(
        body,
        MessageBody::RuntimeFloor | MessageBody::RuntimeFloorResult(_)
    );
    let bootstrap = matches!(
        body,
        MessageBody::RuntimeFloor | MessageBody::RuntimeBind(_)
    );
    let session = matches!(
        body,
        MessageBody::SessionOpen
            | MessageBody::SessionOpenResult(_)
            | MessageBody::SnapshotPush(_)
            | MessageBody::SnapshotAck(_)
            | MessageBody::ListenerReady(_)
            | MessageBody::LeaseRefresh(_)
            | MessageBody::LeaseAcquire(_)
            | MessageBody::LeaseResult(_)
            | MessageBody::PortResult(_)
            | MessageBody::PortCancel(_)
            | MessageBody::PortQuery(_)
            | MessageBody::PortQueryResult(_)
    );
    Message {
        nsd_id: [1; 16],
        network_id: [2; 16],
        subject_identity: [3; 32],
        runtime_generation: (!floor).then_some(1),
        runtime_id: (!floor).then_some([8; 16]),
        authority_epoch: (!bootstrap).then_some(1),
        request_id: [9; 16],
        session_seq: session.then_some(1),
        body,
    }
}

fn cases() -> Vec<MessageBody> {
    let proposal = proposal();
    let service = ServiceLeaseRef {
        service_ref: reference(1),
        listener_revision: 1,
        intent_digest: proposal.intent_digest,
    };
    let ready = ReadyProof {
        proposal: proposal.clone(),
        refresh_seq: 1,
        snapshot_revision: 1,
        snapshot_digest: snapshot().canonical().unwrap().1,
        enforcement_policy_digest: [4; 32],
    };
    let accepted = ReportAccepted {
        accepted_revision: 1,
        report_digest: Some(report().canonical().unwrap().1),
        bindings: vec![ReportBinding {
            declaration_key: "one".into(),
            service_ref: reference(1),
            port: Some(8080),
            proposal_state: "ready".into(),
        }],
    };
    let port_result = PortResult {
        proposal: proposal.clone(),
        result: "claimed".into(),
        terminal_floor: None,
    };
    let mut bodies = vec![
        MessageBody::RuntimeFloor,
        MessageBody::RuntimeFloorResult(RuntimeFloorResult {
            current_generation: Some(1),
            current_runtime_id: Some([8; 16]),
            active: true,
            authority_epoch: 1,
        }),
        MessageBody::RuntimeBind(RuntimeBind {
            recovery: false,
            observed_generation: None,
            observed_runtime_id: None,
            owner_recovery: false,
        }),
        MessageBody::RuntimeBindResult(1),
        MessageBody::SessionOpen,
        MessageBody::SessionOpenResult(1),
        MessageBody::ReportHead,
        MessageBody::ReportHeadResult(accepted.clone()),
        MessageBody::ReportReplace(ReportReplace {
            report_revision: 1,
            report: report(),
        }),
        MessageBody::ReportAccepted(accepted),
        MessageBody::SnapshotPush(SnapshotPush {
            snapshot: snapshot(),
        }),
        MessageBody::SnapshotAck(SnapshotAck {
            snapshot_revision: 1,
            snapshot_digest: snapshot().canonical().unwrap().1,
            accepted: true,
            enforcement_applied: true,
            dns_applied: false,
            error: None,
        }),
        MessageBody::ListenerReady(ready.clone()),
        MessageBody::LeaseRefresh(ready),
        MessageBody::LeaseAcquire(LeaseAcquire {
            consumer_seq: 1,
            snapshot_revision: 1,
            snapshot_digest: [10; 32],
            services: vec![service.clone()],
        }),
        MessageBody::LeaseResult(LeaseResult {
            service,
            grant_id: Some([11; 16]),
            refresh_seq: Some(1),
            consumer_seq: None,
            remaining_ms: 28_000,
            result: "ok".into(),
            snapshot_revision: None,
            snapshot_digest: None,
        }),
        MessageBody::PortResult(port_result.clone()),
        MessageBody::PortCancel(proposal.clone()),
        MessageBody::PortQuery(proposal),
        MessageBody::PortQueryResult(port_result),
        MessageBody::ServiceRetryPort(reference(1)),
    ];
    bodies.extend(
        [
            "invalid-floor-cidr",
            "invalid-floor-binding",
            "invalid-floor-order",
            "default-exit-unsupported",
            "floor-limit",
            "unsupported-version",
            "unsupported-field",
            "invalid-encoding",
            "unauthorized",
            "stale-runtime",
            "stale-epoch",
            "stale-session",
            "stale-report",
            "stale-snapshot",
            "stale-listener",
            "stale-proposal",
            "stale-refresh",
            "enforcement-not-applied",
            "runtime-recovery-required",
            "digest-conflict",
            "state-inconsistent",
            "port-unavailable",
            "port-pool-exhausted",
            "allocation-exhausted",
            "recovery-required",
            "apply-failed",
            "lease-expired",
            "storage-unavailable",
            "counter-exhausted",
            "authority-unavailable",
            "scope-mismatch",
        ]
        .into_iter()
        .map(|code| MessageBody::Error(code.into())),
    );
    bodies
}

#[test]
fn every_kind_roundtrips_and_rejects_unknown_body_field() {
    for body in cases() {
        let message = message(body);
        let bytes = message.encode().unwrap();
        assert_eq!(
            message
                .encode_for_snapshot(SnapshotWireVersion::V2)
                .unwrap(),
            bytes
        );
        if !matches!(message.body, MessageBody::SnapshotPush(_)) {
            assert_eq!(
                message
                    .encode_for_snapshot(SnapshotWireVersion::V1)
                    .unwrap(),
                bytes
            );
        }
        assert_eq!(Message::decode(&bytes).unwrap(), message);
        let mut value = decode_canonical(&bytes).unwrap();
        if let Value::Map(ref mut envelope) = value {
            let (_, Value::Map(body)) = envelope.iter_mut().find(|(key, _)| key == "body").unwrap()
            else {
                unreachable!()
            };
            body.push(("unknown".into(), Value::Bool(true)));
        }
        assert!(
            Message::decode(&encode_canonical(&value).unwrap()).is_err(),
            "kind={:?}",
            message.body.kind()
        );
    }
}

#[test]
fn legacy_encoding_matches_independent_snapshot_and_message_vectors() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/service/canonical.json"
    )))
    .unwrap();
    let empty = Snapshot::decode(&nsshared_testkit::hex::unhex(
        vectors["snapshot_empty_cbor"].as_str().unwrap(),
    ))
    .unwrap();
    for (snapshot, suffix) in [(empty, "empty"), (snapshot(), "nonempty")] {
        let (content, digest) = snapshot.canonical_for(SnapshotWireVersion::V1).unwrap();
        assert_eq!(
            nsshared_testkit::hex::encode(&content),
            vectors[format!("snapshot_v1_{suffix}_cbor")]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            nsshared_testkit::hex::encode(&digest),
            vectors[format!("snapshot_v1_{suffix}_sha256")]
                .as_str()
                .unwrap()
        );
        assert_eq!(Snapshot::decode(&content), Err(ContractError::InvalidField));
        assert_ne!(digest, snapshot.canonical().unwrap().1);
        assert_eq!(
            snapshot.canonical_for(SnapshotWireVersion::V2).unwrap(),
            snapshot.canonical().unwrap()
        );
    }
    let push = message(MessageBody::SnapshotPush(SnapshotPush {
        snapshot: snapshot(),
    }));
    let wire = push.encode_for_snapshot(SnapshotWireVersion::V1).unwrap();
    assert_eq!(
        nsshared_testkit::hex::encode(&wire),
        vectors["snapshot_v1_message_cbor"].as_str().unwrap()
    );
    assert_eq!(Message::decode(&wire), Err(ContractError::InvalidField));
}

#[test]
fn legacy_encoding_preserves_snapshot_and_envelope_validation() {
    let mut wrong_scope = snapshot();
    wrong_scope.resources[0].service_ref.network_id = [99; 16];
    let mut wrong_target = snapshot();
    wrong_target.target_identity = [7; 32];
    let mut wrong_route = snapshot();
    wrong_route.routes[0].destination_node6 = [99; 16];
    let mut zero_revision = snapshot();
    zero_revision.snapshot_revision = 0;
    let mut duplicate = snapshot();
    duplicate.resources.push(duplicate.resources[0].clone());
    let mut unordered = snapshot();
    let mut second = unordered.resources[0].clone();
    second.service_ref = reference(2);
    unordered.resources.insert(0, second);
    let mut invalid_grant = snapshot();
    invalid_grant.grants[0].policy_version = 0;
    for (snapshot, expected) in [
        (wrong_scope, ContractError::DigestConflict),
        (wrong_target, ContractError::DigestConflict),
        (wrong_route, ContractError::DigestConflict),
        (zero_revision, ContractError::InvalidField),
        (duplicate, ContractError::InvalidField),
        (unordered, ContractError::InvalidField),
        (invalid_grant, ContractError::InvalidField),
    ] {
        for version in [SnapshotWireVersion::V1, SnapshotWireVersion::V2] {
            assert_eq!(snapshot.canonical_for(version), Err(expected));
            let push = message(MessageBody::SnapshotPush(SnapshotPush {
                snapshot: snapshot.clone(),
            }));
            assert_eq!(push.encode_for_snapshot(version), Err(expected));
        }
    }
    let push = message(MessageBody::SnapshotPush(SnapshotPush {
        snapshot: snapshot(),
    }));
    let mut wrong_network = push.clone();
    wrong_network.network_id = [99; 16];
    let mut wrong_subject = push.clone();
    wrong_subject.subject_identity = [99; 32];
    let mut missing_session = push.clone();
    missing_session.session_seq = None;
    let mut zero_generation = push;
    zero_generation.runtime_generation = Some(0);
    for invalid in [
        wrong_network,
        wrong_subject,
        missing_session,
        zero_generation,
    ] {
        for version in [SnapshotWireVersion::V1, SnapshotWireVersion::V2] {
            assert!(invalid.encode_for_snapshot(version).is_err());
        }
    }
    let invalid = message(MessageBody::Error("unknown-refusal".into()));
    assert_eq!(
        invalid.encode_for_snapshot(SnapshotWireVersion::V1),
        Err(ContractError::UnsupportedField)
    );
}

#[test]
fn missing_fields_zero_counters_and_cross_scope_are_rejected() {
    for body in cases() {
        let message = message(body);
        let mut value = decode_canonical(&message.encode().unwrap()).unwrap();
        if let Value::Map(ref mut envelope) = value {
            let (_, Value::Map(body)) = envelope.iter_mut().find(|(key, _)| key == "body").unwrap()
            else {
                unreachable!()
            };
            if !body.is_empty() {
                body.pop();
                assert!(
                    Message::decode(&encode_canonical(&value).unwrap()).is_err(),
                    "kind={:?}",
                    message.body.kind()
                );
            }
        }
    }
    let mut ready = message(MessageBody::ListenerReady(ReadyProof {
        proposal: proposal(),
        refresh_seq: 0,
        snapshot_revision: 1,
        snapshot_digest: [1; 32],
        enforcement_policy_digest: [4; 32],
    }));
    assert!(ready.encode().is_err());
    ready.session_seq = None;
    assert!(ready.encode().is_err());
    let mut report = message(MessageBody::ReportReplace(ReportReplace {
        report_revision: 1,
        report: report(),
    }));
    report.network_id = [99; 16];
    assert!(report.encode().is_err());
}

#[test]
fn snapshot_v2_rejects_missing_version_and_legacy_resource_vip() {
    let (content, _) = snapshot().canonical().unwrap();
    let Value::Map(mut fields) = decode_canonical(&content).unwrap() else {
        panic!("snapshot map");
    };
    fields.retain(|(key, _)| key != "schema");
    assert!(Snapshot::decode(&encode_canonical(&Value::Map(fields.clone())).unwrap()).is_err());
    for version in [1, 3] {
        let mut versioned = fields.clone();
        versioned.push(("schema".into(), Value::UInt(version)));
        assert_eq!(
            Snapshot::decode(&encode_canonical(&Value::Map(versioned)).unwrap()),
            Err(ContractError::UnsupportedVersion)
        );
    }

    let Value::Map(mut fields) = decode_canonical(&content).unwrap() else {
        panic!("snapshot map");
    };
    let (_, Value::Array(resources)) = fields
        .iter_mut()
        .find(|(key, _)| key == "resources")
        .unwrap()
    else {
        panic!("resource array");
    };
    let Value::Map(resource) = &mut resources[0] else {
        panic!("resource map");
    };
    resource.push(("vip".into(), Value::Null));
    assert!(Snapshot::decode(&encode_canonical(&Value::Map(fields)).unwrap()).is_err());
}

#[allow(
    clippy::panic,
    reason = "test fixture must contain envelope and body maps"
)]
fn snapshot_message_bytes(content: Value, domain: &str) -> Vec<u8> {
    let push = message(MessageBody::SnapshotPush(SnapshotPush {
        snapshot: snapshot(),
    }));
    let Value::Map(mut envelope) = decode_canonical(&push.encode().unwrap()).unwrap() else {
        panic!("message map");
    };
    let (_, Value::Map(body)) = envelope.iter_mut().find(|(key, _)| key == "body").unwrap() else {
        panic!("body map");
    };
    let content = encode_canonical(&content).unwrap();
    let digest = nsshared_control::service::domain_digest(domain, &content);
    for (key, value) in body {
        match key.as_str() {
            "content" => *value = Value::Bytes(content.clone()),
            "snapshot_digest" => *value = Value::Bytes(digest.to_vec()),
            _ => {}
        }
    }
    encode_canonical(&Value::Map(envelope)).unwrap()
}

#[test]
fn explicit_unknown_snapshot_versions_do_not_require_the_v2_layout() {
    let (content, _) = snapshot().canonical().unwrap();
    let Value::Map(mut fields) = decode_canonical(&content).unwrap() else {
        panic!("snapshot map");
    };
    fields
        .iter_mut()
        .find(|(key, _)| key == "schema")
        .unwrap()
        .1 = Value::UInt(3);
    fields.push(("new_field".into(), Value::Null));
    let with_new_field = Value::Map(fields.clone());
    fields.retain(|(key, _)| key != "scope" && key != "new_field");

    for value in [with_new_field, Value::Map(fields)] {
        let content = encode_canonical(&value).unwrap();
        assert_eq!(
            Snapshot::decode(&content),
            Err(ContractError::UnsupportedVersion)
        );
        assert_eq!(
            Message::decode(&snapshot_message_bytes(value, "ns.service.snapshot.v3")),
            Err(ContractError::UnsupportedVersion)
        );
    }
}

#[test]
fn snapshot_message_rejects_legacy_content_versions_and_digest_domain() {
    let (content, _) = snapshot().canonical().unwrap();
    let Value::Map(fields) = decode_canonical(&content).unwrap() else {
        panic!("snapshot map");
    };
    assert_eq!(
        Message::decode(&snapshot_message_bytes(
            Value::Map(fields.clone()),
            "ns.service.snapshot.v1"
        )),
        Err(ContractError::DigestConflict)
    );
    for version in [1, 3] {
        let mut versioned = fields.clone();
        versioned
            .iter_mut()
            .find(|(key, _)| key == "schema")
            .unwrap()
            .1 = Value::UInt(version);
        assert_eq!(
            Message::decode(&snapshot_message_bytes(
                Value::Map(versioned),
                "ns.service.snapshot.v2"
            )),
            Err(ContractError::UnsupportedVersion)
        );
    }
    let mut legacy = fields;
    legacy.retain(|(key, _)| key != "schema");
    assert_eq!(
        Message::decode(&snapshot_message_bytes(
            Value::Map(legacy),
            "ns.service.snapshot.v1"
        )),
        Err(ContractError::InvalidField)
    );
    let Value::Map(mut fields) = decode_canonical(&content).unwrap() else {
        panic!("snapshot map");
    };
    let (_, Value::Array(resources)) = fields
        .iter_mut()
        .find(|(key, _)| key == "resources")
        .unwrap()
    else {
        panic!("resources array");
    };
    let Value::Map(resource) = &mut resources[0] else {
        panic!("resource map");
    };
    resource.push(("vip".into(), Value::Null));
    assert_eq!(
        Message::decode(&snapshot_message_bytes(
            Value::Map(fields),
            "ns.service.snapshot.v2"
        )),
        Err(ContractError::UnsupportedField)
    );
}

#[test]
fn nonempty_snapshot_orders_by_resource_key_and_hides_backend_from_consumer() {
    let mut snapshot = snapshot();
    let (bytes, digest) = snapshot.canonical().unwrap();
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/service/canonical.json"
    )))
    .unwrap();
    let hex = nsshared_testkit::hex::encode;
    assert_eq!(
        hex(&bytes),
        vectors["snapshot_nonempty_cbor"].as_str().unwrap()
    );
    assert_eq!(
        hex(&digest),
        vectors["snapshot_nonempty_sha256"].as_str().unwrap()
    );
    assert_eq!(Snapshot::decode(&bytes).unwrap(), snapshot);
    assert_ne!(digest, [0; 32]);
    let mut second = snapshot.resources[0].clone();
    second.service_ref = reference(2);
    snapshot.resources.insert(0, second);
    assert!(snapshot.canonical().is_err());
    snapshot.resources.swap(0, 1);
    assert!(snapshot.canonical().is_ok());
    snapshot.target_identity = [7; 32];
    assert!(snapshot.canonical().is_err());
}

#[test]
fn response_echoes_and_snapshot_permissions_fail_closed() {
    let mut snapshot = snapshot();
    snapshot.resources[0].service_label = "Bad.Label".into();
    assert!(snapshot.canonical().is_err());
    snapshot.resources[0].service_label = "web".into();
    snapshot.resources[0].protocols = Protocols {
        tcp: true,
        udp: false,
    };
    assert!(snapshot.canonical().is_err());
    snapshot.resources[0].protocols = Protocols {
        tcp: true,
        udp: true,
    };
    snapshot.grants[0].allowed_protocols = Protocols {
        tcp: true,
        udp: false,
    };
    assert!(snapshot.canonical().is_ok());
    snapshot.listeners[0]
        .proposal
        .as_mut()
        .unwrap()
        .proposal_seq = 0;
    assert!(snapshot.canonical().is_err());

    let floor = message(MessageBody::RuntimeFloorResult(RuntimeFloorResult {
        current_generation: Some(1),
        current_runtime_id: None,
        active: true,
        authority_epoch: 1,
    }));
    assert!(floor.encode().is_err());
    let mut floor = message(MessageBody::RuntimeFloorResult(RuntimeFloorResult {
        current_generation: None,
        current_runtime_id: None,
        active: false,
        authority_epoch: 2,
    }));
    assert!(floor.encode().is_err());
    floor.authority_epoch = Some(2);
    assert!(floor.encode().is_ok());

    let bind = message(MessageBody::RuntimeBind(RuntimeBind {
        recovery: true,
        observed_generation: Some(7),
        observed_runtime_id: None,
        owner_recovery: false,
    }));
    assert!(bind.encode().is_err());
    let session = message(MessageBody::SessionOpenResult(2));
    assert!(session.encode().is_err());

    let service = ServiceLeaseRef {
        service_ref: reference(1),
        listener_revision: 1,
        intent_digest: listener().canonical().unwrap().1,
    };
    let refused = message(MessageBody::LeaseResult(LeaseResult {
        service: service.clone(),
        grant_id: Some([11; 16]),
        refresh_seq: Some(1),
        consumer_seq: None,
        remaining_ms: 0,
        result: "lease-expired".into(),
        snapshot_revision: None,
        snapshot_digest: None,
    }));
    assert!(refused.encode().is_err());
    let consumer = message(MessageBody::LeaseResult(LeaseResult {
        service,
        grant_id: Some([11; 16]),
        refresh_seq: None,
        consumer_seq: Some(1),
        remaining_ms: 1,
        result: "ok".into(),
        snapshot_revision: Some(0),
        snapshot_digest: Some([1; 32]),
    }));
    assert!(consumer.encode().is_err());

    for code in ["authority-unavailable", "scope-mismatch", "unknown-refusal"] {
        for body in cases() {
            let mut candidate = message(body);
            let field_name = match &mut candidate.body {
                MessageBody::SnapshotAck(ack) => {
                    ack.accepted = false;
                    ack.enforcement_applied = false;
                    ack.error = Some("stale-snapshot".into());
                    "error"
                }
                MessageBody::LeaseResult(lease) => {
                    lease.grant_id = None;
                    lease.remaining_ms = 0;
                    lease.result = "lease-expired".into();
                    "result"
                }
                _ => continue,
            };
            let mut wire = decode_canonical(&candidate.encode().unwrap()).unwrap();
            match &mut candidate.body {
                MessageBody::SnapshotAck(ack) => ack.error = Some(code.into()),
                MessageBody::LeaseResult(lease) => lease.result = code.into(),
                _ => unreachable!(),
            }
            assert_eq!(candidate.encode(), Err(ContractError::UnsupportedField));
            let Value::Map(envelope) = &mut wire else {
                unreachable!()
            };
            let (_, Value::Map(body)) = envelope.iter_mut().find(|(key, _)| key == "body").unwrap()
            else {
                unreachable!()
            };
            body.iter_mut()
                .find(|(key, _)| key == field_name)
                .unwrap()
                .1 = Value::Text(code.into());
            assert_eq!(
                Message::decode(&encode_canonical(&wire).unwrap()),
                Err(ContractError::UnsupportedField),
            );
        }
    }
    assert_eq!(
        message(MessageBody::Error("unknown-refusal".into())).encode(),
        Err(ContractError::UnsupportedField),
    );
}

#[test]
fn service_label_allows_digit_start_but_rejects_invalid_edges() {
    let mut snapshot = snapshot();
    for label in ["1echo", "0", "a-1"] {
        snapshot.resources[0].service_label = label.into();
        let bytes = snapshot.canonical().unwrap().0;
        assert_eq!(Snapshot::decode(&bytes).unwrap(), snapshot);
    }
    for label in ["-echo", "Echo", "echo-", ""] {
        snapshot.resources[0].service_label = label.into();
        assert!(
            snapshot.canonical().is_err(),
            "unexpected valid label: {label}"
        );
    }
}

#[test]
fn independent_service_label_input_boundaries() {
    let vectors: serde_json::Value = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/service/labels.json"
    )))
    .unwrap();
    let baseline = snapshot();
    let mut wire = decode_canonical(&baseline.canonical().unwrap().0).unwrap();
    for case in vectors.as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let label = case["label"].as_str().unwrap();
        let accepted = case["accepted"].as_bool().unwrap();
        let mut candidate = baseline.clone();
        candidate.resources[0].service_label = label.into();
        let encoded = candidate.canonical();
        assert_eq!(encoded.is_ok(), accepted, "encoding: {name}");
        if let Ok((bytes, _)) = encoded {
            assert_eq!(Snapshot::decode(&bytes).unwrap(), candidate, "{name}");
        }
        let Value::Map(fields) = &mut wire else {
            panic!("snapshot map");
        };
        let Value::Array(resources) = &mut fields
            .iter_mut()
            .find(|(key, _)| key == "resources")
            .unwrap()
            .1
        else {
            panic!("resources array");
        };
        let Value::Map(resource) = &mut resources[0] else {
            panic!("resource map");
        };
        resource
            .iter_mut()
            .find(|(key, _)| key == "service_label")
            .unwrap()
            .1 = Value::Text(label.into());
        let decoded = Snapshot::decode(&encode_canonical(&wire).unwrap());
        assert_eq!(decoded.is_ok(), accepted, "decoding: {name}");
        if accepted {
            assert_eq!(decoded.unwrap(), candidate, "{name}");
        }
    }
}
