#![allow(clippy::unwrap_used)]

use nsshared_codec::{
    cbor::value::Value, cbor::value::decode_canonical, cbor::value::encode_canonical,
};
use nsshared_control::{
    service::BackendHost, service::ContractError, service::Declaration, service::Grant,
    service::LeaseAcquire, service::LeaseResult, service::ListenerIntent, service::Message,
    service::MessageBody, service::PortMode, service::PortProposal, service::PortResult,
    service::Protocols, service::PublisherIncarnation, service::PublisherNotReady,
    service::PublisherState, service::ReadyProof, service::ReportAccepted, service::ReportBinding,
    service::ReportContent, service::ReportReplace, service::Resource, service::Route,
    service::RuntimeBind, service::RuntimeFloorResult, service::ServiceLeaseRef,
    service::ServiceRef, service::Snapshot, service::SnapshotAck, service::SnapshotPush,
    service::Withdrawal,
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
            publisher_state: PublisherState::Ready,
            publisher_incarnation: PublisherIncarnation {
                runtime_id: [10; 16],
                generation: 2,
            },
        }],
        grants: vec![Grant {
            service_ref: reference(1),
            consumer_identity: [3; 32],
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

/// A consumer head for the message subject with the route awaiting a successor.
fn waiting_head() -> Snapshot {
    let mut head = snapshot();
    head.snapshot_revision = 2;
    head.listeners.clear();
    head.routes[0].publisher_state = PublisherState::WaitingSuccessor;
    head.routes[0].publisher_incarnation = PublisherIncarnation {
        runtime_id: [11; 16],
        generation: 3,
    };
    head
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
            publisher_incarnation: None,
        }),
        MessageBody::PortResult(port_result.clone()),
        MessageBody::PortCancel(proposal.clone()),
        MessageBody::PortQuery(proposal),
        MessageBody::PortQueryResult(port_result),
        MessageBody::ServiceRetryPort(reference(1)),
        MessageBody::PublisherNotReady(PublisherNotReady {
            successor: SnapshotPush {
                snapshot: waiting_head(),
            },
        }),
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
            "publisher-not-ready",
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
fn archived_snapshot_vectors_are_refused_on_the_live_wire() {
    let vectors = canonical_vectors();
    let unhex = nsshared_testkit::hex::unhex;
    for key in ["snapshot_empty_cbor", "snapshot_nonempty_cbor"] {
        assert_eq!(
            Snapshot::decode(&unhex(vectors[key].as_str().unwrap())),
            Err(ContractError::UnsupportedVersion),
        );
    }
    assert_eq!(
        Message::decode(&unhex(
            vectors["snapshot_v1_message_cbor"].as_str().unwrap()
        )),
        Err(ContractError::InvalidField)
    );
}

#[test]
fn snapshot_encoding_checks_content_and_envelope_validation() {
    let mut wrong_scope = snapshot();
    wrong_scope.resources[0].service_ref.network_id = [99; 16];
    let mut wrong_route = snapshot();
    wrong_route.routes[0].destination_node6 = [99; 16];
    let mut zero_revision = snapshot();
    zero_revision.snapshot_revision = 0;
    let mut duplicate = snapshot();
    duplicate.resources.push(duplicate.resources[0].clone());
    let mut unordered = snapshot();
    let mut second = unordered.resources[0].clone();
    second.service_ref = reference(3);
    unordered.resources.insert(0, second);
    let mut invalid_grant = snapshot();
    invalid_grant.grants[0].policy_version = 0;
    for (snapshot, expected) in [
        (wrong_scope, ContractError::DigestConflict),
        (wrong_route, ContractError::DigestConflict),
        (zero_revision, ContractError::InvalidField),
        (duplicate, ContractError::InvalidField),
        (unordered, ContractError::InvalidField),
        (invalid_grant, ContractError::InvalidField),
    ] {
        assert_eq!(snapshot.canonical(), Err(expected));
        let push = message(MessageBody::SnapshotPush(SnapshotPush { snapshot }));
        assert!(push.encode().is_err());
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
        assert!(invalid.encode().is_err());
    }
}

#[test]
fn missing_fields_zero_counters_and_cross_scope_are_rejected() {
    for body in cases() {
        let message = message(body);
        let mut value = decode_canonical(&message.encode().unwrap()).unwrap();
        if let MessageBody::PublisherNotReady(_) = message.body {
            // The successor is optional: without it the refusal is the bare error.
            if let Value::Map(ref mut envelope) = value
                && let Some((_, Value::Map(body))) =
                    envelope.iter_mut().find(|(key, _)| key == "body")
            {
                body.retain(|(key, _)| key != "successor");
            }
            assert_eq!(
                Message::decode(&encode_canonical(&value).unwrap())
                    .unwrap()
                    .body,
                MessageBody::Error("publisher-not-ready".into())
            );
            continue;
        }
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
fn snapshot_v3_rejects_missing_version_and_legacy_resource_vip() {
    let (content, _) = snapshot().canonical().unwrap();
    let Value::Map(mut fields) = decode_canonical(&content).unwrap() else {
        panic!("snapshot map");
    };
    fields.retain(|(key, _)| key != "schema");
    assert!(Snapshot::decode(&encode_canonical(&Value::Map(fields.clone())).unwrap()).is_err());
    for version in [1, 2, 4] {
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

fn snapshot_message_bytes(content: Value, domain: &str) -> Vec<u8> {
    snapshot_message_with_content(encode_canonical(&content).unwrap(), domain)
}

fn snapshot_message_with_content(content: Vec<u8>, domain: &str) -> Vec<u8> {
    let push = message(MessageBody::SnapshotPush(SnapshotPush {
        snapshot: snapshot(),
    }));
    let mut envelope = decode_canonical(&push.encode().unwrap()).unwrap();
    let body = named(&mut envelope, "body");
    let digest = nsshared_control::service::domain_digest(domain, &content);
    *named(body, "content") = Value::Bytes(content);
    *named(body, "snapshot_digest") = Value::Bytes(digest.to_vec());
    encode_canonical(&envelope).unwrap()
}

#[test]
fn snapshot_push_rejects_noncanonical_v3_content_with_matching_digest() {
    let (mut content, _) = snapshot().canonical().unwrap();
    let domain = "ns.service.snapshot.v3";
    assert!(Message::decode(&snapshot_message_with_content(content.clone(), domain)).is_ok());

    // Encode the same map length using an overlong CBOR item head.
    assert_eq!(content[0], 0xa8);
    content[0] = 0xb8;
    content.insert(1, 8);
    assert_eq!(
        Message::decode(&snapshot_message_with_content(content, domain)),
        Err(ContractError::InvalidEncoding)
    );
}

#[test]
fn explicit_unknown_snapshot_versions_do_not_require_the_v3_layout() {
    let (content, _) = snapshot().canonical().unwrap();
    let Value::Map(mut fields) = decode_canonical(&content).unwrap() else {
        panic!("snapshot map");
    };
    fields
        .iter_mut()
        .find(|(key, _)| key == "schema")
        .unwrap()
        .1 = Value::UInt(4);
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
    for domain in ["ns.service.snapshot.v1", "ns.service.snapshot.v2"] {
        assert_eq!(
            Message::decode(&snapshot_message_bytes(Value::Map(fields.clone()), domain)),
            Err(ContractError::DigestConflict)
        );
    }
    for version in [1, 2, 4] {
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
fn snapshot_v3_vectors_bind_publisher_state_and_incarnation() {
    let vectors = canonical_vectors();
    let hex = nsshared_testkit::hex::encode;
    let mut ready = snapshot();
    ready.target_identity = [7; 32];
    ready.grants[0].consumer_identity = ready.target_identity;
    ready.listeners.clear();
    let mut waiting = ready.clone();
    waiting.routes[0].publisher_state = PublisherState::WaitingSuccessor;
    let mut successor = ready.clone();
    successor.routes[0].publisher_incarnation = PublisherIncarnation {
        runtime_id: [11; 16],
        generation: 3,
    };

    for (name, snapshot) in [
        ("ready", &ready),
        ("waiting", &waiting),
        ("successor", &successor),
    ] {
        let (bytes, digest) = snapshot.canonical().unwrap();
        assert_eq!(
            hex(&bytes),
            vectors[format!("snapshot_v3_{name}_cbor")]
                .as_str()
                .unwrap()
        );
        assert_eq!(
            hex(&digest),
            vectors[format!("snapshot_v3_{name}_sha256")]
                .as_str()
                .unwrap()
        );
        assert_eq!(Snapshot::decode(&bytes).unwrap(), *snapshot);
    }
    let ready_digest = ready.canonical().unwrap().1;
    assert_ne!(ready_digest, waiting.canonical().unwrap().1);
    assert_ne!(ready_digest, successor.canonical().unwrap().1);
    successor.routes[0].publisher_incarnation.generation = 2;
    assert_ne!(ready_digest, successor.canonical().unwrap().1);
    successor.routes[0].publisher_incarnation = PublisherIncarnation {
        runtime_id: [10; 16],
        generation: 3,
    };
    assert_ne!(ready_digest, successor.canonical().unwrap().1);
}

#[test]
fn snapshot_v3_distinguishes_publisher_replacement_from_regrant() {
    let original = snapshot();
    let mut replacement = original.clone();
    replacement.snapshot_revision += 1;
    replacement.routes[0].publisher_incarnation = PublisherIncarnation {
        runtime_id: [11; 16],
        generation: 3,
    };
    let (content, replacement_digest) = replacement.canonical().unwrap();
    let replacement = Snapshot::decode(&content).unwrap();
    assert_eq!(replacement.grants[0], original.grants[0]);

    // The same authorization can return after an intervening withdrawal.
    let mut regrant = replacement.clone();
    regrant.grants[0].policy_version += 1;
    let (content, regrant_digest) = regrant.canonical().unwrap();
    let regrant = Snapshot::decode(&content).unwrap();
    assert_eq!(
        regrant.grants[0].policy_version,
        original.grants[0].policy_version + 1
    );
    assert_eq!(
        regrant.grants[0].policy_digest,
        original.grants[0].policy_digest
    );
    assert_ne!(regrant_digest, replacement_digest);
}

#[test]
fn consumer_and_publisher_lease_results_enforce_wire_ceiling() {
    let vectors = canonical_vectors();
    for key in ["consumer_result_cbor", "publisher_result_cbor"] {
        let bytes = nsshared_testkit::hex::unhex(vectors[key].as_str().unwrap());
        let mut wire = decode_canonical(&bytes).unwrap();
        for remaining_ms in [30_000, 120_000] {
            *named(named(&mut wire, "body"), "remaining_ms") = Value::UInt(remaining_ms);
            let bytes = encode_canonical(&wire).unwrap();
            let message = Message::decode(&bytes).unwrap();
            let MessageBody::LeaseResult(lease) = &message.body else {
                unreachable!()
            };
            assert_eq!(lease.remaining_ms, remaining_ms);
            assert_eq!(message.encode().unwrap(), bytes);
        }
        *named(named(&mut wire, "body"), "remaining_ms") = Value::UInt(120_001);
        assert_eq!(
            Message::decode(&encode_canonical(&wire).unwrap()),
            Err(ContractError::InvalidField)
        );
    }
}

#[test]
fn legacy_caller_refuses_lease_results_above_its_bound() {
    let vectors = canonical_vectors();
    for key in ["consumer_result_cbor", "publisher_result_cbor"] {
        let bytes = nsshared_testkit::hex::unhex(vectors[key].as_str().unwrap());
        let mut wire = decode_canonical(&bytes).unwrap();
        for (remaining_ms, accepted) in [(30_000, true), (30_001, false)] {
            *named(named(&mut wire, "body"), "remaining_ms") = Value::UInt(remaining_ms);
            let message = Message::decode(&encode_canonical(&wire).unwrap()).unwrap();
            let MessageBody::LeaseResult(lease) = message.body else {
                unreachable!()
            };
            assert_eq!(
                lease.remaining_ms <= nsshared_control::service::MAX_LEASE_MS,
                accepted
            );
        }
    }
}

#[test]
fn consumer_and_publisher_results_match_independent_vectors() {
    let vectors = canonical_vectors();
    let mut publisher = cases()
        .into_iter()
        .map(message)
        .find(|message| matches!(message.body, MessageBody::LeaseResult(_)))
        .unwrap();
    let mut consumer = publisher.clone();
    consumer.subject_identity = [7; 32];
    let MessageBody::LeaseResult(lease) = &mut consumer.body else {
        unreachable!()
    };
    lease.refresh_seq = None;
    lease.consumer_seq = Some(1);
    lease.snapshot_revision = Some(1);
    lease.snapshot_digest = Some(
        nsshared_testkit::hex::unhex(vectors["snapshot_v3_ready_sha256"].as_str().unwrap())
            .try_into()
            .unwrap(),
    );
    lease.publisher_incarnation = Some(PublisherIncarnation {
        runtime_id: [10; 16],
        generation: 2,
    });
    for (key, message) in [
        ("consumer_result_cbor", &consumer),
        ("publisher_result_cbor", &publisher),
    ] {
        let bytes = nsshared_testkit::hex::unhex(vectors[key].as_str().unwrap());
        assert_eq!(message.encode().unwrap(), bytes);
        assert_eq!(Message::decode(&bytes).unwrap(), *message);
    }

    let MessageBody::LeaseResult(lease) = &mut publisher.body else {
        unreachable!()
    };
    lease.publisher_incarnation = Some(PublisherIncarnation {
        runtime_id: [10; 16],
        generation: 2,
    });
    assert_eq!(publisher.encode(), Err(ContractError::UnsupportedField));

    let publisher_bytes =
        nsshared_testkit::hex::unhex(vectors["publisher_result_cbor"].as_str().unwrap());
    let mut publisher_wire = decode_canonical(&publisher_bytes).unwrap();
    let Value::Map(body) = named(&mut publisher_wire, "body") else {
        unreachable!()
    };
    body.push(("publisher_incarnation".into(), incarnation_value()));
    assert_eq!(
        Message::decode(&encode_canonical(&publisher_wire).unwrap()),
        Err(ContractError::UnsupportedField)
    );

    let MessageBody::LeaseResult(lease) = &mut consumer.body else {
        unreachable!()
    };
    lease.publisher_incarnation = None;
    assert_eq!(consumer.encode(), Err(ContractError::InvalidField));
}

fn canonical_vectors() -> serde_json::Value {
    serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/service/canonical.json"
    )))
    .unwrap()
}

#[test]
fn snapshot_separates_consumer_routes_and_publisher_only_grants() {
    let mut publisher = snapshot();
    publisher.routes.clear();
    publisher.grants[0].consumer_identity = [7; 32];
    assert!(publisher.canonical().is_ok());
    publisher.listeners.clear();
    assert!(publisher.canonical().is_err());
    publisher.grants[0].consumer_identity = publisher.target_identity;
    assert!(publisher.canonical().is_err());

    let mut snapshot = snapshot();
    snapshot.withdrawals[0].service_ref = reference(1);
    assert!(snapshot.canonical().is_err());
    snapshot.routes[0].publisher_state = PublisherState::WaitingSuccessor;
    assert!(snapshot.canonical().is_err());
    snapshot.withdrawals[0].service_ref = reference(2);
    assert!(snapshot.canonical().is_ok());
    snapshot.routes[0].publisher_incarnation.generation = 0;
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
        publisher_incarnation: None,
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
        publisher_incarnation: Some(PublisherIncarnation {
            runtime_id: [10; 16],
            generation: 2,
        }),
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

#[test]
fn snapshot_v3_wire_requires_a_grant_for_a_waiting_route() {
    let mut snapshot = snapshot();
    snapshot.routes[0].publisher_state = PublisherState::WaitingSuccessor;
    let mut value = decode_canonical(&snapshot.canonical().unwrap().0).unwrap();
    let content = encode_canonical(&value).unwrap();
    assert!(Snapshot::decode(&content).is_ok());
    assert!(
        Message::decode(&snapshot_message_bytes(
            value.clone(),
            "ns.service.snapshot.v3"
        ))
        .is_ok()
    );
    for (key, invalid) in [
        ("publisher_state", Value::Text("unknown".into())),
        ("publisher_incarnation", Value::Null),
    ] {
        let mut malformed = value.clone();
        let Value::Array(routes) = named(&mut malformed, "routes") else {
            unreachable!()
        };
        *named(&mut routes[0], key) = invalid;
        assert!(Snapshot::decode(&encode_canonical(&malformed).unwrap()).is_err());
        assert!(
            Message::decode(&snapshot_message_bytes(malformed, "ns.service.snapshot.v3")).is_err()
        );
    }
    *named(&mut value, "grants") = Value::Array(vec![]);
    assert!(Snapshot::decode(&encode_canonical(&value).unwrap()).is_err());
    assert!(Message::decode(&snapshot_message_bytes(value, "ns.service.snapshot.v3")).is_err());
}

#[test]
fn consumer_success_wire_requires_a_bound_nonzero_publisher_incarnation() {
    let mut value = decode_canonical(
        &message(MessageBody::LeaseAcquire(LeaseAcquire {
            consumer_seq: 1,
            snapshot_revision: 1,
            snapshot_digest: [10; 32],
            services: vec![ServiceLeaseRef {
                service_ref: reference(1),
                listener_revision: 1,
                intent_digest: [4; 32],
            }],
        }))
        .encode()
        .unwrap(),
    )
    .unwrap();
    *named(&mut value, "kind") = Value::Text("lease.result".into());
    *named(&mut value, "body") = Value::Map(vec![
        (
            "service_ref".into(),
            Value::Array(vec![
                Value::Bytes(vec![1; 16]),
                Value::Bytes(vec![2; 16]),
                Value::Bytes(vec![1; 16]),
            ]),
        ),
        ("listener_revision".into(), Value::UInt(1)),
        ("intent_digest".into(), Value::Bytes(vec![4; 32])),
        ("grant_id".into(), Value::Bytes(vec![11; 16])),
        ("refresh_seq".into(), Value::Null),
        ("consumer_seq".into(), Value::UInt(1)),
        ("remaining_ms".into(), Value::UInt(1)),
        ("result".into(), Value::Text("ok".into())),
        ("snapshot_revision".into(), Value::UInt(1)),
        ("snapshot_digest".into(), Value::Bytes(vec![10; 32])),
    ]);
    let decode = |value: &Value| Message::decode(&encode_canonical(value).unwrap());
    assert!(decode(&value).is_err());
    let Value::Map(body) = named(&mut value, "body") else {
        unreachable!()
    };
    body.push(("publisher_incarnation".into(), incarnation_value()));
    let message = decode(&value).unwrap();
    assert_eq!(message.encode().unwrap(), encode_canonical(&value).unwrap());

    for (field, bad) in [
        ("runtime_id", Value::Bytes(vec![0; 16])),
        ("runtime_id", Value::Bytes(vec![8; 15])),
        ("generation", Value::UInt(0)),
        ("generation", Value::Null),
    ] {
        let mut malformed = value.clone();
        *named(
            named(named(&mut malformed, "body"), "publisher_incarnation"),
            field,
        ) = bad;
        assert!(decode(&malformed).is_err());
    }
    for field in ["snapshot_revision", "snapshot_digest", "consumer_seq"] {
        let mut unbound = value.clone();
        *named(named(&mut unbound, "body"), field) = Value::Null;
        assert!(decode(&unbound).is_err());
    }
    let body = named(&mut value, "body");
    *named(body, "result") = Value::Text("lease-expired".into());
    *named(body, "grant_id") = Value::Null;
    *named(body, "remaining_ms") = Value::UInt(0);
    assert!(decode(&value).is_err());
    let Value::Map(body) = named(&mut value, "body") else {
        unreachable!()
    };
    body.retain(|(name, _)| name != "publisher_incarnation");
    assert!(decode(&value).is_ok());
}

fn incarnation_value() -> Value {
    Value::Map(vec![
        ("runtime_id".into(), Value::Bytes(vec![8; 16])),
        ("generation".into(), Value::UInt(2)),
    ])
}

fn named<'a>(value: &'a mut Value, name: &str) -> &'a mut Value {
    let Value::Map(fields) = value else {
        unreachable!()
    };
    &mut fields.iter_mut().find(|(key, _)| key == name).unwrap().1
}

#[test]
fn carried_successor_is_a_publisher_not_ready_error_only() {
    let refusal = message(MessageBody::PublisherNotReady(PublisherNotReady {
        successor: SnapshotPush {
            snapshot: waiting_head(),
        },
    }));
    assert_eq!(
        refusal.body.kind(),
        nsshared_control::service::MessageKind::Error
    );
    let bytes = refusal.encode().unwrap();
    assert_eq!(Message::decode(&bytes).unwrap(), refusal);
    let bare = message(MessageBody::Error("publisher-not-ready".into()));
    assert_eq!(
        Message::decode(&bare.encode().unwrap()).unwrap().body,
        MessageBody::Error("publisher-not-ready".into())
    );

    let mut value = decode_canonical(&bytes).unwrap();
    let Value::Map(envelope) = &mut value else {
        unreachable!()
    };
    let (_, Value::Map(body)) = envelope.iter_mut().find(|(key, _)| key == "body").unwrap() else {
        unreachable!()
    };
    let (_, code) = body.iter_mut().find(|(key, _)| key == "code").unwrap();
    *code = Value::Text("stale-snapshot".into());
    assert!(Message::decode(&encode_canonical(&value).unwrap()).is_err());

    // The carried head is scoped to the refused subject and Network.
    let mut foreign = waiting_head();
    foreign.target_identity = [12; 32];
    foreign.grants[0].consumer_identity = [12; 32];
    let foreign = message(MessageBody::PublisherNotReady(PublisherNotReady {
        successor: SnapshotPush { snapshot: foreign },
    }));
    assert_eq!(foreign.encode(), Err(ContractError::DigestConflict));
}
