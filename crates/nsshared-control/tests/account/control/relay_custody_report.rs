#![allow(clippy::unwrap_used, clippy::panic)]

use ed25519_dalek::{Signer as _, SigningKey};
use nsshared_codec::cbor::value::{Value, decode_canonical, encode_canonical};
use nsshared_control::account::{
    control::*,
    domains::{ACCOUNT_REQUEST_DOMAIN, ACCOUNT_RESPONSE_DOMAIN, PUBLICATION_DOMAIN},
    relay::SignedDirectoryBinding,
};
use nsshared_identity::{
    keys::IdentityKey,
    realm::RealmId,
    record::{NetworkIdentityProof, NetworkNodeRecord, NodeRecord, NodeRecordFields},
    relay_id::RelayId,
};
use nsshared_testkit::relay_custody;

fn identity(seed: u8) -> IdentityKey {
    IdentityKey::from_bytes(
        &SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
    .unwrap()
}
fn request() -> RelayCustodyReportRequest {
    RelayCustodyReportRequest::decode(&relay_custody::committed().hex("request")).unwrap()
}
fn context() -> NodeReportContext {
    NodeReportContext {
        scope: request().scope,
        subject: identity(1),
        authority: identity(2),
    }
}
fn slots() -> Vec<RelayCustodySlot> {
    (1..=2)
        .map(|id| RelayCustodySlot {
            relay_id: id,
            relay: RelayId::parse(&format!("relay{id}.example:443")).unwrap(),
            participant: identity(4),
        })
        .collect()
}
fn publication() -> Vec<u8> {
    relay_custody::committed().hex("publication")
}
fn sign_binding(binding: &mut SignedDirectoryBinding) {
    binding.signature = SigningKey::from_bytes(&[2; 32])
        .sign(&binding.signing_input().unwrap())
        .to_bytes();
}
fn resign(envelope: &mut BootstrapEnvelope, seed: u8) {
    envelope.signer = identity(seed);
    envelope.signature = SigningKey::from_bytes(&[seed; 32])
        .sign(&envelope.signing_input().unwrap())
        .to_bytes();
}
fn pins(key: IdentityKey) -> EnvelopePins {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest as _, Sha256};
    let x = URL_SAFE_NO_PAD.encode(key.as_bytes());
    let jwk = format!("{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{x}\"}}");
    EnvelopePins::intersect(
        &[URL_SAFE_NO_PAD.encode(Sha256::digest(jwk.as_bytes()))],
        &[],
    )
    .unwrap()
}
fn admitted_request(envelope: &BootstrapEnvelope, now: u64, seen: Option<u64>) -> bool {
    let pins = pins(identity(1));
    RelayCustodyReportRequest::from_envelope(
        envelope,
        &EnvelopeExpectation {
            pins: &pins,
            direction: EnvelopeDirection::Request,
            recipient: identity(2),
            kind: RELAY_CUSTODY_REPORT,
            now_seconds: now,
            previous_acceptance_seconds: seen,
        },
        &context(),
    )
    .is_ok()
}
fn admitted_response(
    envelope: &BootstrapEnvelope,
    nonce: [u8; 16],
    status: u16,
    seen: Option<u64>,
) -> bool {
    let pins = pins(identity(2));
    RelayCustodyReportResponse::from_envelope(
        envelope,
        &EnvelopeExpectation {
            pins: &pins,
            direction: EnvelopeDirection::Response,
            recipient: identity(1),
            kind: RELAY_CUSTODY_REPORT,
            now_seconds: 100,
            previous_acceptance_seconds: seen,
        },
        &request(),
        nonce,
        status,
    )
    .is_ok()
}
fn parts(value: &mut Value) -> &mut Vec<Value> {
    let Value::Array(parts) = value else {
        panic!("array fixture")
    };
    parts
}
fn bytes(value: &mut Value) -> &mut Vec<u8> {
    let Value::Bytes(bytes) = value else {
        panic!("byte fixture")
    };
    bytes
}
fn changed_publication(change: impl FnOnce(&mut Vec<Value>)) -> Vec<u8> {
    let mut carrier = decode_canonical(&publication()).unwrap();
    let mut content = decode_canonical(bytes(&mut parts(&mut carrier)[0])).unwrap();
    change(parts(&mut content));
    let content = encode_canonical(&content).unwrap();
    let mut message = PUBLICATION_DOMAIN.to_vec();
    message.extend(&content);
    parts(&mut carrier)[0] = Value::Bytes(content);
    parts(&mut carrier)[1] = Value::Bytes(
        SigningKey::from_bytes(&[2; 32])
            .sign(&message)
            .to_bytes()
            .to_vec(),
    );
    encode_canonical(&carrier).unwrap()
}
fn replace_record(
    value: &mut RelayCustodyReportRequest,
    seed: u8,
    wg: [u8; 32],
    generation: u64,
    issued: u64,
    expires: u64,
) {
    let signer = SigningKey::from_bytes(&[seed; 32]);
    let record = NodeRecord::sign(
        &signer,
        NodeRecordFields {
            wg_key: wg,
            generation,
            issued_at: issued,
            expires,
            relays: value.record.record().relays().to_vec(),
        },
    )
    .unwrap();
    value.record =
        NetworkNodeRecord::sign(&signer, RealmId::from_bytes(value.scope.network_id), record)
            .unwrap();
}

#[test]
fn relay_custody_report_matches_independent_golden_bytes_and_signatures() {
    let fixture = relay_custody::committed();
    let value = request();
    assert_eq!(RELAY_CUSTODY_REPORT, "node.relay.custody.report.v1");
    assert_eq!(RELAY_PAYLOAD_CUSTODY_CAPABILITY, "relay_payload_custody_v1");
    assert_eq!(MAX_RELAY_CUSTODY_REPORT_BYTES, 65_536);
    assert_eq!(value.canonical().unwrap(), fixture.hex("request"));
    assert_eq!(
        value.request_digest().unwrap(),
        fixture.hex_array::<32>("request_digest")
    );
    assert_eq!(
        value.evidence_digest().unwrap(),
        fixture.hex_array::<32>("evidence_digest")
    );
    assert_eq!(value.binding.generation.0, 2);
    assert_eq!(value.record.record().generation(), 7);
    value.validate_context(&context()).unwrap();
    assert_eq!(
        value
            .validate_evidence(&context(), &publication(), &slots(), None, 100_000)
            .unwrap(),
        600_000
    );
    let receipt = RelayCustodyReportAccepted::for_commit(
        &value,
        RelayCustodyVersion {
            custody_id: [17; 16],
            revision: 1,
        },
        600_000,
        100_000,
    )
    .unwrap();
    assert_eq!(receipt.canonical().unwrap(), fixture.hex("accepted"));
    assert_eq!(
        RelayCustodyReportAccepted::decode(&fixture.hex("accepted")).unwrap(),
        receipt
    );
    let response = RelayCustodyReportResponse::Accepted(receipt);
    assert_eq!(response.canonical().unwrap(), fixture.hex("response"));
    assert_eq!(
        RelayCustodyReportResponse::decode(&fixture.hex("response")).unwrap(),
        response
    );
    for (key, domain) in [
        ("request_envelope", ACCOUNT_REQUEST_DOMAIN),
        ("response_envelope", ACCOUNT_RESPONSE_DOMAIN),
    ] {
        let wire = fixture.hex(key);
        let envelope = BootstrapEnvelope::decode(&wire).unwrap();
        assert_eq!(envelope.canonical().unwrap(), wire);
        assert!(envelope.signing_input().unwrap().starts_with(domain));
    }
}

#[test]
fn relay_custody_independent_rejection_vectors_and_all_explicit_outcomes() {
    let mut rejected = 0;
    let mut failures = 0;
    for vector in relay_custody::vectors().into_iter().skip(1) {
        if vector.get("kind") == "request-reject" {
            assert!(
                RelayCustodyReportRequest::decode(&vector.hex("bytes")).is_err(),
                "{}",
                vector.name()
            );
            rejected += 1;
        } else {
            let response = RelayCustodyReportResponse::decode(&vector.hex("bytes")).unwrap();
            assert_eq!(response.canonical().unwrap(), vector.hex("bytes"));
            assert_eq!(response.http_status(), vector.u64("http") as u16);
            assert_eq!(response.outcome() as u64, vector.u64("outcome"));
            let envelope = BootstrapEnvelope::decode(&vector.hex("envelope")).unwrap();
            assert!(admitted_response(
                &envelope,
                [16; 16],
                response.http_status(),
                None
            ));
            assert!(!admitted_response(&envelope, [16; 16], 200, None));
            failures += 1;
        }
    }
    assert_eq!((rejected, failures), (13, 16));
}

#[test]
fn relay_custody_fresh_nonce_replays_the_same_logical_request_and_historical_receipt() {
    let fixture = relay_custody::committed();
    let first = BootstrapEnvelope::decode(&fixture.hex("request_envelope")).unwrap();
    let retry = BootstrapEnvelope::decode(&fixture.hex("retry_request_envelope")).unwrap();
    assert_eq!(first.payload, retry.payload);
    assert_ne!(first.nonce, retry.nonce);
    assert!(admitted_request(&first, 100, None));
    assert!(admitted_request(&retry, 100, None));
    assert!(!admitted_request(&first, 100, Some(100)));
    let response = BootstrapEnvelope::decode(&fixture.hex("response_envelope")).unwrap();
    let retried = BootstrapEnvelope::decode(&fixture.hex("retry_response_envelope")).unwrap();
    assert_eq!(response.payload, retried.payload);
    assert!(admitted_response(&response, first.nonce, 200, None));
    assert!(admitted_response(&retried, retry.nonce, 200, None));
    assert!(!admitted_response(&response, retry.nonce, 200, None));
    assert!(!admitted_response(&response, first.nonce, 200, Some(100)));
    let historical = RelayCustodyReportAccepted::decode(&fixture.hex("accepted")).unwrap();
    historical.validate_for(&request()).unwrap();
    assert!(historical.deadline_unix_ms <= 600_000);
    assert!(
        request()
            .validate_evidence(&context(), &publication(), &slots(), None, 600_000)
            .is_err()
    );
}

#[test]
fn relay_custody_carrier_refuses_every_substitution_and_replay_boundary() {
    for response in [false, true] {
        let fixture = relay_custody::committed();
        let key = if response {
            "response_envelope"
        } else {
            "request_envelope"
        };
        for change in 0..7 {
            let mut value = BootstrapEnvelope::decode(&fixture.hex(key)).unwrap();
            let seed = if response { 2 } else { 1 };
            match change {
                0 => value.recipient = None,
                1 => value.recipient = Some(identity(4)),
                2 => value.kind = NODE_RECORD_REPORT.into(),
                3 => value.nonce = [0; 16],
                4 => {
                    value.direction = if response {
                        EnvelopeDirection::Request
                    } else {
                        EnvelopeDirection::Response
                    }
                }
                5 => value.unix_seconds = 1000,
                _ => value.signer = identity(4),
            }
            resign(&mut value, if change == 6 { 4 } else { seed });
            assert!(
                !if response {
                    admitted_response(&value, [16; 16], 200, None)
                } else {
                    admitted_request(&value, 100, None)
                },
                "response={response}, change={change}"
            );
        }
        let mut value = BootstrapEnvelope::decode(&fixture.hex(key)).unwrap();
        value.signature[0] ^= 1;
        assert!(!if response {
            admitted_response(&value, [16; 16], 200, None)
        } else {
            admitted_request(&value, 100, None)
        });
    }
}

#[test]
fn relay_custody_receipt_binds_all_request_fields_and_exact_revision() {
    let value = request();
    let receipt =
        RelayCustodyReportAccepted::decode(&relay_custody::committed().hex("accepted")).unwrap();
    for change in 0..14 {
        let mut changed = value.clone();
        match change {
            0 => changed.scope.nsd_id[0] ^= 1,
            1 => changed.binding.generation.0 += 1,
            2 => changed.registration.node_id[0] ^= 1,
            3 => changed.registration.credential_incarnation[0] ^= 1,
            4 => changed.registration.activation_generation[0] ^= 1,
            5 => changed.signed_source.binding.source_generation += 1,
            6 => changed.fence.runtime_id[0] ^= 1,
            7 => changed.fence.runtime_generation += 1,
            8 => changed.fence.authority_epoch += 1,
            9 => changed.directory.publication_version += 1,
            10 => changed.directory.publication_digest[0] ^= 1,
            11 => changed.directory.bindings[0].content.version += 1,
            12 => replace_record(&mut changed, 3, [5; 32], 7, 101, 1001),
            _ => changed.condition = RelayCustodyCondition::Expected(receipt.version),
        }
        assert_ne!(changed.request_digest().unwrap(), receipt.request_digest);
        assert!(receipt.validate_for(&changed).is_err(), "change={change}");
    }
    let mut renewal = value.clone();
    renewal.condition = RelayCustodyCondition::Expected(receipt.version);
    assert!(
        RelayCustodyReportAccepted::for_commit(&renewal, receipt.version, 600_000, 100_000)
            .is_err()
    );
    let successor = RelayCustodyVersion {
        custody_id: [18; 16],
        revision: 2,
    };
    let new_receipt =
        RelayCustodyReportAccepted::for_commit(&renewal, successor, 590_000, 100_001).unwrap();
    new_receipt.validate_for(&renewal).unwrap();
    for change in 0..6 {
        let mut altered = receipt.clone();
        match change {
            0 => altered.request_digest[0] ^= 1,
            1 => altered.evidence_digest[0] ^= 1,
            2 => altered.version.custody_id = [0; 16],
            3 => altered.version.revision = 2,
            4 => altered.committed_at_unix_ms = altered.deadline_unix_ms,
            _ => altered.deadline_unix_ms = 700_000,
        }
        assert!(altered.validate_for(&value).is_err());
    }
}

#[test]
fn relay_custody_deadlines_use_every_minimum_without_rounding_or_grace() {
    for (record, publication, bindings, explicit, expected) in [
        (400, 800, vec![700_001, 600_001], None, 400_000),
        (1000, 500, vec![700_001, 600_001], None, 500_000),
        (1000, 800, vec![700_001, 600_001], None, 600_001),
        (1000, 800, vec![700_001, 600_001], Some(550_001), 550_001),
    ] {
        assert_eq!(
            relay_custody_deadline(record, publication, &bindings, explicit).unwrap(),
            expected
        );
    }
    for (record, publication, bindings, explicit) in [
        (u64::MAX, 800, vec![600_000], None),
        (1000, u64::MAX, vec![600_000], None),
        (1000, 800, vec![], None),
        (1000, 800, vec![0], None),
        (1000, 800, vec![600_000], Some(0)),
    ] {
        assert!(relay_custody_deadline(record, publication, &bindings, explicit).is_err());
    }
    let value = request();
    for now in [599_999, 600_000, 600_001] {
        assert_eq!(
            value
                .validate_evidence(&context(), &publication(), &slots(), None, now)
                .is_ok(),
            now < 600_000
        );
    }
    let mut value = request();
    replace_record(&mut value, 3, [5; 32], 7, 100, 400);
    for now in [399_999, 400_000, 400_001] {
        assert_eq!(
            value
                .validate_evidence(&context(), &publication(), &slots(), None, now)
                .is_ok(),
            now < 400_000
        );
    }
    let published = changed_publication(|v| v[11] = Value::UInt(500));
    let mut value = request();
    value.directory.publication_digest = relay_custody_directory_digest(&published);
    for now in [499_999, 500_000, 500_001] {
        assert_eq!(
            value
                .validate_evidence(&context(), &published, &slots(), None, now)
                .is_ok(),
            now < 500_000
        );
    }
    for now in [549_999, 550_000, 550_001] {
        assert_eq!(
            request()
                .validate_evidence(&context(), &publication(), &slots(), Some(550_000), now)
                .is_ok(),
            now < 550_000
        );
    }
}

#[test]
fn relay_custody_requires_exact_source_full_identity_network_and_wg_key() {
    for change in 0..4 {
        let mut ctx = context();
        match change {
            0 => ctx.subject = identity(4),
            1 => ctx.authority = identity(4),
            2 => ctx.scope.network_id[0] ^= 1,
            _ => ctx.scope.nsd_id[0] ^= 1,
        }
        assert!(request().validate_context(&ctx).is_err());
    }
    let mut changed = request();
    changed.signed_source.signature[0] ^= 1;
    assert!(changed.validate_context(&context()).is_err());
    for change in 0..5 {
        let mut value = request();
        match change {
            0 => value.signed_source.binding.scope = "egress".into(),
            1 => value.signed_source.binding.source_node = identity(4),
            2 => {
                value.proof = NetworkIdentityProof::sign(
                    &SigningKey::from_bytes(&[1; 32]),
                    RealmId::from_bytes([3; 16]),
                    identity(4),
                )
                .unwrap()
            }
            3 => replace_record(&mut value, 4, [5; 32], 7, 100, 1000),
            _ => replace_record(&mut value, 3, [6; 32], 7, 100, 1000),
        }
        assert!(value.canonical().is_err());
    }
}

#[test]
fn relay_custody_signed_publication_requires_exact_scope_complete_data_and_reference() {
    for change in 0..9 {
        let pub_bytes = changed_publication(|v| match change {
            0 => v[2] = Value::Bytes(identity(4).as_bytes().to_vec()),
            1 => v[3] = Value::Text(RealmId::from_bytes([4; 16]).to_string()),
            2 => v[4] = Value::Text("egress".into()),
            3 => v[8] = Value::Bool(false),
            4 => v[9] = Value::UInt(10),
            5 => v[10] = Value::UInt(101),
            6 => v[13] = Value::Bytes(vec![]),
            7 => {
                v[5] = Value::UInt(9);
                v[6] = Value::Text("usage-profile".into());
            }
            _ => v[1] = Value::Bytes(identity(4).as_bytes().to_vec()),
        });
        let mut value = request();
        value.directory.publication_digest = relay_custody_directory_digest(&pub_bytes);
        assert!(
            value
                .validate_evidence(&context(), &pub_bytes, &slots(), None, 100_000)
                .is_err(),
            "change={change}"
        );
    }
    let mut corrupted = publication();
    *corrupted.last_mut().unwrap() ^= 1;
    let mut value = request();
    value.directory.publication_digest = relay_custody_directory_digest(&corrupted);
    assert!(
        value
            .validate_evidence(&context(), &corrupted, &slots(), None, 100_000)
            .is_err()
    );
    assert!(
        request()
            .validate_evidence(
                &context(),
                &changed_publication(|v| v[11] = Value::UInt(801)),
                &slots(),
                None,
                100_000
            )
            .is_err()
    );
}

#[test]
fn relay_custody_matching_slots_and_signed_bindings_are_exact_and_exclusive() {
    for change in 0..7 {
        let mut entries = slots();
        match change {
            0 => {
                entries.pop();
            }
            1 => {
                entries.clear();
            }
            2 => entries.swap(0, 1),
            3 => entries[0].participant = identity(3),
            4 => entries[0].relay = RelayId::parse("other.example:443").unwrap(),
            5 => entries[0].relay_id = 3,
            _ => entries.push(entries[0].clone()),
        }
        assert!(
            request()
                .validate_evidence(&context(), &publication(), &entries, None, 100_000)
                .is_err()
        );
    }
    for change in 0..7 {
        let mut value = request();
        let binding = &mut value.directory.bindings[0];
        match change {
            0 => binding.content.participant = identity(3),
            1 => binding.content.realms.clear(),
            2 => binding.content.issued_at_unix_ms = 100_001,
            3 => {
                binding.content.issued_at_unix_ms = 99_999;
                binding.content.expires_at_unix_ms = 100_000;
            }
            4 => binding.content.issuer = identity(4),
            5 => binding.content.relay_id = 3,
            _ => binding.signature[0] ^= 1,
        }
        if change != 6 {
            sign_binding(binding);
        }
        assert!(
            value
                .validate_evidence(&context(), &publication(), &slots(), None, 100_000)
                .is_err()
        );
    }
    let mut value = request();
    replace_record(&mut value, 3, [5; 32], 7, 101, 1001);
    assert!(
        value
            .validate_evidence(&context(), &publication(), &slots(), None, 100_000)
            .is_err()
    );
}

#[test]
fn relay_custody_strict_framing_digest_outcome_and_capacity_bounds() {
    let golden = relay_custody::committed();
    for data in [
        vec![0; MAX_RELAY_CUSTODY_REPORT_BYTES + 1],
        vec![0x8a, 1],
        vec![0x8b, 2],
    ] {
        assert!(RelayCustodyReportRequest::decode(&data).is_err());
    }
    let mut damaged = golden.hex("request");
    *damaged.last_mut().unwrap() ^= 1;
    assert!(RelayCustodyReportRequest::decode(&damaged).is_err());
    let mut value = request();
    value
        .directory
        .bindings
        .push(value.directory.bindings[0].clone());
    assert!(value.canonical().is_err());
    let template = request().directory.bindings[0].clone();
    let mut value = request();
    value.directory.bindings = (1..=MAX_RELAY_CUSTODY_BINDINGS)
        .map(|i| {
            let mut b = template.clone();
            b.content.relay_id = i as u16;
            b
        })
        .collect();
    assert!(value.canonical().is_ok());
    let mut extra = template.clone();
    extra.content.relay_id = 257;
    value.directory.bindings.push(extra);
    assert!(value.canonical().is_err());
    let mut large = template;
    large.content.realms = (0u64..600)
        .map(|i| {
            let mut id = [0; 16];
            id[8..].copy_from_slice(&i.to_be_bytes());
            RealmId::from_bytes(id)
        })
        .collect();
    let mut value = request();
    value.directory.bindings = vec![large.clone()];
    assert!(large.canonical().unwrap().len() > MAX_RELAY_CUSTODY_BINDING_BYTES);
    assert!(value.canonical().is_err());
    large.content.realms.truncate(500);
    value.directory.bindings = (1..=4)
        .map(|i| {
            let mut b = large.clone();
            b.content.relay_id = i;
            b
        })
        .collect();
    assert!(value.canonical().is_ok());
    let mut extra = large;
    extra.content.relay_id = 5;
    value.directory.bindings.push(extra);
    assert!(value.canonical().is_err());
    for (index, replacement) in [
        (1, Value::UInt(4)),
        (2, Value::Bytes(vec![0; 32])),
        (3, Value::Array(vec![Value::UInt(17), Value::Null])),
    ] {
        let mut raw = decode_canonical(&golden.hex("response")).unwrap();
        parts(&mut raw)[index] = replacement;
        assert!(RelayCustodyReportResponse::decode(&encode_canonical(&raw).unwrap()).is_err());
    }
    for raw in [
        vec![0; MAX_RELAY_CUSTODY_RESPONSE_BYTES + 1],
        [golden.hex("response"), vec![0]].concat(),
        vec![0x84, 2],
    ] {
        assert!(RelayCustodyReportResponse::decode(&raw).is_err());
    }
}

#[test]
fn relay_custody_golden_bindings_decode_with_existing_ns_rules() {
    use base64::{
        Engine as _,
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    };
    use nsshared_control::account::publication::PublicationEvent;
    use nsshared_rendezvous::directory::Directory;

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Payload {
        schema_version: u8,
        directory: Directory,
        bindings: Vec<String>,
    }

    let wire = publication();
    let event = PublicationEvent::decode(&wire).unwrap();
    let payload: Payload = serde_json::from_slice(event.content().payload).unwrap();
    assert_eq!(payload.schema_version, 2);
    let expected = request().directory.bindings;
    assert_eq!(payload.bindings.len(), expected.len());
    for (encoded, expected) in payload.bindings.iter().zip(expected) {
        // Match AccountRelayV2: STANDARD decode, unchanged binding decode, exact bytes.
        let raw = STANDARD.decode(encoded).unwrap();
        let binding = SignedDirectoryBinding::decode(&raw).unwrap();
        assert_eq!(binding.canonical().unwrap(), raw);
        assert_eq!(binding, expected);
        assert_eq!(STANDARD.encode(&raw), *encoded);
        assert!(
            payload
                .directory
                .relays()
                .iter()
                .any(|entry| entry.id() == binding.content.relay_id)
        );
        binding
            .verify(identity(2), binding.content.relay_id, 0, None, 100_000)
            .unwrap();
        assert!(STANDARD.decode(URL_SAFE_NO_PAD.encode(&raw)).is_err());
    }
}
