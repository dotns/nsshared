#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use ed25519_dalek::{Signer as _, SigningKey};
use nsshared_control::account::{
    control::BootstrapEnvelope, control::BootstrapError, control::CONFIG_SNAPSHOT_REFRESH,
    control::CONFIG_SNAPSHOT_REFRESH_EVENT, control::EnvelopeDirection,
    control::EnvelopeExpectation, control::EnvelopePins,
    publication::MAX_SNAPSHOT_REFRESH_EVENT_BYTES, publication::PublicationSubscriptionRequest,
    publication::SNAPSHOT_REFRESH_CAPABILITY, publication::SNAPSHOT_REFRESH_ON_CHANGE_CAPABILITY,
    publication::SignedSourceBinding, publication::SnapshotRefresh,
    publication::SnapshotRefreshError, publication::SnapshotRefreshExpectation,
    publication::validate_snapshot_refresh_event,
};
use nsshared_identity::keys::IdentityKey;

fn category(error: &SnapshotRefreshError) -> &'static str {
    match error {
        SnapshotRefreshError::Contract(_) => "contract",
        SnapshotRefreshError::Envelope(_) => "envelope",
        SnapshotRefreshError::Source(_) => "source",
        SnapshotRefreshError::Encoding => "encoding",
        SnapshotRefreshError::Signer => "signer",
        SnapshotRefreshError::Recipient => "recipient",
        SnapshotRefreshError::Attempt => "attempt",
        SnapshotRefreshError::Scope => "scope",
        SnapshotRefreshError::Binding => "binding",
        SnapshotRefreshError::Stale => "stale",
        _ => "unknown",
    }
}

#[test]
fn snapshot_refresh_payload_vectors() {
    let vectors = nsshared_testkit::vectors!("account/publication/snapshot-refresh");
    let mut seen = 0;
    for v in vectors.iter().filter(|v| v.get("mode") == "payload") {
        seen += 1;
        let bytes = v.hex("bytes");
        let result = SnapshotRefresh::decode(&bytes);
        assert_eq!(
            result.is_ok(),
            v.get("decision") == "accepted",
            "{}: {result:?}",
            v.name()
        );
        if let Ok(value) = result {
            assert_eq!(value.canonical().unwrap(), bytes, "{}", v.name());
            if v.name() == "populated" {
                assert_eq!(value.boot_nonce, [3; 16]);
                assert_eq!(value.attempt_counter, 2);
                assert_eq!(value.served_realm.to_string(), "030C1G60R30C1G60R30C1G60R3");
                assert_eq!(value.scope, "nodes");
                assert_eq!(value.sequence, 5);
                let mut zero = value.clone();
                zero.sequence = 0;
                assert!(zero.canonical().is_err());
                let mut nonce = value;
                nonce.boot_nonce = [0; 16];
                assert!(nonce.canonical().is_err());
            }
        }
    }
    assert_eq!(seen, 20);
}

struct Fixture {
    subscription: PublicationSubscriptionRequest,
    binding: SignedSourceBinding,
    issuer: IdentityKey,
    pins: EnvelopePins,
}

fn fixture(v: &nsshared_testkit::vectors::Vector) -> Fixture {
    Fixture {
        subscription: PublicationSubscriptionRequest::decode(&v.hex("subscription")).unwrap(),
        binding: SignedSourceBinding::decode(&v.hex("binding")).unwrap(),
        issuer: IdentityKey::from_bytes(&v.hex_array("issuer")).unwrap(),
        pins: EnvelopePins::intersect(&[v.get("pin").into()], &[]).unwrap(),
    }
}

fn carrier<'a>(
    pins: &'a EnvelopePins,
    subscriber: IdentityKey,
    previous: Option<u64>,
) -> EnvelopeExpectation<'a> {
    EnvelopeExpectation {
        pins,
        direction: EnvelopeDirection::Response,
        recipient: subscriber,
        kind: CONFIG_SNAPSHOT_REFRESH,
        now_seconds: 100,
        previous_acceptance_seconds: previous,
    }
}

#[test]
fn snapshot_refresh_event_vectors() {
    let vectors = nsshared_testkit::vectors!("account/publication/snapshot-refresh");
    let mut seen = 0;
    for v in vectors.iter().filter(|v| v.get("mode") == "event") {
        seen += 1;
        let f = fixture(v);
        assert!(
            f.subscription
                .capabilities
                .iter()
                .any(|c| c == SNAPSHOT_REFRESH_CAPABILITY)
        );
        let current = [f.binding.clone()];
        let expected = SnapshotRefreshExpectation {
            issuer: f.issuer,
            subscription: &f.subscription,
            current: &current,
            last_sequence: v.opt("last_sequence").map(|s| s.parse().unwrap()),
        };
        let carrier = carrier(&f.pins, f.subscription.subscriber, None);
        let result =
            validate_snapshot_refresh_event(v.get("event"), v.get("data"), &carrier, &expected);
        match v.opt("error") {
            None => {
                let refresh = result.unwrap_or_else(|e| panic!("{}: {e:?}", v.name()));
                assert_eq!(refresh.sequence, 5);
                assert_eq!(
                    refresh.source_binding_digest,
                    SnapshotRefresh::source_binding_digest(&f.binding).unwrap()
                );
                let replay = EnvelopeExpectation {
                    previous_acceptance_seconds: Some(100),
                    ..carrier
                };
                assert!(matches!(
                    validate_snapshot_refresh_event(
                        v.get("event"),
                        v.get("data"),
                        &replay,
                        &expected
                    ),
                    Err(SnapshotRefreshError::Envelope(BootstrapError::Replay))
                ));
                let other = SnapshotRefreshExpectation {
                    issuer: f.subscription.subscriber,
                    ..expected
                };
                assert!(matches!(
                    validate_snapshot_refresh_event(
                        v.get("event"),
                        v.get("data"),
                        &carrier,
                        &other
                    ),
                    Err(SnapshotRefreshError::Signer)
                ));
                let none = SnapshotRefreshExpectation {
                    issuer: f.issuer,
                    subscription: &f.subscription,
                    current: &[],
                    last_sequence: None,
                };
                let twice = [f.binding.clone(), f.binding.clone()];
                let twice = SnapshotRefreshExpectation {
                    current: &twice,
                    ..none
                };
                assert!(matches!(
                    validate_snapshot_refresh_event(
                        v.get("event"),
                        v.get("data"),
                        &carrier,
                        &twice
                    ),
                    Err(SnapshotRefreshError::Binding)
                ));
            }
            Some(error) => {
                let refusal = result.expect_err(v.name());
                assert_eq!(category(&refusal), error, "{}: {refusal:?}", v.name());
            }
        }
    }
    assert!(seen > 20);
}

#[test]
fn snapshot_refresh_event_data_round_trips_signed_carrier() {
    let vectors = nsshared_testkit::vectors!("account/publication/snapshot-refresh");
    let v = vectors.iter().find(|v| v.name() == "event").unwrap();
    let f = fixture(v);
    let payload = SnapshotRefresh {
        boot_nonce: f.subscription.boot_nonce,
        attempt_counter: f.subscription.attempt_counter,
        served_realm: f.binding.binding.served_realm,
        scope: "s".repeat(256),
        source_binding_digest: SnapshotRefresh::source_binding_digest(&f.binding).unwrap(),
        sequence: u64::MAX,
    };
    let signer = SigningKey::from_bytes(&[2; 32]);
    let mut envelope = BootstrapEnvelope {
        direction: EnvelopeDirection::Response,
        signer: f.issuer,
        recipient: Some(f.subscription.subscriber),
        kind: CONFIG_SNAPSHOT_REFRESH.into(),
        unix_seconds: 100,
        nonce: [7; 16],
        payload: payload.canonical().unwrap(),
        signature: [0; 64],
    };
    envelope.signature = signer.sign(&envelope.signing_input().unwrap()).to_bytes();
    let data = SnapshotRefresh::event_data(&envelope).unwrap();
    assert!(data.len() <= MAX_SNAPSHOT_REFRESH_EVENT_BYTES);
    let decoded = BootstrapEnvelope::decode(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, &data).unwrap(),
    )
    .unwrap();
    assert_eq!(decoded, envelope);

    let mut missing = envelope.clone();
    missing.recipient = None;
    assert!(matches!(
        SnapshotRefresh::event_data(&missing),
        Err(SnapshotRefreshError::Recipient)
    ));
    let mut request = envelope.clone();
    request.direction = EnvelopeDirection::Request;
    assert!(SnapshotRefresh::event_data(&request).is_err());
    let mut kind = envelope.clone();
    kind.kind = "config.snapshot".into();
    assert!(SnapshotRefresh::event_data(&kind).is_err());
    let mut nonce = envelope.clone();
    nonce.nonce = [0; 16];
    assert!(SnapshotRefresh::event_data(&nonce).is_err());
    let mut garbage = envelope;
    garbage.payload = vec![0];
    assert!(SnapshotRefresh::event_data(&garbage).is_err());
    assert_eq!(CONFIG_SNAPSHOT_REFRESH, "config.snapshot.refresh");
    assert_eq!(CONFIG_SNAPSHOT_REFRESH_EVENT, "config-snapshot-refresh.v1");
    assert_eq!(SNAPSHOT_REFRESH_CAPABILITY, "snapshot_refresh_v1");
}

#[test]
fn snapshot_refresh_on_change_capability_is_a_distinct_producer_declaration() {
    assert_eq!(
        SNAPSHOT_REFRESH_ON_CHANGE_CAPABILITY,
        "snapshot_refresh_on_change_v1"
    );
    assert_ne!(
        SNAPSHOT_REFRESH_ON_CHANGE_CAPABILITY,
        SNAPSHOT_REFRESH_CAPABILITY
    );
}
