#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use ed25519_dalek::{Signer, SigningKey};
use nsshared_codec::cbor::CborWriter;
use nsshared_control::{
    account::publication::DeliveryContext, account::publication::PUBLICATION_CLOCK_SKEW_SECONDS,
    account::publication::PublicationChannel, account::publication::PublicationDecision,
    account::publication::PublicationError, account::publication::PublicationExpectation,
    account::publication::PublicationScope, account::publication::SourceError,
    account::publication::SourcePublication, account::publication::decide_source_snapshot,
    account::publication::encode_source_publication,
    account::publication::source_publication_signing_input,
};

#[test]
fn a_signed_stream_entry_rejects_the_entire_source_bound_poll() {
    let vectors = nsshared_testkit::vectors!("account/publication/source-selection");
    let fixture = |name: &str| {
        vectors
            .iter()
            .find(|v| v.name() == name)
            .unwrap()
            .hex("bytes")
    };
    let valid_raw = fixture("current-b");
    let valid = SourcePublication::decode(&valid_raw).unwrap();
    let stream_raw = fixture("source-public-edge");
    let stream = SourcePublication::decode(&stream_raw).unwrap();
    let pending = DeliveryContext::Snapshot {
        boot_nonce: [4; 16],
        attempt_counter: 1,
        correlation: [5; 16],
    };
    let binding = &valid.binding().binding;
    let scopes = [PublicationScope {
        served_realm: binding.served_realm,
        scope: &binding.scope,
    }];
    let expected = PublicationExpectation {
        issuer: binding.nsd,
        recipient: binding.recipient,
        scopes: &scopes,
        channel: PublicationChannel::Snapshot,
        now_seconds: 150,
    };
    let snapshot = |entries: &[&[u8]]| {
        let mut out = CborWriter::default();
        out.array(2).uint(1).array(entries.len());
        for entry in entries {
            out.bytes(entry);
        }
        out.into_bytes()
    };
    let good = snapshot(&[&valid_raw]);
    let decisions = decide_source_snapshot(&[], &good, binding, &pending, &expected).unwrap();
    assert!(matches!(
        decisions.as_slice(),
        [PublicationDecision::Replace(_)]
    ));

    // The actual authority signs a snapshot delivery association for a valid
    // stream-owned event. Both signatures remain valid; only ownership is wrong.
    let event = stream.event().unwrap();
    assert_eq!(event.content().channel, PublicationChannel::Stream);
    let key = SigningKey::from_bytes(&[2; 32]);
    assert_eq!(key.verifying_key().as_bytes(), binding.nsd.as_bytes());
    let message =
        source_publication_signing_input(valid.binding(), &pending, event.canonical()).unwrap();
    let signature = key.sign(&message).to_bytes();
    let wrong = encode_source_publication(valid.binding(), &pending, event.canonical(), &signature)
        .unwrap();
    let mixed = snapshot(&[&wrong, &valid_raw]);
    let result = decide_source_snapshot(&[], &mixed, binding, &pending, &expected);
    assert!(
        result.is_err(),
        "wrong-channel poll exposed actions: {result:?}"
    );
}

#[test]
fn a_snapshot_entry_issued_within_the_skew_is_accepted() {
    let vectors = nsshared_testkit::vectors!("account/publication/source-selection");
    let fixture = |name: &str| {
        vectors
            .iter()
            .find(|v| v.name() == name)
            .unwrap()
            .hex("bytes")
    };
    let skewed_raw = fixture("skewed-b");
    let skewed = SourcePublication::decode(&skewed_raw).unwrap();
    let future_raw = fixture("future-b");
    let future = SourcePublication::decode(&future_raw).unwrap();
    let now_seconds = 150;
    let skewed_issue = skewed.event().unwrap().content().issued_seconds;
    assert!(skewed_issue > now_seconds);
    assert!(skewed_issue <= now_seconds + PUBLICATION_CLOCK_SKEW_SECONDS);
    assert_eq!(
        future.event().unwrap().content().issued_seconds,
        now_seconds + PUBLICATION_CLOCK_SKEW_SECONDS + 1
    );
    let pending = DeliveryContext::Snapshot {
        boot_nonce: [4; 16],
        attempt_counter: 1,
        correlation: [5; 16],
    };
    let binding = &skewed.binding().binding;
    let scopes = [PublicationScope {
        served_realm: binding.served_realm,
        scope: &binding.scope,
    }];
    let expected = PublicationExpectation {
        issuer: binding.nsd,
        recipient: binding.recipient,
        scopes: &scopes,
        channel: PublicationChannel::Snapshot,
        now_seconds,
    };
    let snapshot = |entry: &[u8]| {
        let mut out = CborWriter::default();
        out.array(2).uint(1).array(1).bytes(entry);
        out.into_bytes()
    };
    let skewed_snapshot = snapshot(&skewed_raw);
    let decisions =
        decide_source_snapshot(&[], &skewed_snapshot, binding, &pending, &expected).unwrap();
    assert!(matches!(
        decisions.as_slice(),
        [PublicationDecision::Replace(_)]
    ));
    let future_snapshot = snapshot(&future_raw);
    let refused = decide_source_snapshot(&[], &future_snapshot, binding, &pending, &expected);
    assert!(
        matches!(
            refused,
            Err(SourceError::Publication(PublicationError::Field))
        ),
        "{refused:?}"
    );
}
