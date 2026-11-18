#![allow(clippy::unwrap_used, clippy::panic)]

use ed25519_dalek::Signer;
use nsshared_codec::cbor::CborWriter;
use nsshared_control::account::{
    publication::{
        PublicationChannel, PublicationDecision, PublicationEvent, PublicationExpectation,
        PublicationScope, decide_publication,
    },
    subnet::SubnetPublication,
};
use nsshared_identity::keys::{IdentityKey, IdentitySecret};

#[test]
fn shared_decision_accepts_consumer_v2_empty() {
    use nsshared_control::account::publication::{
        PublicationContent, PublicationKey, PublicationOutcome, encode_publication,
    };
    let issuer = IdentitySecret::from_seed([17; 32]);
    let recipient = IdentitySecret::from_seed([51; 32]).public();
    let mut payload = CborWriter::default();
    payload
        .array(7)
        .uint(2)
        .uint(4)
        .bytes(&[1; 16])
        .bytes(&[2; 16])
        .bytes(recipient.as_bytes())
        .uint(7)
        .array(0);
    let payload = payload.into_bytes();
    assert!(SubnetPublication::decode(&payload).is_err());
    let key = PublicationKey {
        issuer: issuer.public(),
        recipient,
        served_realm: nsshared_identity::realm::RealmId::from_bytes([2; 16]),
        scope: "nodes",
        family: 4,
        kind: "subnet-routes",
    };
    let content = PublicationContent {
        key,
        channel: PublicationChannel::Snapshot,
        complete: true,
        version: 7,
        issued_seconds: 100,
        expires_seconds: 200,
        outcome: PublicationOutcome::Data,
        payload: &payload,
    };
    let signature = issuer
        .signing_key()
        .sign(&content.signing_input().unwrap())
        .to_bytes();
    let wire = encode_publication(&content, &signature).unwrap();
    let event = PublicationEvent::decode(&wire).unwrap();
    let scopes = [PublicationScope {
        served_realm: key.served_realm,
        scope: "nodes",
    }];
    let expected = PublicationExpectation {
        issuer: key.issuer,
        recipient,
        scopes: &scopes,
        channel: PublicationChannel::Snapshot,
        now_seconds: 150,
    };
    assert!(matches!(
        decide_publication(&[], Some(&wire), &expected),
        PublicationDecision::Replace(_)
    ));
    assert_eq!(event.content().payload, payload);
    let _: IdentityKey = recipient;
}

use nsshared_control::account::{
    control::MembershipScope,
    publication::{
        AcceptedPublication, DeliveryContext, SignedSourceBinding, SourcePublication,
        decide_source_publication,
    },
    subnet::{
        ConsumerSubnetPublication, ConsumerSubnetPublicationV2, SUBNET_ROUTES_V2_CAPABILITY,
        SubnetAdmission, SubnetPrefix, SubnetSelection,
    },
};
use nsshared_testkit::hex::unhex;
use serde_json::Value;

fn corpus() -> Value {
    serde_json::from_str(nsshared_testkit::consumer_subnet::shared_vectors()).unwrap()
}
fn raw(row: &Value, field: &str) -> Vec<u8> {
    unhex(row[field].as_str().unwrap())
}
fn key(row: &Value, field: &str) -> IdentityKey {
    IdentityKey::from_bytes(&raw(row, field).try_into().unwrap()).unwrap()
}

#[test]
fn independent_consumer_codec_vectors() {
    let document = corpus();
    let rows = document["consumer_codec_vectors"].as_array().unwrap();
    assert!(rows.len() >= 60);
    for row in rows {
        let bytes = raw(row, "payload_hex");
        let decoded = ConsumerSubnetPublication::decode(&bytes);
        assert_eq!(
            decoded.is_ok(),
            row["expect"] == "accept",
            "{}: {decoded:?}",
            row["name"]
        );
        let Ok(value) = decoded else { continue };
        assert_eq!(value.canonical().unwrap(), bytes, "{}", row["name"]);
        match &value {
            ConsumerSubnetPublication::V1(_) => {
                assert!(ConsumerSubnetPublicationV2::decode(&bytes).is_err());
                assert!(
                    value
                        .entries()
                        .all(|(tag, _)| tag == SubnetAdmission::SelectionRequired)
                );
            }
            ConsumerSubnetPublication::V2(v2) => {
                assert!(SubnetPublication::decode(&bytes).is_err());
                assert_eq!(ConsumerSubnetPublicationV2::decode(&bytes).unwrap(), *v2);
                let mut invalid = v2.clone();
                invalid.revision = 0;
                assert!(invalid.canonical().is_err());
                if let Some(first) = v2.entries.first() {
                    let mut invalid = v2.clone();
                    invalid.entries[0].route.client = [0; 32];
                    assert!(invalid.canonical().is_err());
                    let mut invalid = v2.clone();
                    invalid.entries[0].admission = SubnetAdmission::OrdinaryAutomatic;
                    invalid.entries[0].route.selection = SubnetSelection::Explicit(vec![]);
                    assert!(invalid.canonical().is_err());
                    let mut invalid = v2.clone();
                    invalid.entries = vec![first.clone(); 257];
                    assert!(invalid.canonical().is_err());
                }
            }
        }
    }
    assert!(ConsumerSubnetPublication::decode(&[]).is_err());
    assert!(ConsumerSubnetPublication::decode(&vec![0; 1_048_577]).is_err());
    assert!(ConsumerSubnetPublicationV2::decode(&vec![0; 1_048_577]).is_err());
}

#[test]
fn independent_signed_consumer_decisions_and_context() {
    let document = corpus();
    let rows = document["consumer_publication_vectors"].as_array().unwrap();
    assert!(rows.len() >= 50);
    for row in rows {
        let wire = raw(row, "source_publication_hex");
        let source_bytes = raw(row, "source_hex");
        let source = SignedSourceBinding::decode(&source_bytes).unwrap();
        let pending = DeliveryContext::decode(&raw(row, "pending_hex")).unwrap();
        let scopes = [PublicationScope {
            served_realm: source.binding.served_realm,
            scope: "nodes",
        }];
        let expected = PublicationExpectation {
            issuer: key(row, "issuer_hex"),
            recipient: key(row, "recipient_hex"),
            scopes: &scopes,
            channel: PublicationChannel::Snapshot,
            now_seconds: row["now_seconds"].as_u64().unwrap(),
        };
        let presented = SourcePublication::decode(&wire).unwrap();
        let event = presented.event().unwrap();
        let prior = row["prior_version"].as_u64().unwrap();
        let states = if prior == 0 {
            vec![]
        } else {
            vec![AcceptedPublication {
                key: event.content().key,
                version: prior,
            }]
        };
        let membership = MembershipScope {
            nsd_id: raw(row, "nsd_id_hex").try_into().unwrap(),
            network_id: raw(row, "network_id_hex").try_into().unwrap(),
        };
        let decision =
            decide_source_publication(&states, Some(&wire), &source.binding, &pending, &expected);
        let accepted = match &decision {
            Ok(PublicationDecision::Replace(event) | PublicationDecision::Withdraw(event)) => event
                .validate_routing_context(expected.recipient, &membership)
                .is_ok(),
            _ => false,
        };
        assert_eq!(
            accepted,
            row["expect"] == "accept",
            "{}: {decision:?}",
            row["name"]
        );
        if accepted {
            assert_eq!(event.canonical(), raw(row, "publication_hex"));
            assert_eq!(event.content().payload, raw(row, "payload_hex"));
            if let Some(decoded) = event.decode_consumer_subnet_payload().unwrap() {
                assert_eq!(decoded.canonical().unwrap(), event.content().payload);
                assert_eq!(decoded.nsd_id(), membership.nsd_id);
                assert_eq!(decoded.network_id(), membership.network_id);
                assert_eq!(decoded.recipient(), *expected.recipient.as_bytes());
                assert_eq!(decoded.revision(), event.content().version);
                if matches!(decoded, ConsumerSubnetPublication::V2(_)) {
                    assert!(event.decode_subnet_payload().is_err());
                }
            }
        }
        // The plain shared decision must also refuse every signed malformed v2.
        if row["name"].as_str().unwrap().starts_with("malformed-") {
            assert!(
                matches!(
                    decide_publication(&[], Some(event.canonical()), &expected),
                    PublicationDecision::Refused(_)
                ),
                "{}",
                row["name"]
            );
        }
        assert_eq!(states.len(), usize::from(prior != 0));
    }
}

#[test]
fn v1_replacement_cannot_inherit_automatic_admission() {
    let document = corpus();
    let rows = document["consumer_publication_vectors"].as_array().unwrap();
    let get = |name: &str| {
        raw(
            rows.iter().find(|v| v["name"] == name).unwrap(),
            "payload_hex",
        )
    };
    let old = ConsumerSubnetPublication::decode(&get("ordinary")).unwrap();
    assert_eq!(
        old.entries().next().unwrap().0,
        SubnetAdmission::OrdinaryAutomatic
    );
    for replacement in ["newer-v1", "tag-downgrade"] {
        let current = ConsumerSubnetPublication::decode(&get(replacement)).unwrap();
        assert!(current.revision() > old.revision());
        assert_eq!(
            current.entries().next().unwrap().1,
            old.entries().next().unwrap().1
        );
        assert!(
            current
                .entries()
                .all(|(tag, _)| tag == SubnetAdmission::SelectionRequired)
        );
    }
    for empty in ["empty-v1", "empty-v2"] {
        assert_eq!(
            ConsumerSubnetPublication::decode(&get(empty))
                .unwrap()
                .entries()
                .count(),
            0
        );
    }
}

#[test]
fn consumer_constructed_encoding_enforces_size_bound() {
    let document = corpus();
    let boundary = document["consumer_codec_vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "route-count-boundary")
        .unwrap();
    let mut publication =
        ConsumerSubnetPublicationV2::decode(&raw(boundary, "payload_hex")).unwrap();
    for entry in &mut publication.entries {
        entry.route.real = SubnetPrefix {
            address: "10.0.0.0".parse().unwrap(),
            length: 8,
        };
        entry.route.mapped = SubnetPrefix {
            address: "fd64:1::a00:0".parse().unwrap(),
            length: 104,
        };
        entry.route.selection = SubnetSelection::Explicit(vec![entry.route.real]);
        entry.route.exclusions = (0..256)
            .map(|n| SubnetPrefix {
                address: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, n as u8)),
                length: 32,
            })
            .collect();
        entry.route.bypasses = (0..256)
            .map(|n| SubnetPrefix {
                address: std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 1, n as u8)),
                length: 32,
            })
            .collect();
    }
    assert!(matches!(
        publication.canonical(),
        Err(nsshared_control::account::subnet::SubnetError::Bounds)
    ));
}

#[test]
fn shared_corpus_preserves_all_acceptance_cases_and_byte_controls() {
    let document = corpus();
    assert_eq!(
        document["consumer_capture"]["capability"],
        SUBNET_ROUTES_V2_CAPABILITY
    );
    let cases: Vec<_> = document["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["id"].as_str().unwrap().starts_with("AC"))
        .collect();
    assert_eq!(cases.len(), 23);
    for (index, case) in cases.iter().enumerate() {
        assert_eq!(case["id"], format!("AC{:02}", index + 1));
        for name in case["wire_vectors"].as_array().unwrap() {
            assert!(
                document["consumer_publication_vectors"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| &v["name"] == name)
            );
        }
    }
    let seed = nsshared_testkit::vectors!("account/subnet/selection")
        .into_iter()
        .find(|v| v.name() == "subnet-explicit")
        .unwrap();
    let v1 = ConsumerSubnetPublication::decode(&seed.hex("canonical")).unwrap();
    for name in ["selection-required", "ordinary-automatic"] {
        let row = document["consumer_codec_vectors"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["name"] == name)
            .unwrap();
        let v2 = ConsumerSubnetPublication::decode(&raw(row, "payload_hex")).unwrap();
        assert_eq!(
            v1.entries().next().unwrap().1,
            v2.entries().next().unwrap().1
        );
        assert_eq!(
            v2.entries().next().unwrap().0 as u64,
            u64::from(name == "ordinary-automatic")
        );
    }
}
