#![allow(clippy::unwrap_used)]

use ed25519_dalek::Signer;
use nsshared_control::account::{
    control::MembershipScope,
    publication::{
        AcceptedPublication, FamilyRegistry, PublicationChannel, PublicationContent,
        PublicationDecision, PublicationEvent, PublicationExpectation, PublicationKey,
        PublicationOutcome, PublicationScope, decide_publication, encode_publication,
        publication_channel,
    },
    subnet::{
        SubnetLanDnsLiteral, SubnetLanDnsPair, SubnetLanDnsPublication, SubnetLanDnsRouteRef,
    },
};
use nsshared_control::service::ServiceRef;
use nsshared_identity::{keys::IdentitySecret, realm::RealmId};

#[test]
fn lan_dns_replaces_only_its_snapshot_kind() {
    assert_eq!(
        publication_channel(4, "subnet-lan-dns"),
        Some(PublicationChannel::Snapshot)
    );
    assert_eq!(
        FamilyRegistry
            .replacement(4, "subnet-lan-dns")
            .map(|rule| rule.clears),
        Some("literal-suffixes,directed-pairs")
    );
    assert_eq!(publication_channel(3, "subnet-lan-dns"), None);
    assert_ne!(
        FamilyRegistry.replacement(4, "subnet-routes"),
        FamilyRegistry.replacement(4, "subnet-lan-dns")
    );
}

fn authority() -> SubnetLanDnsPublication {
    let recipient = *IdentitySecret::from_seed([51; 32]).public().as_bytes();
    let reference = |id, publisher| SubnetLanDnsRouteRef {
        resource: ServiceRef {
            nsd_id: [1; 16],
            network_id: [2; 16],
            service_id: [id; 16],
        },
        publisher,
        binding_generation: u64::from(id),
        route_digest: [id; 32],
    };
    let source = reference(3, recipient);
    let target = reference(4, *IdentitySecret::from_seed([17; 32]).public().as_bytes());
    SubnetLanDnsPublication {
        nsd_id: [1; 16],
        network_id: [2; 16],
        recipient,
        routes_version: 19,
        literals: vec![SubnetLanDnsLiteral {
            target,
            canonical_suffix: "lab.test.subnet.ns.io".into(),
            short_suffix: None,
        }],
        directed: vec![SubnetLanDnsPair {
            source,
            target,
            node_acl_version: 27,
            subnet_policy_generation: 29,
            pair_generation: 31,
        }],
    }
}

#[test]
fn lan_dns_codec_does_not_normalize_invalid_authority() {
    let expected = authority();
    let encoded = expected.canonical().unwrap();
    let vector = nsshared_testkit::hex::unhex(concat!(
        "870150010101010101010101010101010101015002020202020202020202020202020202582017cb79fb2b4120f2b1ec",
        "65e4198d6e08b28e813feb01e4a400839b85e18080ce1381838458348350010101010101010101010101010101015002",
        "02020202020202020202020202020250040404040404040404040404040404045820d04ab232742bb4ab3a1368bd4615",
        "e4e6d0224ab71a016baf8520a332c9778737045820040404040404040404040404040404040404040404040404040404",
        "0404040404756c61622e746573742e7375626e65742e6e732e696ff68185845834835001010101010101010101010101",
        "01010150020202020202020202020202020202025003030303030303030303030303030303582017cb79fb2b4120f2b1",
        "ec65e4198d6e08b28e813feb01e4a400839b85e18080ce03582003030303030303030303030303030303030303030303",
        "030303030303030303038458348350010101010101010101010101010101015002020202020202020202020202020202",
        "50040404040404040404040404040404045820d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9",
        "7787370458200404040404040404040404040404040404040404040404040404040404040404181b181d181f",
    ));
    assert_eq!(encoded, vector);
    assert_eq!(SubnetLanDnsPublication::decode(&encoded).unwrap(), expected);
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert!(SubnetLanDnsPublication::decode(&trailing).is_err());
    assert!(SubnetLanDnsPublication::decode(&encoded[..encoded.len() - 1]).is_err());
    assert!(SubnetLanDnsPublication::decode(&[0x87, 0x18, 0x01]).is_err());
    for mutate in [
        |item: &mut SubnetLanDnsPublication| item.routes_version = 0,
        |item: &mut SubnetLanDnsPublication| {
            item.literals[0].canonical_suffix.make_ascii_uppercase()
        },
        |item: &mut SubnetLanDnsPublication| {
            item.literals[0].short_suffix = Some("lab..subnet".into())
        },
        |item: &mut SubnetLanDnsPublication| item.literals[0].target.resource.network_id = [23; 16],
        |item: &mut SubnetLanDnsPublication| item.literals[0].target.binding_generation = 0,
        |item: &mut SubnetLanDnsPublication| item.literals[0].target.publisher = [2; 32],
        |item: &mut SubnetLanDnsPublication| {
            item.recipient = *IdentitySecret::from_seed([75; 32]).public().as_bytes()
        },
        |item: &mut SubnetLanDnsPublication| item.directed[0].pair_generation = 0,
        |item: &mut SubnetLanDnsPublication| item.directed[0].target = item.directed[0].source,
        |item: &mut SubnetLanDnsPublication| item.directed.push(item.directed[0]),
        |item: &mut SubnetLanDnsPublication| item.literals.resize(257, item.literals[0].clone()),
    ] {
        let mut invalid = expected.clone();
        mutate(&mut invalid);
        assert!(invalid.canonical().is_err(), "{invalid:?}");
    }
}

#[test]
fn lan_dns_snapshot_joins_authenticated_recipient_and_membership() {
    let producer = IdentitySecret::from_seed([17; 32]);
    let recipient = IdentitySecret::from_seed([51; 32]).public();
    let key = PublicationKey {
        issuer: producer.public(),
        recipient,
        served_realm: RealmId::from_bytes([2; 16]),
        scope: "nodes",
        family: 4,
        kind: "subnet-lan-dns",
    };
    let scopes = [PublicationScope {
        served_realm: key.served_realm,
        scope: key.scope,
    }];
    let expected = PublicationExpectation {
        issuer: key.issuer,
        recipient,
        scopes: &scopes,
        channel: PublicationChannel::Snapshot,
        now_seconds: 150,
    };
    let sign = |payload: &[u8], complete, version| {
        let content = PublicationContent {
            key,
            channel: PublicationChannel::Snapshot,
            complete,
            version,
            issued_seconds: 100,
            expires_seconds: 200,
            outcome: PublicationOutcome::Data,
            payload,
        };
        let signature = producer
            .signing_key()
            .sign(&content.signing_input().unwrap())
            .to_bytes();
        encode_publication(&content, &signature).unwrap()
    };
    let mut authority = authority();
    let wire = sign(&authority.canonical().unwrap(), true, 20);
    assert!(matches!(
        decide_publication(&[], Some(&wire), &expected),
        PublicationDecision::Replace(_)
    ));
    let event = PublicationEvent::decode(&wire).unwrap();
    let own_membership = MembershipScope {
        nsd_id: [1; 16],
        network_id: [2; 16],
    };
    assert!(
        event
            .validate_routing_context(recipient, &own_membership)
            .is_ok()
    );
    let another_nsd = MembershipScope {
        nsd_id: [3; 16],
        ..own_membership
    };
    assert!(
        event
            .validate_routing_context(recipient, &another_nsd)
            .is_err()
    );
    assert!(matches!(
        decide_publication(
            &[AcceptedPublication { key, version: 20 }],
            Some(&wire),
            &expected
        ),
        PublicationDecision::Refused(_)
    ));

    authority.literals.clear();
    authority.directed.clear();
    let withdrawal = authority.canonical().unwrap();
    let wire = sign(&withdrawal, true, 21);
    let event = PublicationEvent::decode(&wire).unwrap();
    assert_eq!(
        event.decode_subnet_lan_dns_payload().unwrap(),
        Some(authority.clone())
    );
    assert!(matches!(
        decide_publication(&[], Some(&wire), &expected),
        PublicationDecision::Replace(_)
    ));
    authority.network_id = [8; 16];
    let other_network = authority.canonical().unwrap();
    authority.network_id = [2; 16];
    authority.recipient = *producer.public().as_bytes();
    let other_recipient = authority.canonical().unwrap();
    for wire in [
        sign(&withdrawal, false, 21),
        sign(&[], true, 21),
        sign(&[0xff], true, 21),
        sign(&other_network, true, 21),
        sign(&other_recipient, true, 21),
    ] {
        assert!(matches!(
            decide_publication(&[], Some(&wire), &expected),
            PublicationDecision::Refused(_)
        ));
    }
}
