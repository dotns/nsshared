#![allow(clippy::unwrap_used, clippy::panic)]

use nsshared_control::account::{
    edge::{
        PublicEdge, PublicIngressBillingBinding, PublicIngressBillingPublication,
        public_ingress_route_commitment,
    },
    publication::{
        PublicationChannel, PublicationDecision, PublicationExpectation, PublicationScope,
        SourceBinding, SourcePublication, decide_source_publication,
    },
    usage::{
        PUBLIC_INGRESS_USAGE_CAPABILITY, PublicIngressUsageRow, UsageAnswer,
        UsageProfilePublication, UsageReport, UsageRows,
    },
};
use nsshared_testkit::hex::unhex;

fn fixture(name: &str) -> Vec<u8> {
    nsshared_testkit::vectors!("account/usage/public-ingress")
        .iter()
        .find(|v| v.name() == name)
        .unwrap()
        .hex("bytes")
}

#[test]
fn public_ingress_independent_vectors() {
    let history = PublicIngressBillingBinding::decode(&fixture("binding")).unwrap();
    for v in nsshared_testkit::vector_fields!("account/usage/public-ingress") {
        let raw = unhex(v["bytes"]);
        let result = match v["kind"] {
            "row" => PublicIngressUsageRow::decode(&raw).and_then(|x| x.canonical()),
            "binding" => PublicIngressBillingBinding::decode(&raw).and_then(|x| x.canonical()),
            "publication" => {
                PublicIngressBillingPublication::decode(&raw).and_then(|x| x.canonical())
            }
            "report" => UsageReport::decode(&raw).and_then(|x| x.canonical()),
            "retention" => {
                let seal = nsshared_control::account::usage::RetentionSeal::decode(&raw).unwrap();
                assert_eq!(seal.canonical().unwrap(), raw);
                assert!(UsageReport::decode(&raw).is_err());
                assert!(
                    nsshared_control::account::usage::RetentionSeal::decode(&fixture(
                        "http-request"
                    ))
                    .is_err()
                );
                continue;
            }
            "answer" => UsageAnswer::decode(&raw).and_then(|x| x.canonical()),
            "catalogue" => {
                let x = UsageProfilePublication::decode(&raw);
                assert!(x.is_ok());
                assert!(
                    x.as_ref()
                        .unwrap()
                        .supports_public_ingress(
                            history.gateway,
                            &[PUBLIC_INGRESS_USAGE_CAPABILITY.to_owned()]
                        )
                        .unwrap()
                );
                assert!(
                    !x.as_ref()
                        .unwrap()
                        .supports_public_ingress(history.gateway, &[])
                        .unwrap()
                );
                assert_eq!(x.unwrap().canonical().unwrap(), raw);
                continue;
            }
            "lifetime" => PublicIngressBillingBinding::decode(&raw).and_then(|x| {
                x.validate_lifetime(&history)?;
                x.canonical()
            }),
            "history" => PublicIngressUsageRow::decode(&raw).and_then(|x| {
                x.validate_binding(&history)?;
                x.canonical()
            }),
            _ => continue,
        };
        assert_eq!(
            result.is_ok(),
            v["expect"] == "accept",
            "{}: {result:?}",
            v["name"]
        );
        if let Ok(encoded) = result {
            assert_eq!(encoded, raw, "{}", v["name"]);
        }
    }
}

#[test]
fn public_ingress_route_key_and_retained_history() {
    let binding = PublicIngressBillingBinding::decode(&fixture("binding")).unwrap();
    let source = SourceBinding::decode(&fixture("source")).unwrap();
    let edge = PublicEdge::decode(&fixture("edge")).unwrap();
    assert_eq!(
        public_ingress_route_commitment(
            &source,
            &edge,
            binding.route_network,
            &binding.route_id,
            binding.protocol
        )
        .unwrap(),
        binding.route_commitment
    );
    binding.validate_route(&source, &edge).unwrap();
    let mut row = PublicIngressUsageRow::decode(&fixture("row")).unwrap();
    assert_eq!(
        row.aggregation_key(&binding).unwrap(),
        fixture("aggregation-key")
    );
    let original = row.aggregation_key(&binding).unwrap();
    row.quantity.completed_bytes += 1;
    assert_eq!(row.aggregation_key(&binding).unwrap(), original);
    row.quantity.direction = nsshared_control::account::usage::ServiceDirection::ProviderToClient;
    assert_ne!(row.aggregation_key(&binding).unwrap(), original);
    let mut replacement = binding.clone();
    replacement.source.source_generation += 1;
    assert!(replacement.validate_route(&source, &edge).is_err());
    let mut route = edge.clone();
    route.realms[0].routes[0].virtual_port += 1;
    assert!(binding.validate_route(&source, &route).is_err());
    for index in 0..3 {
        let mut changed = binding.clone();
        match index {
            0 => changed.source.source_generation += 1,
            1 => changed.route_commitment[0] ^= 1,
            _ => changed.source.contribution[0] ^= 1,
        }
        assert_ne!(
            row.aggregation_key(&changed).unwrap(),
            row.aggregation_key(&binding).unwrap()
        );
    }
}

#[test]
fn public_ingress_signed_publication_and_refresh() {
    let source = SourceBinding::decode(&fixture("source")).unwrap();
    let scopes = [PublicationScope {
        served_realm: source.served_realm,
        scope: &source.scope,
    }];
    let expected = PublicationExpectation {
        issuer: source.nsd,
        recipient: source.recipient,
        scopes: &scopes,
        channel: PublicationChannel::Stream,
        now_seconds: 150,
    };
    for v in nsshared_testkit::vector_fields!("account/usage/public-ingress")
        .into_iter()
        .filter(|v| v["kind"] == "signed")
    {
        let raw = unhex(v["bytes"]);
        let decoded = match SourcePublication::decode(&raw) {
            Ok(value) => value,
            Err(error) => {
                assert_eq!(v["expect"], "reject", "{}: {error:?}", v["name"]);
                continue;
            }
        };
        let result =
            decide_source_publication(&[], Some(&raw), &source, decoded.delivery(), &expected);
        let accepted = matches!(result, Ok(PublicationDecision::Replace(_)));
        assert_eq!(
            accepted,
            v["expect"] == "accept",
            "{}: {result:?}",
            v["name"]
        );
        if accepted {
            let event = decoded.event().unwrap();
            let payload = event
                .decode_public_ingress_billing_payload()
                .unwrap()
                .unwrap();
            payload.validate_source(&source).unwrap();
            assert_eq!(
                payload.bindings.len(),
                if v["name"] == "signed-empty" { 0 } else { 1 }
            );
            if !payload.bindings.is_empty() {
                assert_eq!(
                    payload.bindings[0],
                    PublicIngressBillingBinding::decode(&fixture("binding")).unwrap()
                );
            }
        }
    }
}

#[test]
fn public_ingress_report_roundtrip_and_ack() {
    let report = UsageReport::decode(&fixture("http-request")).unwrap();
    let UsageRows::PublicIngress(rows) = &report.rows else {
        panic!("wrong rows")
    };
    let binding = PublicIngressBillingBinding::decode(&fixture("binding")).unwrap();
    rows[0].validate_binding(&binding).unwrap();
    UsageAnswer::decode(&fixture("ack"))
        .unwrap()
        .validate_for(&report)
        .unwrap();
    report.validate_duplicate(&report).unwrap();
}

#[test]
fn public_ingress_scope_opt_in_and_snapshot_channel() {
    use nsshared_control::account::publication::{
        DeliveryContext, PublicationSubscriptionRequest, SubscriptionScope, decide_source_snapshot,
    };
    let source = SourceBinding::decode(&fixture("source")).unwrap();
    let mut request = PublicationSubscriptionRequest {
        subscriber: source.recipient,
        scopes: vec![SubscriptionScope {
            issuer: source.nsd,
            recipient: source.recipient,
            served_realm: source.served_realm,
            scope: source.scope.clone(),
        }],
        capabilities: vec![],
        public_ingress: vec![0],
        boot_nonce: [1; 16],
        attempt_counter: 1,
        service_control: None,
        exit_installation: None,
        network_identities: vec![],
    };
    assert!(!request.requests_public_ingress_billing(0));
    request
        .capabilities
        .push(PUBLIC_INGRESS_USAGE_CAPABILITY.to_owned());
    assert!(request.requests_public_ingress_billing(0));
    assert!(!request.requests_public_ingress_billing(1));
    let bytes = request.canonical().unwrap();
    assert!(
        PublicationSubscriptionRequest::decode(&bytes)
            .unwrap()
            .requests_public_ingress_billing(0)
    );
    request.public_ingress.clear();
    assert!(!request.requests_public_ingress_billing(0));
    let raw = fixture("signed-complete");
    let mut out = nsshared_codec::cbor::CborWriter::default();
    out.array(2).uint(1).array(1).bytes(&raw);
    let scopes = [PublicationScope {
        served_realm: source.served_realm,
        scope: &source.scope,
    }];
    let expected = PublicationExpectation {
        issuer: source.nsd,
        recipient: source.recipient,
        scopes: &scopes,
        channel: PublicationChannel::Snapshot,
        now_seconds: 150,
    };
    let pending = DeliveryContext::Snapshot {
        boot_nonce: [12; 16],
        attempt_counter: 1,
        correlation: [13; 16],
    };
    assert!(decide_source_snapshot(&[], &out.into_bytes(), &source, &pending, &expected).is_err());
    assert_eq!(
        nsshared_control::account::publication::FamilyRegistry
            .replacement(7, "public-ingress-billing")
            .unwrap()
            .clears,
        "billing-bindings"
    );
}
