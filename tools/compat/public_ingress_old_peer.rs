#![allow(clippy::unwrap_used, clippy::panic)]

use nsshared_control::account::{
    publication::{
        PublicationChannel, PublicationDecision, PublicationExpectation, PublicationScope,
        SourcePublication, decide_source_publication,
    },
    usage::{UsageAnswer, UsageProfilePublication, UsageReport},
};
use nsshared_testkit::hex::unhex;

#[test]
fn old_peer_refuses_public_usage_and_never_applies_unknown_billing_kind() {
    let mut checked = 0;
    for v in nsshared_testkit::vector_fields!("account/usage/public-ingress") {
        let Some(old) = v.get("old") else { continue };
        let raw = unhex(v["bytes"]);
        let refused = match v["kind"] {
            "report" => UsageReport::decode(&raw).is_err(),
            "retention" => nsshared_control::account::usage::RetentionSeal::decode(&raw).is_err(),
            "answer" => UsageAnswer::decode(&raw).is_err(),
            "catalogue" => UsageProfilePublication::decode(&raw).is_err(),
            "signed" if *old == "unknown-kind" => {
                let wire = SourcePublication::decode(&raw).unwrap();
                let source = &wire.binding().binding;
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
                matches!(
                    decide_source_publication(&[], Some(&raw), source, wire.delivery(), &expected),
                    Ok(PublicationDecision::UnknownKind(_))
                )
            }
            _ => continue,
        };
        assert!(refused, "old peer misread {}", v["name"]);
        checked += 1;
    }
    assert_eq!(checked, 16);
}
