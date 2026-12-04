//! Long Service lease renewal in the Node heartbeat: the nine-item request,
//! the five-item response, correlation, the `Unrenew` rule and item codes.
#![allow(clippy::unwrap_used, clippy::panic)]
use nsshared_control::account::{AccountError, control::*};
use nsshared_control::service::{
    LEASE_RENEWAL_CAPABILITY, LONG_LEASE_CAPABILITY, LONG_MAX_LEASE_MS, LeaseRefusalAction,
    MAX_LEASE_MS, MAX_RENEWAL_GROUP_ITEMS, MAX_RENEWAL_GROUPS, MAX_RENEWAL_ITEMS, Message,
    MessageBody, RENEWAL_HEARTBEAT_LATENESS_MS, RENEWAL_REFUSAL_CODES, RENEWAL_SAFETY_NET_GRACE_MS,
    RENEWAL_SAFETY_NET_MS, RUNTIME_BIND_V2_CAPABILITY, RenewalAction, RenewalCode, RenewalSupport,
    ServiceLeaseRef, ServiceRef, StreamAttestationRef, classify_lease_refusal,
    classify_renewal_item, renewal_heartbeat_at, renewal_refusal_code, renewal_safety_net_bound,
    renewal_safety_net_due, renews_in_heartbeat,
};
use nsshared_testkit::vectors::Vector;

fn vectors() -> Vec<Vector> {
    nsshared_testkit::vectors!("account/control/lease-renewal")
}

fn named(vectors: &[Vector], name: &str) -> Vec<u8> {
    vectors
        .iter()
        .find(|v| v.name() == name)
        .unwrap_or_else(|| panic!("missing vector {name}"))
        .hex("bytes")
}

fn expect_error<T: std::fmt::Debug>(name: &str, expected: &str, result: &Result<T, AccountError>) {
    match (expected, result) {
        ("cbor", Err(AccountError::Cbor(_))) | ("field", Err(AccountError::Field)) => {}
        (expected, result) => panic!("{name}: expected {expected}, got {result:?}"),
    }
}

fn service(n: u16, network_id: [u8; 16]) -> ServiceLeaseRef {
    let mut service_id = [0; 16];
    service_id[14..].copy_from_slice(&n.to_be_bytes());
    ServiceLeaseRef {
        service_ref: ServiceRef {
            nsd_id: [3; 16],
            network_id,
            service_id,
        },
        listener_revision: 1,
        intent_digest: [0x30; 32],
    }
}

fn item(n: u16, network_id: [u8; 16]) -> RenewalItem {
    RenewalItem {
        service: service(n, network_id),
        grant_id: [0x40; 16],
    }
}

fn pending() -> NodeHeartbeatRequest {
    NodeHeartbeatRequest::decode(&named(&vectors(), "request-consumer")).unwrap()
}

#[test]
fn nine_item_requests_decode_and_reencode_exactly() {
    let mut accepted = 0;
    for v in vectors().iter().filter(|v| v.get("kind") == "request") {
        let bytes = v.hex("bytes");
        let decoded = NodeHeartbeatRequest::decode(&bytes);
        if v.get("error") == "none" {
            let request = decoded.unwrap_or_else(|error| panic!("{}: {error:?}", v.name()));
            accepted += 1;
            assert_eq!(bytes[0], 0x89, "{}", v.name());
            assert_eq!(request.canonical().unwrap(), bytes, "{}", v.name());
            let renewal = request.lease_renewal.as_ref().unwrap();
            assert!(renewal.items() >= 1 && renewal.items() <= MAX_RENEWAL_ITEMS);
        } else {
            expect_error(v.name(), v.get("error"), &decoded);
        }
    }
    assert_eq!(accepted, 11);

    let vectors = vectors();
    let attested =
        NodeHeartbeatRequest::decode(&named(&vectors, "request-consumer-attested")).unwrap();
    assert_eq!(
        attested.stream_attestation,
        Some(StreamAttestationRef {
            bind_id: [10; 16],
            declaration_seq: 11,
        })
    );
    assert_eq!(attested.udp_reachable, Some(true));
    let plain = pending();
    assert_eq!(plain.stream_attestation, None);
    assert_eq!(plain.udp_reachable, None);
    let renewal = plain.lease_renewal.unwrap();
    assert_eq!(renewal.renewal_seq, 21);
    assert_eq!(renewal.groups[0].network_id, [4; 16]);
    assert_eq!(renewal.groups[0].session_seq, 12);
    assert_eq!(renewal.groups[0].snapshot_revision, 13);
    assert_eq!(renewal.groups[0].consumers[0].service, service(1, [4; 16]));

    let full = NodeHeartbeatRequest::decode(&named(&vectors, "request-items-at-bound")).unwrap();
    assert_eq!(
        full.lease_renewal.as_ref().unwrap().items(),
        MAX_RENEWAL_ITEMS
    );
    let publishers =
        NodeHeartbeatRequest::decode(&named(&vectors, "request-consumer-and-publisher")).unwrap();
    let group = &publishers.lease_renewal.as_ref().unwrap().groups[0];
    assert_eq!(group.consumers.len(), 2);
    assert_eq!(group.publishers[0].refresh_proof_digest, [0x31; 32]);
}

#[test]
fn legacy_heartbeat_forms_stay_byte_identical() {
    let legacy = nsshared_testkit::vectors!("account/control/node-liveness");
    let attested = nsshared_testkit::vectors!("account/control/stream-attestation");
    let requests = legacy
        .iter()
        .filter(|v| {
            v.get("operation") == "node.heartbeat"
                && v.get("direction") == "0"
                && v.get("error") == "none"
        })
        .chain(
            attested
                .iter()
                .filter(|v| v.get("kind") == "heartbeat" && v.get("error") == "none"),
        );
    let section = pending().lease_renewal;
    let mut checked = 0;
    for v in requests {
        let bytes = v.hex("bytes");
        let request = NodeHeartbeatRequest::decode(&bytes).unwrap();
        assert_eq!(request.lease_renewal, None, "{}", v.name());
        assert_eq!(request.canonical().unwrap(), bytes, "{}", v.name());
        let mut renewing = request.clone();
        renewing.lease_renewal.clone_from(&section);
        let encoded = renewing.canonical().unwrap();
        assert_eq!(encoded[0], 0x89, "{}", v.name());
        assert_eq!(NodeHeartbeatRequest::decode(&encoded).unwrap(), renewing);
        renewing.lease_renewal = None;
        assert_eq!(renewing.canonical().unwrap(), bytes, "{}", v.name());
        checked += 1;
    }
    assert_eq!(checked, 11 + 3);

    let mut responses = 0;
    for v in legacy.iter().filter(|v| {
        v.get("operation") == "node.heartbeat"
            && v.get("direction") == "1"
            && v.get("error") == "none"
    }) {
        let bytes = v.hex("bytes");
        let response = NodeHeartbeatResponse::decode(&bytes).unwrap();
        assert_eq!(response.lease_renewal, None, "{}", v.name());
        assert_eq!(response.canonical().unwrap(), bytes, "{}", v.name());
        responses += 1;
    }
    assert_eq!(responses, 3);
}

#[test]
fn encoder_enforces_section_bounds_and_order() {
    let base = pending();
    let encode = |change: &dyn Fn(&mut LeaseRenewal)| {
        let mut request = base.clone();
        change(request.lease_renewal.as_mut().unwrap());
        request.canonical()
    };
    assert!(encode(&|_| {}).is_ok());
    assert!(matches!(
        encode(&|renewal| renewal.renewal_seq = 0),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| renewal.groups.clear()),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| renewal.groups[0].consumers.clear()),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| renewal.groups[0].session_seq = 0),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| renewal.groups[0].consumers[0].grant_id = [0; 16]),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| renewal.groups[0].consumers.push(item(1, [4; 16]))),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| renewal.groups[0].consumers.insert(0, item(2, [4; 16]))),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| renewal.groups[0].consumers.push(item(2, [9; 16]))),
        Err(AccountError::Field)
    ));
    assert!(matches!(
        encode(&|renewal| {
            let other = renewal.groups[0].clone();
            renewal.groups.push(other);
        }),
        Err(AccountError::Field)
    ));
    // Bounds are refused as bounds, before any item is written.
    let consumers = |count: u16| {
        move |renewal: &mut LeaseRenewal| {
            renewal.groups[0].consumers = (1..=count).map(|n| item(n, [4; 16])).collect();
        }
    };
    assert!(encode(&consumers(256)).is_ok());
    assert!(matches!(encode(&consumers(257)), Err(AccountError::Bounds)));
    let groups = |count: usize| {
        (0..count)
            .map(|n| {
                let mut network_id = [0x50; 16];
                network_id[15] = u8::try_from(n).unwrap();
                RenewalGroup {
                    network_id,
                    session_seq: 1,
                    snapshot_revision: 1,
                    snapshot_digest: [0; 32],
                    consumers: (1..=64).map(|n| item(n, network_id)).collect(),
                    publishers: Vec::new(),
                }
            })
            .collect::<Vec<_>>()
    };
    assert!(encode(&|renewal| renewal.groups = groups(16)).is_ok());
    assert!(matches!(
        encode(&|renewal| renewal.groups = groups(17)),
        Err(AccountError::Bounds)
    ));
    assert!(matches!(
        encode(&|renewal| {
            renewal.groups = groups(MAX_RENEWAL_GROUPS + 1);
            for group in &mut renewal.groups {
                group.consumers.truncate(1);
            }
        }),
        Err(AccountError::Bounds)
    ));
    assert_eq!(MAX_RENEWAL_GROUPS, 64);
    assert_eq!(MAX_RENEWAL_GROUP_ITEMS, 256);
    assert_eq!(MAX_RENEWAL_ITEMS, 1024);
}

#[test]
fn five_item_responses_decode_and_reencode_exactly() {
    let mut accepted = 0;
    for v in vectors().iter().filter(|v| v.get("kind") == "response") {
        let bytes = v.hex("bytes");
        let decoded = NodeHeartbeatResponse::decode(&bytes);
        if v.get("error") == "none" {
            let response = decoded.unwrap_or_else(|error| panic!("{}: {error:?}", v.name()));
            accepted += 1;
            assert_eq!(bytes[0], 0x85, "{}", v.name());
            assert_eq!(response.canonical().unwrap(), bytes, "{}", v.name());
            let result = response.lease_renewal.unwrap();
            for item in result.groups.iter().flat_map(|group| &group.consumers) {
                assert!(item.code.allowed(false), "{}", v.name());
            }
            for item in result.groups.iter().flat_map(|group| &group.publishers) {
                assert!(item.code.allowed(true), "{}", v.name());
                assert_eq!(item.publisher_incarnation, None, "{}", v.name());
            }
        } else {
            expect_error(v.name(), v.get("error"), &decoded);
        }
    }
    // ok, ok at 1 ms, ok publisher, two acquires, reproof, publisher-not-ready,
    // two groups and the 7 Service-specific refusal codes in each list.
    assert_eq!(accepted, 8 + 2 * RENEWAL_REFUSAL_CODES.len());
}

#[test]
fn receipts_follow_the_unrenew_rule() {
    let vectors = vectors();
    let mut outcomes = [0; 3];
    for v in vectors.iter().filter(|v| v.get("kind") == "receipt") {
        let pending = NodeHeartbeatRequest::decode(&v.hex("request")).unwrap();
        let bytes = v.hex("bytes");
        let receipt = NodeHeartbeatResponse::receipt_for(&bytes, &pending);
        let whole = NodeHeartbeatResponse::decode(&bytes)
            .and_then(|response| response.validate_for(&pending).map(|()| response));
        match (v.get("expect"), receipt) {
            ("accept", Ok(NodeHeartbeatReceipt::Accepted(response))) => {
                outcomes[0] += 1;
                assert_eq!(whole.unwrap(), response, "{}", v.name());
                assert_eq!(response.canonical().unwrap(), bytes, "{}", v.name());
                assert_eq!(
                    response.lease_renewal.is_some(),
                    pending.lease_renewal.is_some()
                );
            }
            ("unrenew", Ok(NodeHeartbeatReceipt::Unrenew)) => {
                outcomes[1] += 1;
                // Refused as a whole: the heartbeat stays unanswered.
                assert!(whole.is_err(), "{}", v.name());
            }
            ("refuse", Err(AccountError::Field | AccountError::Cbor(_))) => {
                outcomes[2] += 1;
                assert!(whole.is_err(), "{}", v.name());
            }
            (expected, result) => panic!("{}: expected {expected}, got {result:?}", v.name()),
        }
    }
    assert_eq!(outcomes, [4, 19, 8]);

    let pending = NodeHeartbeatRequest::decode(&named_request(&vectors)).unwrap();
    let Ok(NodeHeartbeatReceipt::Accepted(receipt)) =
        NodeHeartbeatResponse::receipt_for(&named(&vectors, "receipt-match"), &pending)
    else {
        panic!("receipt-match");
    };
    let result = receipt.lease_renewal.unwrap();
    let actions = |items: &[RenewalItemResult]| {
        items
            .iter()
            .map(|item| classify_renewal_item(item.code))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        actions(&result.groups[0].consumers),
        [RenewalAction::Renewed, RenewalAction::Acquire]
    );
    assert_eq!(
        actions(&result.groups[0].publishers),
        [RenewalAction::Renewed]
    );
    assert_eq!(
        actions(&result.groups[1].consumers),
        [RenewalAction::Refused(
            LeaseRefusalAction::RebindIfAttributable
        )]
    );
    let renewed = &result.groups[0].consumers[0];
    assert_eq!(renewed.remaining_ms, LONG_MAX_LEASE_MS);
    assert_eq!(
        renewed.grant_id,
        Some(pending.lease_renewal.as_ref().unwrap().groups[0].consumers[0].grant_id)
    );
    assert!(renewed.publisher_incarnation.is_some());
    assert_eq!(result.groups[0].publishers[0].publisher_incarnation, None);
}

fn named_request(vectors: &[Vector]) -> Vec<u8> {
    vectors
        .iter()
        .find(|v| v.name() == "receipt-match")
        .unwrap()
        .hex("request")
}

#[test]
fn item_codes_classify_like_lease_results() {
    let mut checked = 0;
    for v in vectors().iter().filter(|v| v.get("kind") == "code") {
        let publisher = v.get("role") == "publisher";
        let code = RenewalCode::parse(v.get("code"), publisher);
        let action = code.map(classify_renewal_item);
        let expected = match v.get("action") {
            "renewed" => Some(RenewalAction::Renewed),
            "acquire" => Some(RenewalAction::Acquire),
            "reproof" => Some(RenewalAction::Reproof),
            "fence" => Some(RenewalAction::Refused(LeaseRefusalAction::Fence)),
            "retry" => Some(RenewalAction::Refused(LeaseRefusalAction::Retry)),
            "rebind-then-renew" => {
                Some(RenewalAction::Refused(LeaseRefusalAction::RebindThenRenew))
            }
            "rebind-if-attributable" => Some(RenewalAction::Refused(
                LeaseRefusalAction::RebindIfAttributable,
            )),
            "invalid" => None,
            other => panic!("unknown action {other}"),
        };
        assert_eq!(action, expected, "{}", v.name());
        if let Some(code) = code {
            assert_eq!(code.as_str(), v.get("code"));
            assert!(code.allowed(publisher));
            if let RenewalCode::Refused(text) = code {
                assert_eq!(
                    action,
                    Some(RenewalAction::Refused(classify_lease_refusal(text)))
                );
                assert_eq!(renewal_refusal_code(text, publisher), Some(text));
            }
        }
        checked += 1;
    }
    // Per list: ok, acquire, reproof, publisher-not-ready, 7 item refusals,
    // 22 request-level codes and 9 other texts.
    assert_eq!(checked, 2 * (4 + 7 + 22 + 9));
    assert_eq!(RENEWAL_REFUSAL_CODES.len(), 7);
    for code in RENEWAL_REFUSAL_CODES {
        let expected = if *code == "stale-session" {
            LeaseRefusalAction::RebindIfAttributable
        } else {
            LeaseRefusalAction::Fence
        };
        assert_eq!(
            classify_renewal_item(RenewalCode::Refused(code)),
            RenewalAction::Refused(expected)
        );
    }
    // Request-level codes are not item codes, so no item can ask for a rebind
    // of the whole runtime or a retry of the whole heartbeat.
    for code in [
        "storage-unavailable",
        "stale-epoch",
        "stale-runtime",
        "unsupported-field",
        "unsupported-version",
        "invalid-encoding",
        "unauthorized",
    ] {
        assert_eq!(RenewalCode::parse(code, false), None, "{code}");
        assert_eq!(RenewalCode::parse(code, true), None, "{code}");
    }
    assert!(!RenewalCode::Reproof.allowed(false));
    assert!(!RenewalCode::Refused("publisher-not-ready").allowed(true));
    assert!(!RenewalCode::Refused("stream-not-attested").allowed(false));
}

#[test]
fn publisher_proof_digest_is_sha256_of_the_refresh_body() {
    let mut checked = 0;
    for v in vectors().iter().filter(|v| v.get("kind") == "proof") {
        let message = Message::decode(&v.hex("message")).unwrap();
        let MessageBody::LeaseRefresh(proof) = message.body else {
            panic!("{}: not a lease.refresh", v.name());
        };
        assert_eq!(
            proof.refresh_proof_digest().unwrap(),
            v.hex_array::<32>("digest"),
            "{}",
            v.name()
        );
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn renewal_support_applies_unrenew_per_endpoint_authority_and_epoch() {
    let all = [
        LEASE_RENEWAL_CAPABILITY,
        LONG_LEASE_CAPABILITY,
        RUNTIME_BIND_V2_CAPABILITY,
    ];
    assert_eq!(LEASE_RENEWAL_CAPABILITY, "service_lease_renewal.v1");
    let mut support = RenewalSupport::new();
    assert!(!support.enabled(&("a", 1), true));
    support.verified(("a", 1), all);
    assert!(support.enabled(&("a", 1), true));
    // An accepted v2 declaration with long admission is required.
    assert!(!support.enabled(&("a", 1), false));
    // Support holds only for the verified endpoint, authority and epoch.
    assert!(!support.enabled(&("b", 1), true));
    assert!(!support.enabled(&("a", 2), true));
    // Every required capability must be listed.
    for missing in 0..all.len() {
        let mut partial = RenewalSupport::new();
        partial.verified(
            ("a", 1),
            all.iter()
                .enumerate()
                .filter(|(index, _)| *index != missing)
                .map(|(_, c)| c),
        );
        assert!(!partial.enabled(&("a", 1), true));
    }
    // An answer from a scope that is no longer current changes nothing.
    assert!(!support.unrenew(&("b", 1)));
    assert!(support.enabled(&("a", 1), true));
    // Unrenew withdraws support; the same scope cannot restore it.
    assert!(support.unrenew(&("a", 1)));
    assert!(!support.enabled(&("a", 1), true));
    support.verified(("a", 1), all);
    assert!(!support.enabled(&("a", 1), true));
    // A new epoch, authority or endpoint may restore it.
    support.verified(("a", 2), all);
    assert!(support.enabled(&("a", 2), true));
    support.verified(("a", 1), all);
    assert!(support.enabled(&("a", 1), true));
    support.verified(("b", 1), ["service_lease_long.v1"]);
    assert!(!support.enabled(&("b", 1), true));
    assert_eq!(RenewalSupport::<u8>::default(), RenewalSupport::new());
}

/// One held lease on the caller's monotonic clock, in milliseconds.
#[derive(Clone, Copy, Debug)]
struct Held {
    deadline: u64,
    anchor: u64,
    issued: u64,
}

impl Held {
    fn grant(anchor: u64, issued: u64) -> Self {
        Self {
            deadline: anchor + issued,
            anchor,
            issued,
        }
    }
    /// Applies a renewal or grant, keeping the later deadline and resetting
    /// the issued lifetime, as the contract requires.
    fn apply(&mut self, anchor: u64, issued: u64) {
        self.deadline = self.deadline.max(anchor + issued);
        self.anchor = anchor;
        self.issued = issued;
    }
    /// Renewal time under the long-lease schedule, with a jitter of
    /// `jitter_percent` of the base delay.
    fn renewal_at(self, jitter_percent: u64) -> u64 {
        let base = (self.issued / 2).min(30_000);
        self.anchor + base - base * jitter_percent / 100
    }
    fn net_due(self, now: u64) -> bool {
        renewal_safety_net_due(self.deadline.saturating_sub(now), self.issued)
    }
}

#[test]
fn safety_net_bound_matches_the_independent_table() {
    let mut checked = 0;
    for v in vectors().iter().filter(|v| v.get("kind") == "safety-net") {
        let issued = v.u64("issued");
        assert_eq!(
            renews_in_heartbeat(issued),
            v.get("member") == "yes",
            "{}",
            v.name()
        );
        let bound = renewal_safety_net_bound(issued);
        match v.get("bound") {
            "none" => assert_eq!(bound, None, "{}", v.name()),
            text => assert_eq!(bound, Some(text.parse().unwrap()), "{}", v.name()),
        }
        // Never due right after the grant, due just below the bound.
        assert!(!renewal_safety_net_due(issued, issued), "{}", v.name());
        if let Some(bound) = bound {
            assert!(!renewal_safety_net_due(bound, issued), "{}", v.name());
            assert_eq!(
                renewal_safety_net_due(bound.saturating_sub(1), issued),
                bound > 0,
                "{}",
                v.name()
            );
        } else {
            for remaining in [0, 1, issued / 2, issued] {
                assert!(!renewal_safety_net_due(remaining, issued), "{}", v.name());
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 16);
    assert_eq!(RENEWAL_SAFETY_NET_MS, 60_000);
    assert_eq!(RENEWAL_SAFETY_NET_GRACE_MS, 15_000);
}

#[test]
fn safety_net_waits_for_the_renewal_time_and_its_grace() {
    // 30 s or less: the short-lease path, never in a section, no net.
    for issued in [1, 10_000, 29_999, MAX_LEASE_MS] {
        assert!(!renews_in_heartbeat(issued));
        assert_eq!(renewal_safety_net_bound(issued), None);
        assert!((0..=issued).all(|remaining| !renewal_safety_net_due(remaining, issued)));
    }
    // A 50 s, a 90 s and a 120 s grant: renewal at 25, 30 and 30 s, net at
    // 40, 45 and 60 s after the grant.
    for (issued, renewal, net) in [
        (50_000, 25_000, 40_000),
        (90_000, 30_000, 45_000),
        (120_000, 30_000, 60_000),
    ] {
        let lease = Held::grant(0, issued);
        assert_eq!(lease.renewal_at(0), renewal);
        assert!(!lease.net_due(0), "{issued}");
        assert!(!lease.net_due(renewal), "{issued}");
        assert!(!lease.net_due(net), "{issued}");
        assert!(lease.net_due(net + 1), "{issued}");
        assert!(net >= renewal + RENEWAL_SAFETY_NET_GRACE_MS);
    }
    // For every long lifetime and jitter, the net is not due during the
    // renewal time and the 15 s grace after it.
    for issued in (MAX_LEASE_MS + 1..=LONG_MAX_LEASE_MS).step_by(250) {
        for jitter in [0, 5, 10] {
            let lease = Held::grant(0, issued);
            let grace_end = lease.renewal_at(jitter) + RENEWAL_SAFETY_NET_GRACE_MS;
            assert!(!lease.net_due(grace_end), "{issued} {jitter}");
        }
    }
}

#[test]
fn shrinking_grant_renews_without_the_safety_net() {
    // The publisher went offline: its committed deadline stays at 90 s, so
    // every consumer grant and renewal is capped there and shrinks to 0.
    let publisher_deadline = 90_000;
    for jitter in [0, 10] {
        for lateness in [0, RENEWAL_HEARTBEAT_LATENESS_MS] {
            let mut lease = Held::grant(0, publisher_deadline);
            let (mut renewals, mut acquires, mut now) = (0, 0, 0);
            while lease.deadline > now {
                let renewing = renews_in_heartbeat(lease.issued);
                let sent = if renewing {
                    lease.renewal_at(jitter) + lateness
                } else {
                    // The short-lease path renews by lease.acquire.
                    lease.anchor + (lease.issued / 2).min(10_000)
                };
                if sent >= lease.deadline {
                    break;
                }
                // The section is in flight for 1.5 s; the net never fires.
                let reply = sent + 1_500;
                for t in (now..=reply.min(lease.deadline)).step_by(100) {
                    assert!(!lease.net_due(t), "t={t} {lease:?}");
                }
                let remaining = publisher_deadline.saturating_sub(sent);
                if remaining == 0 {
                    break;
                }
                lease.apply(sent, remaining);
                if renewing {
                    renewals += 1;
                } else {
                    acquires += 1;
                }
                now = reply;
            }
            // Two heartbeat renewals, then a few short-path acquires; no loop.
            assert!(renewals >= 2 && acquires <= 6, "{renewals} {acquires}");
            assert_eq!(lease.deadline, publisher_deadline);
        }
    }
}

#[test]
fn lost_heartbeats_reach_the_safety_net_once() {
    // Every heartbeat is lost: the net is due 60 s into a 120 s grant.
    let mut lease = Held::grant(0, LONG_MAX_LEASE_MS);
    let first = (0..LONG_MAX_LEASE_MS).find(|t| lease.net_due(*t)).unwrap();
    assert_eq!(first, 60_001);
    // The acquire it sends is granted 120 s again and resets the net.
    lease.apply(first + 500, LONG_MAX_LEASE_MS);
    assert!(!lease.net_due(first + 500));
    assert!(!lease.net_due(first + 500 + 60_000));
    // A publisher still on 30 s leases caps the consumer at 30 s: the lease
    // keeps the short path and the net never fires.
    let mut short = Held::grant(0, 30_000);
    for step in 0..20 {
        let sent = short.anchor + 10_000;
        assert!((short.anchor..sent).all(|t| !short.net_due(t)), "{step}");
        short.apply(sent, 30_000);
    }
}

#[test]
fn heartbeat_schedule() {
    assert_eq!(RENEWAL_HEARTBEAT_LATENESS_MS, 2_000);
    // A timer within 2 s of the due time stands.
    assert_eq!(renewal_heartbeat_at(12_000, 10_000), 12_000);
    assert_eq!(renewal_heartbeat_at(9_000, 10_000), 9_000);
    // A timer more than 2 s late gives way to the due time, and the moved
    // heartbeat replaces that timer slot: the next timer is 10 s after it.
    assert_eq!(renewal_heartbeat_at(12_001, 10_000), 10_000);
    let next_timer = renewal_heartbeat_at(19_000, 10_000) + 10_000;
    assert_eq!(next_timer, 20_000);
    assert_eq!(renewal_heartbeat_at(u64::MAX, u64::MAX - 1), u64::MAX);
}
