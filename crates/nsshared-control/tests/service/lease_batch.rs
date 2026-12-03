//! Batched consumer acquires: per-Service results, refusal classes and renewal alignment.
#![allow(clippy::unwrap_used, clippy::panic)]
use nsshared_control::account::control::BootstrapEnvelope;
use nsshared_control::service::{
    LEASE_BATCH_CAPABILITY, LEASE_BATCH_WINDOW_MS, LeaseBatchRefusalAction, LeaseRefusalAction,
    MAX_LEASE_BATCH, Message, MessageBody, MessageKind, classify_lease_batch_refusal,
    classify_lease_refusal, select_lease_batch,
};

fn reply(name: &str) -> Message {
    let vectors = nsshared_testkit::vectors!("account/control/service-control");
    let v = vectors
        .iter()
        .find(|v| v.name() == name)
        .unwrap_or_else(|| panic!("missing vector {name}"));
    Message::decode(&BootstrapEnvelope::decode(&v.hex("bytes")).unwrap().payload).unwrap()
}

#[test]
fn per_service_results_keep_the_single_service_classification() {
    assert_eq!(LEASE_BATCH_CAPABILITY, "service_lease_batch.v1");
    assert_eq!(MessageKind::LeaseResults.as_str(), "lease.results");
    let message = reply("lease-batch-reply-mixed");
    let MessageBody::LeaseResults(results) = &message.body else {
        panic!("expected lease.results: {:?}", message.body)
    };
    assert_eq!(results.len(), 2);
    assert_eq!(results[0].result, "ok");
    assert!(results[0].grant_id.is_some() && results[0].publisher_incarnation.is_some());
    // One Service's refusal leaves the other's grant in place.
    assert_eq!(results[1].result, "publisher-not-ready");
    assert!(results[1].grant_id.is_none() && results[1].remaining_ms == 0);
    assert_eq!(
        classify_lease_refusal(&results[1].result),
        LeaseRefusalAction::Fence
    );
    let refused = reply("lease-batch-reply-refused-items");
    let MessageBody::LeaseResults(results) = &refused.body else {
        panic!("expected lease.results")
    };
    for result in results {
        assert_eq!(
            classify_lease_refusal(&result.result),
            LeaseRefusalAction::Fence,
            "{}",
            result.result
        );
    }
    // Each item carries its own lifetime.
    let long = reply("lease-batch-reply-long");
    let MessageBody::LeaseResults(results) = &long.body else {
        panic!("expected lease.results")
    };
    assert_eq!(
        results.iter().map(|r| r.remaining_ms).collect::<Vec<_>>(),
        [120_000, 90_000]
    );
    assert_eq!(long.encode().unwrap(), long.clone().encode().unwrap());
    let full = reply("lease-batch-reply-max");
    let MessageBody::LeaseResults(results) = &full.body else {
        panic!("expected lease.results")
    };
    assert_eq!(results.len(), MAX_LEASE_BATCH);
}

#[test]
fn lease_results_encoding_enforces_order_bound_and_consumer_form() {
    let message = reply("lease-batch-reply-all-ok");
    let MessageBody::LeaseResults(results) = &message.body else {
        panic!("expected lease.results")
    };
    let mut swapped = message.clone();
    swapped.body = MessageBody::LeaseResults(vec![results[1].clone(), results[0].clone()]);
    assert!(swapped.encode().is_err());
    let mut one = message.clone();
    one.body = MessageBody::LeaseResults(vec![results[0].clone()]);
    assert!(one.encode().is_err());
    let mut duplicate = message.clone();
    duplicate.body = MessageBody::LeaseResults(vec![results[0].clone(), results[0].clone()]);
    assert!(duplicate.encode().is_err());
    let mut over = message.clone();
    over.body = MessageBody::LeaseResults(vec![results[0].clone(); MAX_LEASE_BATCH + 1]);
    assert!(over.encode().is_err());
    let mut publisher = message.clone();
    let mut item = results[1].clone();
    item.consumer_seq = None;
    item.refresh_seq = Some(1);
    item.snapshot_revision = None;
    item.snapshot_digest = None;
    item.publisher_incarnation = None;
    publisher.body = MessageBody::LeaseResults(vec![results[0].clone(), item]);
    assert!(publisher.encode().is_err());
    let mut no_session = message.clone();
    no_session.session_seq = None;
    assert!(no_session.encode().is_err());
    assert_eq!(
        Message::decode(&message.encode().unwrap()).unwrap(),
        message
    );
}

#[test]
fn request_level_batch_refusals() {
    use LeaseBatchRefusalAction::{Each, Unbatch};
    use LeaseRefusalAction::{Fence, RebindIfAttributable, RebindThenRenew, Retry};
    for (code, action) in [
        ("unsupported-field", Unbatch),
        ("unsupported-version", Unbatch),
        ("invalid-encoding", Unbatch),
        ("stale-epoch", Each(RebindThenRenew)),
        ("stale-session", Each(RebindIfAttributable)),
        ("stale-runtime", Each(RebindIfAttributable)),
        ("storage-unavailable", Each(Retry)),
        ("authority-unavailable", Each(Retry)),
        ("stream-not-attested", Each(Retry)),
        ("stream-attestation-stale", Each(Retry)),
        ("unauthorized", Each(Fence)),
        ("future-code", Each(Fence)),
    ] {
        assert_eq!(classify_lease_batch_refusal(code), action, "{code}");
        if let Each(each) = action {
            assert_eq!(classify_lease_refusal(code), each, "{code}");
        }
    }
    // The single-Service form still fences the decoder refusals.
    for code in [
        "unsupported-field",
        "unsupported-version",
        "invalid-encoding",
    ] {
        assert_eq!(classify_lease_refusal(code), Fence);
    }
}

#[test]
fn batch_selection_waits_for_the_earliest_and_never_delays() {
    assert!(select_lease_batch(1_000, &[]).is_empty());
    assert!(select_lease_batch(1_000, &[1_001, 5_000]).is_empty());
    assert_eq!(select_lease_batch(1_000, &[1_000]), [0]);
    // Members due within the window join early, earliest first.
    let window = LEASE_BATCH_WINDOW_MS;
    assert_eq!(
        select_lease_batch(1_000, &[1_000 + window + 1, 1_000 + window, 900, 1_500]),
        [2, 3, 1]
    );
    // Ties keep index order; the bound defers the latest members to the next call.
    let due = vec![500; MAX_LEASE_BATCH + 3];
    let first = select_lease_batch(1_000, &due);
    assert_eq!(first, (0..MAX_LEASE_BATCH).collect::<Vec<_>>());
    let mut rest = due.clone();
    for index in &first {
        rest[*index] = u64::MAX;
    }
    assert_eq!(
        select_lease_batch(1_000, &rest),
        (MAX_LEASE_BATCH..MAX_LEASE_BATCH + 3).collect::<Vec<_>>()
    );
    assert_eq!(select_lease_batch(u64::MAX, &[u64::MAX]), [0]);
}

/// Ten Services granted at staggered times converge on one acquire per cycle,
/// and no Service is ever renewed after its own renewal time.
#[test]
fn staggered_grants_align_without_late_renewals() {
    const DELAY_MS: u64 = 27_000;
    const TICK_MS: u64 = 100;
    const SERVICES: u64 = 10;
    const HORIZON_MS: u64 = 600_000;
    let mut due: Vec<u64> = (0..SERVICES).map(|n| n * 2_700 + DELAY_MS).collect();
    let mut batches = 0_u64;
    let mut items = 0_u64;
    let mut now = 0;
    while now <= HORIZON_MS {
        loop {
            let selected = select_lease_batch(now, &due);
            if selected.is_empty() {
                break;
            }
            batches += 1;
            for index in selected {
                // Renewed at most one tick after its own time, never later.
                assert!(now < due[index] + TICK_MS, "{index} late at {now}");
                items += 1;
                due[index] = now + DELAY_MS;
            }
        }
        now += TICK_MS;
    }
    // One acquire per Service per cycle would be SERVICES * cycles (about 220).
    let cycles = HORIZON_MS / DELAY_MS;
    assert!(
        batches <= cycles + 1,
        "{batches} batches in {cycles} cycles"
    );
    // After the first batch every Service shares one renewal time, so each
    // later batch renews all of them together.
    assert_eq!(
        items,
        batches * SERVICES,
        "{items} items in {batches} batches"
    );
    assert!(due.iter().all(|d| *d == due[0]));
}

/// A Service with a shorter delay pulls the group forward instead of adding requests.
#[test]
fn shorter_delays_pull_the_group_forward() {
    let mut due = [20_000, 27_000, 27_000];
    let delays = [20_000, 27_000, 27_000];
    let mut batches = 0;
    let mut now = 0;
    while now <= 200_000 {
        let selected = select_lease_batch(now, &due);
        if !selected.is_empty() {
            batches += 1;
            for index in selected {
                assert!(now <= due[index]);
                due[index] = now + delays[index];
            }
        }
        now += 100;
    }
    // One request every 20 seconds, instead of three requests per cycle.
    assert_eq!(batches, 10);
}

#[test]
fn request_level_codes_concern_shared_facts_only() {
    use nsshared_control::service::{LEASE_BATCH_REQUEST_CODES, is_lease_batch_request_code};
    for code in LEASE_BATCH_REQUEST_CODES {
        assert!(is_lease_batch_request_code(code));
        // Every request-level code keeps its single-Service classification.
        assert_eq!(
            classify_lease_batch_refusal(code),
            match *code {
                "unsupported-field" | "unsupported-version" | "invalid-encoding" => {
                    LeaseBatchRefusalAction::Unbatch
                }
                _ => LeaseBatchRefusalAction::Each(classify_lease_refusal(code)),
            }
        );
    }
    for code in [
        "stale-refresh",
        "stale-proposal",
        "digest-conflict",
        "stale-snapshot",
        "stale-listener",
        "lease-expired",
        "state-inconsistent",
        "port-unavailable",
        "enforcement-not-applied",
        "publisher-not-ready",
        "",
        "future-code",
    ] {
        assert!(!is_lease_batch_request_code(code), "{code}");
    }
}
