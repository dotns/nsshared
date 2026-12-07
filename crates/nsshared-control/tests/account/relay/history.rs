#![allow(clippy::unwrap_used, reason = "contract fixtures")]

use nsshared_control::account::AccountError;
use nsshared_control::account::relay::Frame;

#[test]
fn history_independent_frame_vectors() {
    let mut failures = Vec::new();
    for vector in nsshared_testkit::vectors!("account/relay/history") {
        let bytes = vector.hex("bytes");
        let accepted = vector.get("decision") == "accepted";
        let result = Frame::decode(&bytes);
        if result.is_ok() != accepted {
            failures.push((vector.name().to_owned(), result));
        } else if let Ok(frame) = result {
            assert_eq!(frame.canonical().unwrap(), bytes, "{}", vector.name());
        }
    }
    assert!(failures.is_empty(), "{failures:?}");
}

use nsshared_control::account::relay::{
    FrameKind, HistoryPage, HistoryRequest, MAX_FRAME_BODY, MAX_HISTORY_ITEMS,
    ParticipantRosterError, RosterVersion, SessionError, SignedRoster, validate_header,
    verify_participant_roster,
};
use nsshared_testkit::fixture::identity as key;

fn fixture(name: &str) -> Frame {
    let vector = nsshared_testkit::vectors!("account/relay/history")
        .into_iter()
        .find(|vector| vector.name() == name)
        .unwrap();
    Frame::decode(&vector.hex("bytes")).unwrap()
}

#[test]
fn history_typed_frames_replay_and_origin_vectors() {
    for vector in nsshared_testkit::vectors!("account/relay/history") {
        let bytes = vector.hex("bytes");
        let Ok(frame) = Frame::decode(&bytes) else {
            if vector.name().ends_with("-version") {
                assert!(matches!(Frame::decode(&bytes), Err(SessionError::Version)));
            }
            continue;
        };
        assert_eq!(frame.scope().unwrap(), (key(1), key(2)));
        assert_eq!(frame.correlation().unwrap(), [6; 16]);
        for len in 0..bytes.len() {
            assert!(
                Frame::decode(&bytes[..len]).is_err(),
                "{} {len}",
                vector.name()
            );
        }
        let reconstructed = if frame.kind() == FrameKind::HistoryRequest {
            assert!(HistoryPage::from_frame(&frame).is_err());
            HistoryRequest::from_frame(&frame).unwrap().frame().unwrap()
        } else {
            assert!(HistoryRequest::from_frame(&frame).is_err());
            let page = HistoryPage::from_frame(&frame).unwrap();
            if let Some(replay) = vector.opt("replay") {
                let verified = page.verify_projections();
                assert_eq!(
                    verified.is_ok(),
                    replay == "accepted",
                    "{}: {verified:?}",
                    vector.name()
                );
            }
            if let Some(origin) = page.origin {
                let instance = vector.u64("origin_instance");
                assert_eq!(origin.enrolled_at_unix_ms, instance);
                assert!(
                    origin
                        .validate_for(page.session, page.snapshot.participant, instance)
                        .is_ok()
                );
                if vector.opt("pinned_instance").is_some() {
                    assert!(matches!(
                        origin.validate_for(
                            page.session,
                            page.snapshot.participant,
                            vector.u64("pinned_instance")
                        ),
                        Err(SessionError::Correlation)
                    ));
                }
            }
            page.frame().unwrap()
        };
        assert_eq!(
            reconstructed.canonical().unwrap(),
            bytes,
            "{}",
            vector.name()
        );
    }
}

#[test]
fn history_replay_rejects_wrong_issuer() {
    let page = HistoryPage::from_frame(&fixture("replay-issuer")).unwrap();
    let item = &page.items[0];
    let signed = SignedRoster::decode(&item.projection).unwrap();
    let issuer = signed.content.issuer;
    assert_ne!(issuer, page.session.scope.issuer);
    let signature = signed.verify(
        issuer,
        page.session.scope.recipient,
        0,
        0,
        item.issued_at_unix_ms,
    );
    assert!(
        signature.is_ok(),
        "wrong-issuer fixture must verify under its declared issuer: {signature:?}"
    );

    let replay = page.verify_projections();
    assert!(
        matches!(replay, Err(SessionError::Contract(AccountError::Authority))),
        "expected replay issuer mismatch, got {replay:?}"
    );
}

#[test]
fn history_correlates_open_and_continuations() {
    let open = HistoryRequest::from_frame(&fixture("open")).unwrap();
    let partial = HistoryPage::from_frame(&fixture("partial")).unwrap();
    let continuation = HistoryRequest::from_frame(&fixture("continue")).unwrap();
    let complete = HistoryPage::from_frame(&fixture("complete-mixed-generations")).unwrap();
    let participant = partial.snapshot.participant;

    assert_eq!(open.snapshot, None);
    assert!(open.validate_for(partial.session, participant).is_ok());
    assert!(partial.validate_for(&open, None).is_ok());
    assert!(partial.validate_for(&open, Some(participant)).is_ok());
    assert!(partial.validate_for(&open, Some([4; 16])).is_err());
    assert_eq!(continuation.cursor, partial.next_cursor().unwrap());
    assert_eq!(complete.next_cursor(), None);
    assert!(
        continuation
            .validate_for(complete.session, participant)
            .is_ok()
    );
    assert!(
        continuation
            .validate_for(complete.session, [4; 16])
            .is_err()
    );
    assert!(
        complete
            .validate_for(&continuation, Some(participant))
            .is_ok()
    );
    assert!(complete.validate_for(&open, Some(participant)).is_err());

    let mut pending = continuation;
    pending.nonce = [7; 16];
    assert!(complete.validate_for(&pending, None).is_err());
    pending = continuation;
    pending.cursor = RosterVersion(4);
    assert!(complete.validate_for(&pending, None).is_err());
    pending = continuation;
    pending.session.generation += 1;
    assert!(complete.validate_for(&pending, None).is_err());
    pending = continuation;
    pending.session.scope.issuer = key(3);
    assert!(complete.validate_for(&pending, None).is_err());
    pending = continuation;
    pending.session.scope.recipient = key(3);
    assert!(complete.validate_for(&pending, None).is_err());
    pending = continuation;
    let mut snapshot = pending.snapshot.unwrap();
    snapshot.publication.0 += 1;
    pending.snapshot = Some(snapshot);
    assert!(complete.validate_for(&pending, None).is_err());
    snapshot = continuation.snapshot.unwrap();
    snapshot.head_epoch.0 += 1;
    pending.snapshot = Some(snapshot);
    assert!(complete.validate_for(&pending, None).is_err());
    snapshot = continuation.snapshot.unwrap();
    snapshot.participant = [4; 16];
    pending.snapshot = Some(snapshot);
    assert!(complete.validate_for(&pending, None).is_err());
}

#[test]
fn history_accepts_expired_projection_without_live_admission() {
    let page = HistoryPage::from_frame(&fixture("partial")).unwrap();
    page.verify_projections().unwrap();
    let item = &page.items[0];
    assert!(matches!(
        verify_participant_roster(
            &item.projection,
            page.session.scope.issuer,
            page.session.scope.recipient,
            0,
            0,
            u64::MAX
        ),
        Err(ParticipantRosterError::Expired)
    ));
}

#[test]
fn history_page_rejects_unbounded_size_and_count() {
    let mut page = HistoryPage::from_frame(&fixture("partial")).unwrap();
    let original_body_len = page.frame().unwrap().body().len();
    let projection = &mut page.items[0].projection;
    projection.resize(projection.len() + MAX_FRAME_BODY - original_body_len, 0);
    let frame = page.frame().unwrap();
    assert_eq!(frame.body().len(), MAX_FRAME_BODY);
    let mut wire = frame.canonical().unwrap();
    assert!(Frame::decode(&wire).is_ok());
    wire[..4].copy_from_slice(&(u32::try_from(MAX_FRAME_BODY).unwrap() + 2).to_be_bytes());
    wire.push(0);
    assert!(Frame::decode(&wire).is_err());
    assert!(validate_header(u32::MAX, FrameKind::HistoryPage.byte()).is_err());
    page.items[0].projection.push(0);
    assert!(page.frame().is_err());

    let mut page = HistoryPage::from_frame(&fixture("complete-empty")).unwrap();
    let mut item = HistoryPage::from_frame(&fixture("partial"))
        .unwrap()
        .items
        .remove(0);
    item.projection = vec![1];
    page.snapshot.head_epoch = RosterVersion(MAX_HISTORY_ITEMS as u64 + 1);
    page.items = (1..=MAX_HISTORY_ITEMS as u64)
        .map(|epoch| {
            let mut item = item.clone();
            item.epoch = RosterVersion(epoch);
            item
        })
        .collect();
    let frame = page.frame().unwrap();
    assert_eq!(
        HistoryPage::from_frame(&frame).unwrap().items.len(),
        MAX_HISTORY_ITEMS
    );
    item.epoch = page.snapshot.head_epoch;
    page.items.push(item);
    assert!(page.frame().is_err());
}
