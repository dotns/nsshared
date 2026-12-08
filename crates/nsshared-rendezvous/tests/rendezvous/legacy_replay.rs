//! Restore original mailbox inputs and verify the live reply boundary.

#![allow(clippy::unwrap_used, reason = "test assertions")]

use nsshared_rendezvous::{
    error::ErrorCode,
    limits::{MAX_DATA_BYTES, MAX_INTRO_BYTES, MAX_MESSAGE_BYTES, MAX_UNACKED_BYTES},
    message::{
        Admission, AdmitRequest, CloseRequest, Digits, Found, JoinRequest, Kind, MailboxId,
        MailboxMessage, MailboxView, OpenRequest, RecvRequest, RejectRequest, SendRequest, Stage,
        Waiting,
    },
    phase::{Actor, Mailbox, MailboxReplay},
    transport::{Request, Response, encode_response},
};
use proptest::prelude::*;
use std::collections::VecDeque;

const OWNER: Actor = [1; 32];
const PEER: Actor = [2; 32];
const OTHER: Actor = [3; 32];
const THIRD: Actor = [4; 32];
const ID: MailboxId = MailboxId([5; 16]);
const NOW: u64 = 1_800_000_000;

fn spec(admission: Admission, intro: usize) -> OpenRequest {
    OpenRequest {
        kind: Kind::parse("pairing").unwrap(),
        ttl: 900,
        admission,
        candidates: if admission == Admission::First { 1 } else { 4 },
        intro: vec![0; intro],
    }
}

fn digits() -> Digits {
    Digits::parse("01234567").unwrap()
}

fn open(admission: Admission, intro: usize) -> MailboxReplay {
    MailboxReplay::open(OWNER, &spec(admission, intro), ID, digits(), NOW).unwrap()
}

fn join(len: usize) -> Request {
    Request::Join(JoinRequest {
        id: ID,
        intro: vec![0; len],
    })
}

fn send(len: usize) -> Request {
    Request::Send(SendRequest {
        id: ID,
        data: vec![9; len],
    })
}

fn recv(after: u64) -> Request {
    Request::Recv(RecvRequest {
        id: ID,
        after,
        wait_ms: 0,
    })
}

fn messages(count: usize) -> MailboxReplay {
    let mut replay = open(Admission::First, 0);
    replay.apply(PEER, join(0), NOW + 1).unwrap();
    for _ in 0..count {
        replay.apply(OWNER, send(MAX_DATA_BYTES), NOW + 2).unwrap();
    }
    replay
}

#[test]
fn legacy_history_recovers_after_intermediate_oversize() {
    let mut replay = messages(2);
    replay.apply(PEER, recv(1), NOW + 3).unwrap();
    let mut mailbox = replay.finish(MAX_MESSAGE_BYTES).unwrap();
    assert!(!mailbox.is_legacy_oversized());
    assert_eq!(mailbox.queued_bytes(), MAX_DATA_BYTES);
    let view = mailbox.recv(&PEER, 0, NOW + 4).unwrap();
    assert_eq!(view.messages[0].seq, 2);
    assert_eq!(view.messages.len(), 1);
    mailbox.recv(&PEER, 2, NOW + 4).unwrap();
    assert_eq!(mailbox.send(&OWNER, vec![9], NOW + 4).unwrap().0.seq, 3);
}

#[test]
fn legacy_oversize_stays_hidden_until_sweep() {
    let mut mailbox = messages(2).finish(usize::MAX).unwrap();
    assert!(mailbox.is_legacy_oversized());
    assert_eq!(
        mailbox.send(&OWNER, Vec::new(), NOW + 3),
        Err(ErrorCode::QueueFull)
    );
    assert_eq!(
        mailbox.recv(&PEER, 0, NOW + 180),
        Err(ErrorCode::UnknownMailbox)
    );
    assert_eq!(mailbox.queued_bytes(), 2 * MAX_DATA_BYTES);
    assert!(!mailbox.removal_due(NOW + 180));
    assert!(mailbox.removal_due(NOW + 181));
}

#[test]
fn legacy_oversized_history_keeps_the_other_direction_usable() {
    let mut mailbox = messages(4).finish(MAX_MESSAGE_BYTES).unwrap();
    assert!(mailbox.is_legacy_oversized());
    assert_eq!(mailbox.send(&PEER, vec![9], NOW + 3).unwrap().0.seq, 1);
    let view = mailbox.recv(&OWNER, 0, NOW + 3).unwrap();
    assert_eq!(view.messages[0].data, [9]);
    assert_eq!(
        mailbox.recv(&PEER, 1, NOW + 3),
        Err(ErrorCode::UnknownMailbox)
    );
    assert_eq!(mailbox.queued_bytes(), 4 * MAX_DATA_BYTES + 1);
    let view = mailbox.recv(&PEER, 3, NOW + 3).unwrap();
    assert_eq!(view.messages[0].seq, 4);
    assert!(!mailbox.is_legacy_oversized());

    let mut replay = open(Admission::Owner, 0);
    for actor in [PEER, OTHER, THIRD] {
        replay.apply(actor, join(MAX_INTRO_BYTES), NOW + 1).unwrap();
    }
    let mut mailbox = replay.finish(MAX_MESSAGE_BYTES).unwrap();
    assert!(mailbox.is_legacy_oversized());
    assert_eq!(
        mailbox.join([6; 32], Vec::new(), NOW + 2),
        Err(ErrorCode::Capacity)
    );
    assert_eq!(
        mailbox.recv(&OWNER, 0, NOW + 2),
        Err(ErrorCode::UnknownMailbox)
    );
    assert!(mailbox.recv(&PEER, 0, NOW + 2).unwrap().waiting.is_empty());
    mailbox.reject(&OWNER, &THIRD, NOW + 2).unwrap();
    assert_eq!(mailbox.recv(&OWNER, 0, NOW + 2).unwrap().waiting.len(), 2);
    assert!(!mailbox.is_legacy_oversized());
}

#[test]
fn legacy_replay_enforces_the_original_raw_queue_limit() {
    let mut replay = messages(MAX_UNACKED_BYTES / MAX_DATA_BYTES);
    assert_eq!(
        replay.apply(OWNER, send(1), NOW + 3),
        Err(ErrorCode::QueueFull)
    );
    // Replay also accepts a historical acknowledgement that leaves an oversized view.
    replay.apply(PEER, recv(1), NOW + 3).unwrap();
    replay.apply(OWNER, send(MAX_DATA_BYTES), NOW + 4).unwrap();
    let mut mailbox = replay.finish(MAX_MESSAGE_BYTES).unwrap();
    assert_eq!(mailbox.queued_bytes(), MAX_UNACKED_BYTES);
    assert_eq!(mailbox.recv(&PEER, 8, NOW + 5).unwrap().messages[0].seq, 9);
}

#[test]
fn legacy_lookup_remains_bounded_after_peer_eviction() {
    let budget = 512;
    assert_eq!(
        Mailbox::open_with_reply_budget(
            OWNER,
            &spec(Admission::First, MAX_INTRO_BYTES),
            ID,
            digits(),
            NOW,
            budget
        )
        .unwrap_err(),
        ErrorCode::Capacity
    );
    let mut replay = open(Admission::First, MAX_INTRO_BYTES);
    replay.apply(PEER, join(0), NOW + 1).unwrap();
    let mut mailbox = replay.finish(budget).unwrap();
    assert!(!mailbox.is_legacy_oversized());
    mailbox.reject(&OWNER, &PEER, NOW + 2).unwrap();
    assert!(mailbox.is_legacy_oversized());
    assert!(mailbox.lookup_view(NOW + 2).is_none());
    assert_eq!(
        mailbox.join(OTHER, Vec::new(), NOW + 2),
        Err(ErrorCode::Capacity)
    );
    assert_eq!(mailbox.recv(&OWNER, 0, NOW + 2).unwrap().stage, Stage::Open);
}

#[test]
fn legacy_replay_preserves_closing_and_terminal_history() {
    let mut replay = messages(2);
    replay
        .apply(OWNER, Request::Close(CloseRequest { id: ID }), NOW + 3)
        .unwrap();
    let mut mailbox = replay.finish(MAX_MESSAGE_BYTES).unwrap();
    assert_eq!(
        mailbox.recv(&PEER, 0, NOW + 4),
        Err(ErrorCode::UnknownMailbox)
    );
    assert_eq!(
        mailbox.recv(&PEER, 1, NOW + 4).unwrap().stage,
        Stage::Closing
    );
    assert!(!mailbox.removal_due(NOW + 4));
    assert!(mailbox.removal_due(NOW + 33));
    mailbox.recv(&PEER, 2, NOW + 4).unwrap();
    assert!(mailbox.removal_due(NOW + 4));

    let mut replay = messages(2);
    replay
        .apply(OWNER, Request::Close(CloseRequest { id: ID }), NOW + 3)
        .unwrap();
    replay.apply(PEER, recv(2), NOW + 4).unwrap();
    assert_eq!(
        replay.apply(PEER, recv(2), NOW + 4),
        Err(ErrorCode::UnknownMailbox)
    );
    assert!(replay.finish(MAX_MESSAGE_BYTES).is_none());
}

#[derive(Default, Debug)]
struct Direction {
    remaining: VecDeque<(u64, usize)>,
    last: u64,
}

impl Direction {
    fn push(&mut self, len: usize) -> bool {
        let bytes: usize = self.remaining.iter().map(|&(_, len)| len).sum();
        if self.remaining.len() == 16 || bytes + len > 65_536 {
            return false;
        }
        self.last += 1;
        self.remaining.push_back((self.last, len));
        true
    }

    fn acknowledge(&mut self, after: u64) {
        self.remaining.retain(|&(seq, _)| seq > after);
    }
}

fn expect_view(
    mailbox: &Mailbox,
    actor: &Actor,
    after: u64,
    expected: MailboxView,
    now: u64,
    budget: usize,
) -> Result<bool, TestCaseError> {
    let reply = serde_json::json!({"result": "mailbox", "value": &expected});
    let oversized = serde_json::to_vec(&reply).unwrap().len() > budget;
    let actual = mailbox.clone().recv(actor, after, now);
    if oversized {
        prop_assert_eq!(actual, Err(ErrorCode::UnknownMailbox));
    } else {
        prop_assert_eq!(actual, Ok(expected));
    }
    Ok(oversized)
}

fn views_fit(mailbox: &Mailbox, now: u64, budget: usize) -> Result<(), TestCaseError> {
    if let Some(found) = mailbox.lookup_view(now) {
        prop_assert!(encode_response(&Response::Found(found)).unwrap().len() <= budget);
    }
    for actor in std::iter::once(mailbox.owner())
        .chain(mailbox.waiting().iter().map(|waiting| &waiting.actor))
        .chain(mailbox.peer())
    {
        match mailbox.clone().recv(actor, 0, now) {
            Ok(view) => {
                prop_assert!(encode_response(&Response::Mailbox(view)).unwrap().len() <= budget)
            }
            Err(code) => prop_assert_eq!(code, ErrorCode::UnknownMailbox),
        }
    }
    Ok(())
}

proptest! {
    #[test]
    fn legacy_legal_traces_replay_and_live_views_fit(
        first in any::<bool>(),
        admit in any::<bool>(),
        candidates in prop::collection::vec((0usize..=MAX_INTRO_BYTES, 0u8..5), 1..=4),
        intro in 0usize..=MAX_INTRO_BYTES,
        budget in prop_oneof![Just(MAX_MESSAGE_BYTES), 0usize..MAX_MESSAGE_BYTES],
        ops in prop::collection::vec((any::<bool>(), 0u8..10, 0usize..=MAX_DATA_BYTES), 0..160),
    ) {
        let admission = if first { Admission::First } else { Admission::Owner };
        let mut replay = open(admission, intro);
        let mut waiting = Vec::new();
        for (actor, (len, leave)) in [PEER, OTHER, THIRD, [6; 32]].into_iter().zip(candidates) {
            replay.apply(actor, join(len), NOW + 1).unwrap();
            if first {
                break;
            }
            match (actor == PEER, leave) {
                (false, 0) => {
                    replay.apply(actor, Request::Close(CloseRequest { id: ID }), NOW + 1).unwrap();
                }
                (false, 1) => {
                    replay.apply(OWNER, Request::Reject(RejectRequest { id: ID, actor }), NOW + 1).unwrap();
                }
                _ => waiting.push(Waiting { actor, intro: vec![0; len] }),
            }
        }
        if !first && admit {
            replay.apply(OWNER, Request::Admit(AdmitRequest { id: ID, actor: PEER }), NOW + 1).unwrap();
        }

        let mut directions = [Direction::default(), Direction::default()];
        let mut total_bytes = 0;
        let mut closing = false;
        if first || admit {
            for &(reverse, op, len) in &ops {
                let (sender, recipient) = if reverse { (PEER, OWNER) } else { (OWNER, PEER) };
                let direction = &mut directions[usize::from(reverse)];
                if op == 9 && !closing {
                    replay.apply(OWNER, Request::Close(CloseRequest { id: ID }), NOW + 2).unwrap();
                    closing = true;
                } else if op < 7 && !closing {
                    if total_bytes + len <= 524_288 && direction.push(len) {
                        total_bytes += len;
                        replay.apply(sender, send(len), NOW + 2).unwrap();
                    }
                } else {
                    let cursor = len as u64 % (direction.last + 1);
                    direction.acknowledge(cursor);
                    replay.apply(recipient, recv(cursor), NOW + 2).unwrap();
                    if closing && recipient == PEER && direction.remaining.is_empty() {
                        prop_assert!(replay.finish(budget).is_none());
                        return Ok(());
                    }
                }
            }
        }
        let mut mailbox = replay.finish(budget).unwrap();
        let now = NOW + 3;
        if first || admit {
            let stage = if closing { Stage::Closing } else { Stage::Admitted };
            prop_assert_eq!(mailbox.stage(), stage);
            prop_assert!(mailbox.lookup_view(now).is_none());
            let mut oversized = false;
            for (direction, actor) in directions.iter().zip([PEER, OWNER]) {
                for cursor in 0..=direction.last {
                    let messages = direction.remaining.iter()
                        .filter(|&&(seq, _)| seq > cursor)
                        .map(|&(seq, len)| MailboxMessage { seq, data: vec![9; len] })
                        .collect();
                    let expected = MailboxView { stage, waiting: Vec::new(), peer: Some(PEER), messages };
                    let hidden = expect_view(&mailbox, &actor, cursor, expected, now, budget)?;
                    oversized |= cursor == 0 && hidden;
                }
            }
            prop_assert_eq!(mailbox.is_legacy_oversized(), oversized);
            if !closing {
                for actor in [OWNER, PEER] {
                    let _ = mailbox.send(&actor, vec![1], now);
                    views_fit(&mailbox, now, budget)?;
                }
            }
        } else {
            let found = Found { id: ID, kind: spec(admission, 0).kind, expires: NOW + 900, intro: vec![0; intro] };
            let found_fits = encode_response(&Response::Found(found.clone())).unwrap().len() <= budget;
            prop_assert_eq!(mailbox.lookup_view(now), found_fits.then_some(found));
            let candidate_view = MailboxView {
                stage: Stage::Open, waiting: Vec::new(), peer: None, messages: Vec::new(),
            };
            for candidate in &waiting {
                expect_view(&mailbox, &candidate.actor, 0, candidate_view.clone(), now, budget)?;
            }
            let expected = MailboxView { waiting, ..candidate_view };
            let owner_hidden = expect_view(&mailbox, &OWNER, 0, expected, now, budget)?;
            prop_assert_eq!(mailbox.is_legacy_oversized(), owner_hidden || !found_fits);
            mailbox.reject(&OWNER, &PEER, now).unwrap();
            views_fit(&mailbox, now, budget)?;
        }
    }
}
