//! Exercise mailbox reply admission against the wire encoder.

#![allow(clippy::unwrap_used, reason = "test assertions")]

use nsshared_rendezvous::{
    error::ErrorCode,
    limits::{MAX_DATA_BYTES, MAX_INTRO_BYTES, MAX_MESSAGE_BYTES},
    message::{
        Admission, Digits, Found, Kind, MailboxId, MailboxMessage, MailboxView, OpenRequest, Stage,
        Waiting,
    },
    phase::{Actor, Mailbox},
    transport::{Response, encode_response},
};
use proptest::prelude::*;

const OWNER: Actor = [1; 32];
const PEER: Actor = [2; 32];
const ID: MailboxId = MailboxId([3; 16]);
const NOW: u64 = 1_800_000_000;

fn request(admission: Admission) -> OpenRequest {
    OpenRequest {
        kind: Kind::parse("pairing").unwrap(),
        ttl: 900,
        admission,
        candidates: if admission == Admission::First { 1 } else { 4 },
        intro: Vec::new(),
    }
}

fn open(request: &OpenRequest, now: u64, budget: usize) -> Result<Mailbox, ErrorCode> {
    Mailbox::open_with_reply_budget(
        OWNER,
        request,
        ID,
        Digits::parse("01234567").unwrap(),
        now,
        budget,
    )
}

fn view_size(view: MailboxView) -> usize {
    encode_response(&Response::Mailbox(view)).unwrap().len()
}

fn with_messages(messages: Vec<MailboxMessage>) -> MailboxView {
    MailboxView {
        stage: Stage::Admitted,
        waiting: Vec::new(),
        peer: Some(PEER),
        messages,
    }
}

#[test]
fn production_send_admits_an_exact_cap_and_refuses_cap_plus_one() {
    for (sender, recipient) in [(OWNER, PEER), (PEER, OWNER)] {
        let mut mailbox = open(&request(Admission::First), NOW, usize::MAX).unwrap();
        mailbox.join(PEER, Vec::new(), NOW).unwrap();
        mailbox.send(&sender, vec![0; 3970], NOW).unwrap();
        let first = mailbox.clone().recv(&recipient, 0, NOW).unwrap();
        let mut exact = first.clone();
        exact.messages.push(MailboxMessage {
            seq: 2,
            data: vec![0; MAX_DATA_BYTES - 1],
        });
        assert_eq!(view_size(exact.clone()), MAX_MESSAGE_BYTES);

        let mut oversized = exact.clone();
        oversized.messages[1].data.push(0);
        let unchecked = serde_json::json!({"result": "mailbox", "value": &oversized});
        assert_eq!(
            serde_json::to_vec(&unchecked).unwrap().len(),
            MAX_MESSAGE_BYTES + 1
        );

        mailbox.recv(&recipient, 0, NOW + 59).unwrap();
        assert_eq!(
            mailbox.send(&sender, vec![0; MAX_DATA_BYTES], NOW + 60),
            Err(ErrorCode::QueueFull)
        );
        assert!(mailbox.removal_due(NOW + 180));
        assert_eq!(mailbox.queued_bytes(), 3970);
        assert_eq!(mailbox.clone().recv(&recipient, 0, NOW).unwrap(), first);
        assert_eq!(
            mailbox.clone().recv(&recipient, 2, NOW),
            Err(ErrorCode::InvalidMessage)
        );
        assert_eq!(
            mailbox
                .send(&sender, vec![0; MAX_DATA_BYTES - 1], NOW)
                .unwrap()
                .0
                .seq,
            2
        );
        assert_eq!(mailbox.recv(&recipient, 0, NOW).unwrap(), exact);
        let mut at_cap = mailbox.clone();
        at_cap.close(&sender, NOW).unwrap();
        let at_cap_view = at_cap.recv(&recipient, 0, NOW).unwrap();
        assert_eq!(at_cap_view.stage, Stage::Closing);
        assert!(view_size(at_cap_view) <= MAX_MESSAGE_BYTES);
        assert_eq!(
            mailbox.send(&sender, Vec::new(), NOW),
            Err(ErrorCode::QueueFull)
        );

        mailbox.recv(&recipient, 1, NOW).unwrap();
        assert_eq!(mailbox.send(&sender, Vec::new(), NOW).unwrap().0.seq, 3);
        mailbox.close(&sender, NOW).unwrap();
        let closing = mailbox.recv(&recipient, 1, NOW).unwrap();
        assert_eq!(closing.stage, Stage::Closing);
        assert_eq!(
            closing
                .messages
                .iter()
                .map(|item| item.seq)
                .collect::<Vec<_>>(),
            [2, 3]
        );
        assert!(view_size(closing) < MAX_MESSAGE_BYTES);
        assert!(
            mailbox
                .recv(&recipient, 3, NOW)
                .unwrap()
                .messages
                .is_empty()
        );
        assert!(mailbox.removal_due(NOW));
    }
}

#[test]
fn production_join_admits_an_exact_cap_and_refuses_cap_plus_one() {
    let mut mailbox = open(&request(Admission::Owner), NOW, MAX_MESSAGE_BYTES).unwrap();
    let other = [4; 32];
    let candidate = [5; 32];
    mailbox.join(PEER, vec![0; 4095], NOW).unwrap();
    mailbox.join(other, vec![0; 4096], NOW).unwrap();
    let before = mailbox.recv(&OWNER, 0, NOW).unwrap();
    let mut over = before.clone();
    over.waiting.push(Waiting {
        actor: candidate,
        intro: vec![0; 3884],
    });
    let unchecked = serde_json::json!({"result": "mailbox", "value": &over});
    assert_eq!(
        serde_json::to_vec(&unchecked).unwrap().len(),
        MAX_MESSAGE_BYTES + 1
    );
    assert_eq!(
        mailbox.join(candidate, vec![0; 3884], NOW),
        Err(ErrorCode::Capacity)
    );
    assert_eq!(mailbox.recv(&OWNER, 0, NOW).unwrap(), before);
    assert!(mailbox.lookup_view(NOW).is_some());
    mailbox.join(candidate, vec![0; 3883], NOW).unwrap();
    assert_eq!(
        view_size(mailbox.recv(&OWNER, 0, NOW).unwrap()),
        MAX_MESSAGE_BYTES
    );
}

#[test]
fn exact_found_and_join_budgets() {
    for intro_len in [0, 1, 2, 3, MAX_INTRO_BYTES] {
        let mut spec = request(Admission::Owner);
        spec.intro = vec![255; intro_len];
        for now in [0, NOW, u64::MAX - spec.ttl] {
            let found = Found {
                id: ID,
                kind: spec.kind.clone(),
                expires: now + spec.ttl,
                intro: spec.intro.clone(),
            };
            let size = encode_response(&Response::Found(found.clone()))
                .unwrap()
                .len();
            assert_eq!(open(&spec, now, size - 1).unwrap_err(), ErrorCode::Capacity);
            assert_eq!(
                open(&spec, now, size).unwrap().lookup_view(now),
                Some(found)
            );
        }
        let intro = vec![255; intro_len];
        let expected = MailboxView {
            stage: Stage::Open,
            waiting: vec![Waiting {
                actor: PEER,
                intro: intro.clone(),
            }],
            peer: None,
            messages: Vec::new(),
        };
        let size = view_size(expected.clone());
        let mut mailbox = open(&request(Admission::Owner), NOW, size - 1).unwrap();
        assert_eq!(
            mailbox.join(PEER, intro.clone(), NOW),
            Err(ErrorCode::Capacity)
        );
        assert!(mailbox.waiting().is_empty());
        assert_eq!(mailbox.recv(&PEER, 0, NOW), Err(ErrorCode::NotPermitted));
        assert!(mailbox.lookup_view(NOW).is_some());
        let mut mailbox = open(&request(Admission::Owner), NOW, size).unwrap();
        mailbox.join(PEER, intro, NOW).unwrap();
        assert_eq!(mailbox.recv(&OWNER, 0, NOW).unwrap(), expected);
    }

    let size = view_size(with_messages(Vec::new()));
    let mut mailbox = open(&request(Admission::First), NOW, size - 1).unwrap();
    assert_eq!(
        mailbox.join(PEER, Vec::new(), NOW),
        Err(ErrorCode::Capacity)
    );
    assert!(mailbox.peer().is_none());
    assert!(mailbox.lookup_view(NOW).is_some());
    let mut mailbox = open(&request(Admission::First), NOW, size).unwrap();
    mailbox.join(PEER, Vec::new(), NOW).unwrap();
    assert_eq!(view_size(mailbox.recv(&PEER, 0, NOW).unwrap()), size);
}

#[test]
fn exact_send_sizes_across_sequence_widths_and_base64_remainders() {
    for seq in [1, 9, 10, 99, 100, 256] {
        for (sender, recipient) in [(OWNER, PEER), (PEER, OWNER)] {
            for len in [0, 1, 2, 3, 4, 5] {
                let data = vec![255; len];
                let size = view_size(with_messages(vec![MailboxMessage {
                    seq,
                    data: data.clone(),
                }]));
                for budget in [size - 1, size] {
                    let mut mailbox = open(&request(Admission::First), NOW, budget).unwrap();
                    mailbox.join(PEER, Vec::new(), NOW).unwrap();
                    for prior in 1..seq {
                        if budget
                            < view_size(with_messages(vec![MailboxMessage {
                                seq: prior,
                                data: Vec::new(),
                            }]))
                        {
                            break;
                        }
                        assert_eq!(mailbox.send(&sender, Vec::new(), NOW).unwrap().0.seq, prior);
                        mailbox.recv(&recipient, prior, NOW).unwrap();
                    }
                    let result = mailbox.send(&sender, data.clone(), NOW);
                    if budget == size {
                        assert_eq!(result.unwrap().0.seq, seq);
                        assert_eq!(
                            view_size(mailbox.recv(&recipient, seq - 1, NOW).unwrap()),
                            budget
                        );
                    } else {
                        assert_eq!(result, Err(ErrorCode::QueueFull));
                    }
                }
            }
        }
    }
}

fn visible_views_fit(mailbox: &Mailbox, now: u64, budget: usize) -> Result<(), TestCaseError> {
    if let Some(found) = mailbox.lookup_view(now) {
        prop_assert!(encode_response(&Response::Found(found)).unwrap().len() <= budget);
    }
    for actor in std::iter::once(mailbox.owner())
        .chain(mailbox.waiting().iter().map(|item| &item.actor))
        .chain(mailbox.peer())
    {
        let view = mailbox.clone().recv(actor, 0, now).unwrap();
        prop_assert!(view_size(view) <= budget);
    }
    Ok(())
}

proptest! {
    #[test]
    fn visible_replies_fit_after_each_transition(
        first in any::<bool>(),
        budget in prop_oneof![Just(MAX_MESSAGE_BYTES), 92usize..MAX_MESSAGE_BYTES],
        intro in 0usize..=MAX_INTRO_BYTES,
        ops in prop::collection::vec((0u8..12, 2u8..=7, 0usize..=MAX_DATA_BYTES, any::<bool>()), 1..200),
    ) {
        let mut spec = request(if first { Admission::First } else { Admission::Owner });
        spec.intro = vec![255; intro];
        match open(&spec, NOW, budget) {
            Err(code) => {
                let found = open(&spec, NOW, MAX_MESSAGE_BYTES).unwrap().lookup_view(NOW).unwrap();
                prop_assert_eq!(code, ErrorCode::Capacity);
                prop_assert!(encode_response(&Response::Found(found)).unwrap().len() > budget);
            }
            Ok(mut mailbox) => {
                visible_views_fit(&mailbox, NOW, budget)?;
                let mut last = [0; 2];
                for (op, actor, len, reverse) in ops {
                    let candidate = [actor; 32];
                    let peer = mailbox.peer().copied();
                    let side = if reverse { peer.unwrap_or(OWNER) } else { OWNER };
                    let mut removed = false;
                    match (op, mailbox.stage(), peer) {
                        (0..=5, Stage::Open, _) => {
                            let _ = mailbox.join(candidate, vec![actor; len % (MAX_INTRO_BYTES + 1)], NOW);
                        }
                        (6, Stage::Open, _) if !mailbox.waiting().is_empty() => {
                            let candidate = mailbox.waiting()[len % mailbox.waiting().len()].actor;
                            mailbox.admit(&OWNER, &candidate, NOW).unwrap();
                        }
                        (7, Stage::Open, _) if !mailbox.waiting().is_empty() => {
                            let candidate = mailbox.waiting()[len % mailbox.waiting().len()].actor;
                            if reverse {
                                let _ = mailbox.reject(&OWNER, &candidate, NOW);
                            } else {
                                mailbox.close(&candidate, NOW).unwrap();
                            }
                        }
                        (0..=6, Stage::Admitted, Some(_)) => {
                            if let Ok((sent, _)) = mailbox.send(&side, vec![actor; len], NOW) {
                                last[usize::from(reverse)] = sent.seq;
                            }
                        }
                        (7, Stage::Admitted, Some(peer)) => {
                            removed = mailbox.reject(&OWNER, &peer, NOW).unwrap().remove;
                        }
                        (8, Stage::Admitted, Some(_)) => {
                            mailbox.close(&side, NOW).unwrap();
                        }
                        (9, Stage::Closing, Some(_)) => {
                            removed = mailbox.close(&side, NOW).unwrap().remove;
                        }
                        (_, _, _) => {
                            let after = len as u64 % (last[usize::from(side == OWNER)] + 1);
                            let view = mailbox.recv(&side, after, NOW).unwrap();
                            prop_assert!(view_size(view) <= budget);
                        }
                    }
                    if removed || mailbox.removal_due(NOW) {
                        break;
                    }
                    visible_views_fit(&mailbox, NOW, budget)?;
                }
            }
        }
    }
}
