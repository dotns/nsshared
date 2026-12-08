//! Mailbox phase rules and broker state transitions (rendezvous §5.3, §6).
//!
//! Every check is pure and deterministic: the broker owns storage, clocks, randomness,
//! wake-ups and the digits index, and passes `now` in Unix seconds. A transition that
//! returns an error leaves the mailbox unchanged. No transition ever changes `expires`
//! (rendezvous §5.3).

use crate::{
    error::ErrorCode,
    limits::{
        CLOSING_GRACE_SECONDS, INACTIVITY_SECONDS, MAX_CANDIDATES, MAX_DATA_BYTES, MAX_INTRO_BYTES,
        MAX_MAILBOX_BYTES, MAX_MAILBOX_MESSAGES, MAX_MAILBOXES, MAX_MAILBOXES_PER_ACTOR,
        MAX_MESSAGE_BYTES, MAX_PEER_REJECTS, MAX_PENDING_RECV, MAX_PENDING_RECV_PER_CONNECTION,
        MAX_QUEUED_BYTES, MAX_REJECTED_ACTORS, MAX_TTL_SECONDS, MAX_UNACKED_BYTES,
        MAX_UNACKED_MESSAGES, MAX_WAIT_MS, MIN_CANDIDATES, MIN_TTL_SECONDS,
    },
    message::{
        Admission, Digits, Found, Kind, MailboxId, MailboxMessage, MailboxView, OpenRequest, Sent,
        Stage, Waiting,
    },
    transport::{Request, reply_size::ReplySizes},
};
use std::collections::VecDeque;

/// An actor public key, the identity a `hello` authenticated (rendezvous §4).
pub type Actor = [u8; 32];

/// How the broker's digits lookup index changes after a transition (rendezvous §5.3).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum IndexChange {
    /// The index entry is unchanged.
    #[default]
    Unchanged,
    /// The digits become findable again (an evicted peer reopens the mailbox).
    Add,
    /// The digits are no longer findable.
    Remove,
}

/// What a successful transition changed, for the broker to act on (rendezvous §5.2, §5.3).
///
/// The requester gets its own reply and is never listed.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Outcome {
    /// Parties whose `recv` view changed; their pending `recv` is answered now.
    pub wake: Vec<Actor>,
    /// Parties that lost access to the mailbox (removed candidates, the evicted peer, or
    /// everyone on removal); a later request from them is refused.
    pub dropped: Vec<Actor>,
    /// Change to the digits lookup index.
    pub index: IndexChange,
    /// The mailbox must be removed now.
    pub remove: bool,
}

/// One direction's ordered queue of unacknowledged messages (rendezvous §5.1, §6).
#[derive(Clone, Debug, Eq, PartialEq)]
struct Queue {
    messages: VecDeque<MailboxMessage>,
    bytes: usize,
    next_seq: u64,
}

impl Queue {
    const fn new() -> Self {
        Self {
            messages: VecDeque::new(),
            bytes: 0,
            next_seq: 1,
        }
    }

    /// Deletes every message with `seq <= after`.
    fn acknowledge(&mut self, after: u64) {
        while let Some(front) = self.messages.front() {
            if front.seq > after {
                break;
            }
            self.bytes -= front.data.len();
            self.messages.pop_front();
        }
    }

    /// Clears the queue; sequence numbers keep counting so a stale `after` never
    /// acknowledges a later message.
    fn clear(&mut self) {
        self.messages.clear();
        self.bytes = 0;
    }
}

/// Who a requester is in a mailbox.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Role {
    Owner,
    Peer,
    Candidate,
}

/// A stored mailbox (rendezvous §5.1) with the broker bookkeeping of §5.3 and §6.
///
/// Built by [`Mailbox::open`] or restored by [`MailboxReplay::finish`].
#[derive(Clone, Debug)]
pub struct Mailbox {
    id: MailboxId,
    kind: Kind,
    owner: Actor,
    admission: Admission,
    candidates: u8,
    reply_budget: ReplyBudget,
    expires: u64,
    digits: Digits,
    intro: Vec<u8>,
    waiting: Vec<Waiting>,
    peer: Option<Actor>,
    rejects: u8,
    rejected: Vec<Actor>,
    to_peer: Queue,
    to_owner: Queue,
    stage: Stage,
    sent_messages: usize,
    sent_bytes: usize,
    owner_active: u64,
    peer_active: u64,
    closing: Option<Closing>,
}

#[derive(Clone, Copy, Debug)]
enum ReplyBudget {
    Live(usize),
    Replay,
    Restored(usize),
}

impl ReplyBudget {
    const fn limit(self) -> Option<usize> {
        match self {
            Self::Live(limit) | Self::Restored(limit) => Some(limit),
            Self::Replay => None,
        }
    }
}

/// `closing` bookkeeping (rendezvous §5.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Closing {
    by: Role,
    since: u64,
    drained: bool,
}

impl Mailbox {
    /// Validates an `open` request and builds the mailbox in stage `open` with
    /// `expires = now + ttl` (rendezvous §5.1-§5.3).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidMessage`] when `ttl`, `admission`/`candidates` or `intro` break
    /// their rule. [`ErrorCode::Capacity`] when the encoded lookup reply exceeds the budget.
    pub fn open(
        owner: Actor,
        request: &OpenRequest,
        id: MailboxId,
        digits: Digits,
        now: u64,
    ) -> Result<Self, ErrorCode> {
        Self::open_with_reply_budget(owner, request, id, digits, now, MAX_MESSAGE_BYTES)
    }

    /// Opens a mailbox with a broker reply budget capped at the v1 transport limit.
    ///
    /// The same budget applies to later joins and sends for the lifetime of the mailbox.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidMessage`] for invalid open fields and
    /// [`ErrorCode::Capacity`] when the encoded lookup reply exceeds the budget.
    pub fn open_with_reply_budget(
        owner: Actor,
        request: &OpenRequest,
        id: MailboxId,
        digits: Digits,
        now: u64,
        reply_budget: usize,
    ) -> Result<Self, ErrorCode> {
        Self::open_with_policy(
            owner,
            request,
            id,
            digits,
            now,
            ReplyBudget::Live(reply_budget.min(MAX_MESSAGE_BYTES)),
        )
    }

    fn open_with_policy(
        owner: Actor,
        request: &OpenRequest,
        id: MailboxId,
        digits: Digits,
        now: u64,
        reply_budget: ReplyBudget,
    ) -> Result<Self, ErrorCode> {
        if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&request.ttl)
            || !(MIN_CANDIDATES..=MAX_CANDIDATES).contains(&request.candidates)
            || (request.admission == Admission::First && request.candidates != 1)
            || request.intro.len() > MAX_INTRO_BYTES
        {
            return Err(ErrorCode::InvalidMessage);
        }
        let expires = now
            .checked_add(request.ttl)
            .ok_or(ErrorCode::InvalidMessage)?;
        if let Some(limit) = reply_budget.limit()
            && ReplySizes::get(ErrorCode::Capacity)?.found(
                &request.kind,
                expires,
                request.intro.len(),
            ) > limit
        {
            return Err(ErrorCode::Capacity);
        }
        Ok(Self {
            id,
            kind: request.kind.clone(),
            owner,
            admission: request.admission,
            candidates: request.candidates,
            reply_budget,
            expires,
            digits,
            intro: request.intro.clone(),
            waiting: Vec::new(),
            peer: None,
            rejects: 0,
            rejected: Vec::new(),
            to_peer: Queue::new(),
            to_owner: Queue::new(),
            stage: Stage::Open,
            sent_messages: 0,
            sent_bytes: 0,
            owner_active: now,
            peer_active: now,
            closing: None,
        })
    }

    /// Mailbox id.
    #[must_use]
    pub const fn id(&self) -> MailboxId {
        self.id
    }

    /// Application label.
    #[must_use]
    pub const fn kind(&self) -> &Kind {
        &self.kind
    }

    /// The owner actor.
    #[must_use]
    pub const fn owner(&self) -> &Actor {
        &self.owner
    }

    /// Admission mode.
    #[must_use]
    pub const fn admission(&self) -> Admission {
        self.admission
    }

    /// Waiting-candidate limit.
    #[must_use]
    pub const fn candidates(&self) -> u8 {
        self.candidates
    }

    /// Absolute expiry, Unix seconds; fixed at open.
    #[must_use]
    pub const fn expires(&self) -> u64 {
        self.expires
    }

    /// Lookup digits; findable only while the stage is `open`.
    #[must_use]
    pub const fn digits(&self) -> &Digits {
        &self.digits
    }

    /// The owner's introduction payload.
    #[must_use]
    pub fn intro(&self) -> &[u8] {
        &self.intro
    }

    /// Waiting candidates.
    #[must_use]
    pub fn waiting(&self) -> &[Waiting] {
        &self.waiting
    }

    /// The admitted peer.
    #[must_use]
    pub const fn peer(&self) -> Option<&Actor> {
        self.peer.as_ref()
    }

    /// Number of peer evictions so far.
    #[must_use]
    pub const fn rejects(&self) -> u8 {
        self.rejects
    }

    /// Rejected candidates, who cannot join again.
    #[must_use]
    pub fn rejected(&self) -> &[Actor] {
        &self.rejected
    }

    /// Current stage.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        self.stage
    }

    /// Bytes of unacknowledged messages in both queues, for the broker's global
    /// queued-bytes counter (rendezvous §6).
    #[must_use]
    pub const fn queued_bytes(&self) -> usize {
        self.to_peer.bytes + self.to_owner.bytes
    }

    /// Whether any current view of this restored mailbox exceeds its live reply budget.
    ///
    /// This status follows the current views as acknowledgements drain queues and
    /// transitions change the stage or waiting list. Lifetime is checked separately.
    #[must_use]
    pub fn is_legacy_oversized(&self) -> bool {
        (self.stage == Stage::Open && !self.found_fits())
            || !self.recv_view_fits(Role::Owner, 0)
            || (self.peer.is_some() && !self.recv_view_fits(Role::Peer, 0))
    }

    /// The `found` reply while the stage is `open`, the mailbox is live and its
    /// lookup reply fits (rendezvous §5.2, §5.3). A lookup never changes the mailbox.
    #[must_use]
    pub fn lookup_view(&self, now: u64) -> Option<Found> {
        (self.stage == Stage::Open && !self.removal_due(now) && self.found_fits()).then(|| Found {
            id: self.id,
            kind: self.kind.clone(),
            expires: self.expires,
            intro: self.intro.clone(),
        })
    }

    /// Whether the broker must remove the mailbox: absolute expiry, owner or peer
    /// inactive for 180 s, or the `closing` rules (rendezvous §5.3).
    #[must_use]
    pub fn removal_due(&self, now: u64) -> bool {
        let inactive = |since: u64| now.saturating_sub(since) >= INACTIVITY_SECONDS;
        now >= self.expires
            || inactive(self.owner_active)
            || (self.peer.is_some() && inactive(self.peer_active))
            || self.closing.is_some_and(|closing| {
                closing.drained || now.saturating_sub(closing.since) >= CLOSING_GRACE_SECONDS
            })
    }

    /// `join {id, intro}` (rendezvous §5.3).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::UnknownMailbox`] once removal is due, [`ErrorCode::InvalidMessage`]
    /// for an oversize intro, [`ErrorCode::NotPermitted`] for the owner or a rejected
    /// actor, [`ErrorCode::Conflict`] for a waiting candidate or the peer,
    /// [`ErrorCode::WrongStage`] outside `open`, [`ErrorCode::Capacity`] when the
    /// waiting list is full, the changed owner view exceeds the reply budget, or
    /// the restored lookup reply exceeds the budget.
    pub fn join(&mut self, actor: Actor, intro: Vec<u8>, now: u64) -> Result<Outcome, ErrorCode> {
        self.live(now)?;
        if intro.len() > MAX_INTRO_BYTES {
            return Err(ErrorCode::InvalidMessage);
        }
        if actor == self.owner || self.rejected.contains(&actor) {
            return Err(ErrorCode::NotPermitted);
        }
        if self.peer == Some(actor) || self.is_waiting(&actor) {
            return Err(ErrorCode::Conflict);
        }
        if self.stage != Stage::Open {
            return Err(ErrorCode::WrongStage);
        }
        if !self.found_fits() {
            return Err(ErrorCode::Capacity);
        }
        let mut outcome = Outcome {
            wake: vec![self.owner],
            ..Outcome::default()
        };
        match self.admission {
            Admission::First => {
                if let Some(limit) = self.reply_budget.limit()
                    && ReplySizes::get(ErrorCode::Capacity)?.admitted() > limit
                {
                    return Err(ErrorCode::Capacity);
                }
                self.make_peer(actor, now);
                outcome.index = IndexChange::Remove;
            }
            Admission::Owner => {
                if self.waiting.len() >= usize::from(self.candidates) {
                    return Err(ErrorCode::Capacity);
                }
                if let Some(limit) = self.reply_budget.limit()
                    && ReplySizes::get(ErrorCode::Capacity)?
                        .with_waiting(&self.waiting, intro.len())
                        > limit
                {
                    return Err(ErrorCode::Capacity);
                }
                self.waiting.push(Waiting { actor, intro });
            }
        }
        Ok(outcome)
    }

    /// `admit {id, actor}`: the candidate becomes the peer and the other candidates are
    /// dropped (rendezvous §5.3).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::UnknownMailbox`] once removal is due, [`ErrorCode::NotPermitted`]
    /// unless `by` is the owner and `actor` is waiting, [`ErrorCode::WrongStage`]
    /// outside `open`.
    pub fn admit(&mut self, by: &Actor, actor: &Actor, now: u64) -> Result<Outcome, ErrorCode> {
        self.live(now)?;
        if *by != self.owner {
            return Err(ErrorCode::NotPermitted);
        }
        if self.stage != Stage::Open {
            return Err(ErrorCode::WrongStage);
        }
        if !self.is_waiting(actor) {
            return Err(ErrorCode::NotPermitted);
        }
        self.owner_active = now;
        let dropped = self
            .waiting
            .drain(..)
            .map(|waiting| waiting.actor)
            .filter(|candidate| candidate != actor)
            .collect();
        self.make_peer(*actor, now);
        Ok(Outcome {
            wake: vec![*actor],
            dropped,
            index: IndexChange::Remove,
            remove: false,
        })
    }

    /// `reject {id, actor}`: removes and records a candidate, or evicts the admitted
    /// peer (rendezvous §5.3, §6).
    ///
    /// An evicted peer is not recorded as rejected and may join again.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::UnknownMailbox`] once removal is due, [`ErrorCode::NotPermitted`]
    /// unless `by` is the owner and `actor` is a candidate or the peer,
    /// [`ErrorCode::Capacity`] when the rejected set is full,
    /// [`ErrorCode::WrongStage`] for the peer of a `closing` mailbox.
    pub fn reject(&mut self, by: &Actor, actor: &Actor, now: u64) -> Result<Outcome, ErrorCode> {
        self.live(now)?;
        if *by != self.owner {
            return Err(ErrorCode::NotPermitted);
        }
        if let Some(index) = self.waiting_index(actor) {
            if self.rejected.len() >= MAX_REJECTED_ACTORS {
                return Err(ErrorCode::Capacity);
            }
            self.owner_active = now;
            self.waiting.remove(index);
            self.rejected.push(*actor);
            return Ok(Outcome {
                dropped: vec![*actor],
                ..Outcome::default()
            });
        }
        if self.peer.as_ref() != Some(actor) {
            return Err(ErrorCode::NotPermitted);
        }
        if self.stage != Stage::Admitted {
            return Err(ErrorCode::WrongStage);
        }
        self.owner_active = now;
        self.to_peer.clear();
        self.to_owner.clear();
        self.peer = None;
        self.rejects += 1;
        if self.rejects >= MAX_PEER_REJECTS {
            return Ok(Outcome {
                dropped: vec![*actor],
                remove: true,
                ..Outcome::default()
            });
        }
        self.stage = Stage::Open;
        Ok(Outcome {
            dropped: vec![*actor],
            index: IndexChange::Add,
            ..Outcome::default()
        })
    }

    /// `send {id, data}`: queues a message to the other side (rendezvous §5.3, §6).
    ///
    /// # Errors
    ///
    /// [`ErrorCode::UnknownMailbox`] once removal is due, [`ErrorCode::NotPermitted`]
    /// unless `by` is the owner or the peer, [`ErrorCode::WrongStage`] outside
    /// `admitted`, [`ErrorCode::InvalidMessage`] for oversize data,
    /// [`ErrorCode::QueueFull`] at a per-direction or per-mailbox limit, or when the
    /// recipient view would exceed the reply budget.
    pub fn send(
        &mut self,
        by: &Actor,
        data: Vec<u8>,
        now: u64,
    ) -> Result<(Sent, Outcome), ErrorCode> {
        self.live(now)?;
        let role = match self.role(by) {
            Some(Role::Owner) => Role::Owner,
            Some(Role::Peer) => Role::Peer,
            Some(Role::Candidate) | None => return Err(ErrorCode::NotPermitted),
        };
        if self.stage != Stage::Admitted {
            return Err(ErrorCode::WrongStage);
        }
        let Some(peer) = self.peer else {
            return Err(ErrorCode::WrongStage);
        };
        if data.len() > MAX_DATA_BYTES {
            return Err(ErrorCode::InvalidMessage);
        }
        if self.sent_messages >= MAX_MAILBOX_MESSAGES
            || self.sent_bytes + data.len() > MAX_MAILBOX_BYTES
        {
            return Err(ErrorCode::QueueFull);
        }
        let (queue, recipient) = match role {
            Role::Owner => (&mut self.to_peer, peer),
            Role::Peer | Role::Candidate => (&mut self.to_owner, self.owner),
        };
        let seq = queue.next_seq;
        if queue.messages.len() >= MAX_UNACKED_MESSAGES {
            return Err(ErrorCode::QueueFull);
        }
        // Admitted mailboxes have a peer and no waiting candidates.
        let exceeds_budget = match self.reply_budget.limit() {
            Some(limit) => {
                ReplySizes::get(ErrorCode::QueueFull)?.with_message(
                    queue.messages.iter(),
                    seq,
                    data.len(),
                ) > limit
            }
            None => queue.bytes + data.len() > MAX_UNACKED_BYTES,
        };
        if exceeds_budget {
            return Err(ErrorCode::QueueFull);
        }
        queue.next_seq += 1;
        queue.bytes += data.len();
        self.sent_bytes += data.len();
        self.sent_messages += 1;
        queue.messages.push_back(MailboxMessage { seq, data });
        self.touch(role, now);
        Ok((
            Sent { seq },
            Outcome {
                wake: vec![recipient],
                ..Outcome::default()
            },
        ))
    }

    /// `recv {id, after, wait_ms}`: acknowledges and deletes the requester's messages
    /// with `seq <= after` and returns the view (rendezvous §5.2, §5.3).
    ///
    /// Candidates get no messages and only the owner sees `waiting`. In `closing`, the
    /// other side acknowledging its last message makes [`Mailbox::removal_due`] true.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::UnknownMailbox`] once removal is due or the restored reply still
    /// exceeds the budget after the proposed acknowledgement. This refusal is immediate,
    /// including for long polls, and leaves the mailbox unchanged.
    /// [`ErrorCode::NotPermitted`] unless `by` is the owner, a candidate or the peer,
    /// [`ErrorCode::InvalidMessage`] when `after` acknowledges a sequence number never assigned.
    pub fn recv(&mut self, by: &Actor, after: u64, now: u64) -> Result<MailboxView, ErrorCode> {
        let role = self.receive(by, after, now)?;
        Ok(MailboxView {
            stage: self.stage,
            waiting: if role == Role::Owner {
                self.waiting.clone()
            } else {
                Vec::new()
            },
            peer: self.peer,
            messages: self
                .incoming(role)
                .into_iter()
                .flat_map(|queue| queue.messages.iter().cloned())
                .collect(),
        })
    }

    fn receive(&mut self, by: &Actor, after: u64, now: u64) -> Result<Role, ErrorCode> {
        self.live(now)?;
        let role = self.role(by).ok_or(ErrorCode::NotPermitted)?;
        if self
            .incoming(role)
            .is_some_and(|queue| after >= queue.next_seq)
        {
            return Err(ErrorCode::InvalidMessage);
        }
        if !self.recv_view_fits(role, after) {
            return Err(ErrorCode::UnknownMailbox);
        }
        let queue = match role {
            Role::Owner => &mut self.to_owner,
            Role::Peer => &mut self.to_peer,
            Role::Candidate => return Ok(role),
        };
        queue.acknowledge(after);
        if let Some(closing) = self.closing.as_mut()
            && closing.by != role
            && queue.messages.is_empty()
        {
            closing.drained = true;
        }
        self.touch(role, now);
        Ok(role)
    }

    /// `close {id}` (rendezvous §5.3).
    ///
    /// A candidate leaves the waiting list. The owner of an `open` mailbox removes it,
    /// having no other side. Otherwise the owner or the peer moves the mailbox to
    /// `closing`; the other side's `close` removes it. A repeated `close` changes
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::UnknownMailbox`] once removal is due, [`ErrorCode::NotPermitted`]
    /// unless `by` is the owner, a candidate or the peer.
    pub fn close(&mut self, by: &Actor, now: u64) -> Result<Outcome, ErrorCode> {
        self.live(now)?;
        let role = self.role(by).ok_or(ErrorCode::NotPermitted)?;
        match (role, self.stage, self.closing) {
            (Role::Candidate, _, _) => {
                self.waiting.retain(|waiting| waiting.actor != *by);
                Ok(Outcome {
                    wake: vec![self.owner],
                    ..Outcome::default()
                })
            }
            (_, Stage::Open, _) => Ok(Outcome {
                dropped: self.waiting.iter().map(|waiting| waiting.actor).collect(),
                index: IndexChange::Remove,
                remove: true,
                ..Outcome::default()
            }),
            (_, _, Some(closing)) if closing.by == role => Ok(Outcome::default()),
            (_, _, Some(_)) => Ok(Outcome {
                dropped: vec![self.other_side(role)],
                remove: true,
                ..Outcome::default()
            }),
            (_, _, None) => {
                self.touch(role, now);
                self.stage = Stage::Closing;
                self.closing = Some(Closing {
                    by: role,
                    since: now,
                    drained: false,
                });
                Ok(Outcome {
                    wake: vec![self.other_side(role)],
                    ..Outcome::default()
                })
            }
        }
    }

    fn incoming(&self, role: Role) -> Option<&Queue> {
        match role {
            Role::Owner => Some(&self.to_owner),
            Role::Peer => Some(&self.to_peer),
            Role::Candidate => None,
        }
    }

    fn found_fits(&self) -> bool {
        let ReplyBudget::Restored(limit) = self.reply_budget else {
            return true;
        };
        ReplySizes::get(ErrorCode::Capacity)
            .is_ok_and(|sizes| sizes.found(&self.kind, self.expires, self.intro.len()) <= limit)
    }

    fn recv_view_fits(&self, role: Role, after: u64) -> bool {
        let ReplyBudget::Restored(limit) = self.reply_budget else {
            return true;
        };
        let waiting = if role == Role::Owner {
            &self.waiting[..]
        } else {
            &[]
        };
        let messages = self
            .incoming(role)
            .into_iter()
            .flat_map(|queue| queue.messages.iter())
            .filter(|item| item.seq > after);
        ReplySizes::get(ErrorCode::UnknownMailbox)
            .is_ok_and(|sizes| sizes.mailbox(self.stage, waiting, messages) <= limit)
    }

    fn live(&self, now: u64) -> Result<(), ErrorCode> {
        if self.removal_due(now) {
            Err(ErrorCode::UnknownMailbox)
        } else {
            Ok(())
        }
    }

    fn role(&self, actor: &Actor) -> Option<Role> {
        if *actor == self.owner {
            Some(Role::Owner)
        } else if self.peer.as_ref() == Some(actor) {
            Some(Role::Peer)
        } else if self.is_waiting(actor) {
            Some(Role::Candidate)
        } else {
            None
        }
    }

    fn other_side(&self, role: Role) -> Actor {
        match (role, self.peer) {
            (Role::Owner, Some(peer)) => peer,
            _ => self.owner,
        }
    }

    fn touch(&mut self, role: Role, now: u64) {
        match role {
            Role::Owner => self.owner_active = now,
            Role::Peer => self.peer_active = now,
            Role::Candidate => {}
        }
    }

    fn make_peer(&mut self, actor: Actor, now: u64) {
        self.peer = Some(actor);
        self.peer_active = now;
        self.stage = Stage::Admitted;
    }

    fn waiting_index(&self, actor: &Actor) -> Option<usize> {
        self.waiting
            .iter()
            .position(|waiting| waiting.actor == *actor)
    }

    fn is_waiting(&self, actor: &Actor) -> bool {
        self.waiting_index(actor).is_some()
    }
}

/// Reconstructs one mailbox from its original, committed v1 inputs.
///
/// Replay enforces historical field, phase, cursor, lifetime and queue rules.
/// Only [`Self::finish`] exposes the mailbox, with a live reply budget.
#[derive(Debug)]
pub struct MailboxReplay {
    mailbox: Mailbox,
    last_at: u64,
    removed: bool,
}

impl MailboxReplay {
    /// Starts replay with the original open input, allocation and timestamp.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidMessage`] if the original open fields are invalid.
    pub fn open(
        owner: Actor,
        request: &OpenRequest,
        id: MailboxId,
        digits: Digits,
        now: u64,
    ) -> Result<Self, ErrorCode> {
        Ok(Self {
            mailbox: Mailbox::open_with_policy(
                owner,
                request,
                id,
                digits,
                now,
                ReplyBudget::Replay,
            )?,
            last_at: now,
            removed: false,
        })
    }

    /// Applies a subsequent committed mailbox operation at its original timestamp.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::InvalidMessage`] for a different id, decreasing timestamp,
    /// unsupported request or invalid field. Other errors follow the historical
    /// transition rules, including [`ErrorCode::UnknownMailbox`] after removal.
    pub fn apply(
        &mut self,
        actor: Actor,
        request: Request,
        now: u64,
    ) -> Result<Outcome, ErrorCode> {
        if now < self.last_at {
            return Err(ErrorCode::InvalidMessage);
        }
        if self.removed {
            return Err(ErrorCode::UnknownMailbox);
        }
        let id = self.mailbox.id;
        let outcome = match request {
            Request::Join(value) if value.id == id => self.mailbox.join(actor, value.intro, now)?,
            Request::Admit(value) if value.id == id => {
                self.mailbox.admit(&actor, &value.actor, now)?
            }
            Request::Reject(value) if value.id == id => {
                self.mailbox.reject(&actor, &value.actor, now)?
            }
            Request::Send(value) if value.id == id => self.mailbox.send(&actor, value.data, now)?.1,
            Request::Recv(value) if value.id == id && value.wait_ms <= MAX_WAIT_MS => {
                self.mailbox.receive(&actor, value.after, now)?;
                Outcome::default()
            }
            Request::Close(value) if value.id == id => self.mailbox.close(&actor, now)?,
            _ => return Err(ErrorCode::InvalidMessage),
        };
        self.last_at = now;
        self.removed = outcome.remove || self.mailbox.removal_due(now);
        Ok(outcome)
    }

    /// Binds the restored mailbox to a live reply budget capped at the v1 limit.
    ///
    /// Returns `None` if the history ends in removal. Use [`Mailbox::removal_due`]
    /// with the restart time to identify any other mailbox due for the normal sweep.
    #[must_use]
    pub fn finish(self, reply_budget: usize) -> Option<Mailbox> {
        let mut mailbox = self.mailbox;
        mailbox.reply_budget = ReplyBudget::Restored(reply_budget.min(MAX_MESSAGE_BYTES));
        (!self.removed).then_some(mailbox)
    }
}

/// Checks the stored-mailbox limit before `open` (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::Capacity`] when `stored` already reaches the limit.
pub const fn check_stored_mailboxes(stored: usize) -> Result<(), ErrorCode> {
    check_stored_mailboxes_within(stored, MAX_MAILBOXES)
}

/// [`check_stored_mailboxes`] against a configured `limit` instead of the production
/// default; every §6 limit is a relay configuration item (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::Capacity`] when `stored` already reaches `limit`.
pub const fn check_stored_mailboxes_within(stored: usize, limit: usize) -> Result<(), ErrorCode> {
    if stored >= limit {
        Err(ErrorCode::Capacity)
    } else {
        Ok(())
    }
}

/// Checks the per-actor live-mailbox limit before the actor opens or joins one
/// (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::Capacity`] when `active` already reaches the limit.
pub const fn check_actor_mailboxes(active: usize) -> Result<(), ErrorCode> {
    check_actor_mailboxes_within(active, MAX_MAILBOXES_PER_ACTOR)
}

/// [`check_actor_mailboxes`] against a configured `limit` (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::Capacity`] when `active` already reaches `limit`.
pub const fn check_actor_mailboxes_within(active: usize, limit: usize) -> Result<(), ErrorCode> {
    if active >= limit {
        Err(ErrorCode::Capacity)
    } else {
        Ok(())
    }
}

/// Checks the global queued-bytes limit before queuing `additional` bytes
/// (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::QueueFull`] when the total would exceed the limit.
pub const fn check_queued_bytes(queued: usize, additional: usize) -> Result<(), ErrorCode> {
    check_queued_bytes_within(queued, additional, MAX_QUEUED_BYTES)
}

/// [`check_queued_bytes`] against a configured `limit` (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::QueueFull`] when the total would exceed `limit`.
pub const fn check_queued_bytes_within(
    queued: usize,
    additional: usize,
    limit: usize,
) -> Result<(), ErrorCode> {
    match queued.checked_add(additional) {
        Some(total) if total <= limit => Ok(()),
        _ => Err(ErrorCode::QueueFull),
    }
}

/// Checks the pending-`recv` limits before a `recv` with a nonzero wait is held
/// (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::Capacity`] when the connection or the broker already holds the limit.
pub const fn check_pending_recv(on_connection: usize, global: usize) -> Result<(), ErrorCode> {
    check_pending_recv_within(
        on_connection,
        global,
        MAX_PENDING_RECV_PER_CONNECTION,
        MAX_PENDING_RECV,
    )
}

/// [`check_pending_recv`] against configured per-connection and global limits
/// (rendezvous §6).
///
/// # Errors
///
/// [`ErrorCode::Capacity`] when the connection or the broker already holds its limit.
pub const fn check_pending_recv_within(
    on_connection: usize,
    global: usize,
    per_connection_limit: usize,
    global_limit: usize,
) -> Result<(), ErrorCode> {
    if on_connection >= per_connection_limit || global >= global_limit {
        Err(ErrorCode::Capacity)
    } else {
        Ok(())
    }
}
