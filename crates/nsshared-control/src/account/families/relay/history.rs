//! Participant history discovery on an authenticated session.

use super::{
    Frame, FrameKind, MAX_FRAME_BODY, ParticipantRosterScope, RosterVersion, SessionError,
    SignedRoster,
};
use crate::account::{AccountError, MAX_IDENTITIES, domains::ROSTER_DOMAIN, signing::verify};
use nsshared_identity::keys::IdentityKey;

/// Largest number of issued epochs representable in one page.
pub const MAX_HISTORY_ITEMS: usize = MAX_IDENTITIES;

pub(super) const OPEN_BODY: usize = 97;
pub(super) const CONTINUATION_BODY: usize = OPEN_BODY + 32;
pub(super) const MIN_PAGE_BODY: usize = CONTINUATION_BODY + 3;
const VERSION: u8 = 1;
const COMPLETE: u8 = 1;
const ORIGIN: u8 = 2;
const ORIGIN_BYTES: usize = 96;
const ITEM_HEADER: usize = 44;

/// The issuer, recipient key and current authorized owner generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistorySession {
    /// Issuer and recipient key.
    pub scope: ParticipantRosterScope,
    /// Current authenticated generation G.
    pub generation: u64,
}

/// History snapshot selected by the authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistorySnapshot {
    /// Stable participant ID P, as 16 opaque bytes.
    pub participant: [u8; 16],
    /// Upper inclusive attribution epoch H.
    pub head_epoch: RosterVersion,
    /// Publication version V at the snapshot head.
    pub publication: RosterVersion,
}

/// An initial open or continuation of a bounded history sweep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryRequest {
    /// Nonzero nonce for this pending exchange.
    pub nonce: [u8; 16],
    /// Authenticated issuer, recipient and generation.
    pub session: HistorySession,
    /// Exclusive numeric epoch cursor. Zero for an initial open.
    pub cursor: RosterVersion,
    /// Supplied by the authority on open, then echoed in each continuation.
    pub snapshot: Option<HistorySnapshot>,
}

/// One originally issued custody and its exact committed signed projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryItem {
    /// Original attribution epoch e.
    pub epoch: RosterVersion,
    /// Original owner generation g.
    pub generation: u64,
    /// Committed projection issue time in Unix milliseconds.
    pub issued_at_unix_ms: u64,
    /// Original custody validity start, inclusive, in Unix milliseconds.
    pub valid_from_unix_ms: u64,
    /// Original custody validity end, exclusive, in Unix milliseconds.
    pub valid_until_unix_ms: u64,
    /// Original signed carrier bytes, preserved exactly.
    pub projection: Vec<u8>,
}

/// Authority assertion of zero prior roster deliveries at first secret consumption.
/// This fact can be sent on a subsequent page or connection in unchanged custody.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HistoryOrigin {
    /// Enrollment issuer, key and generation. The generation must be one.
    pub session: HistorySession,
    /// Stable participant enrolled by this consumption.
    pub participant: [u8; 16],
    /// Positive Unix milliseconds identifying the recorded first consumption.
    pub enrolled_at_unix_ms: u64,
}

/// One bounded response to a pending history request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HistoryPage {
    /// Exact nonce from the request.
    pub nonce: [u8; 16],
    /// Exact issuer, recipient key and generation from the request.
    pub session: HistorySession,
    /// Exact exclusive cursor from the request.
    pub cursor: RosterVersion,
    /// Stable participant and snapshot head established on open.
    pub snapshot: HistorySnapshot,
    /// The sweep has no further retained issued entries through the head.
    pub complete: bool,
    /// Optional zero-origin assertion, authenticated by the TLS session.
    pub origin: Option<HistoryOrigin>,
    /// Explicit issued entries in strictly increasing numeric epoch order.
    pub items: Vec<HistoryItem>,
}

impl HistorySession {
    fn validate(self, nonce: [u8; 16]) -> Result<(), SessionError> {
        require(self.generation > 0 && nonce != [0; 16])
    }
}

impl HistorySnapshot {
    fn validate(self, cursor: RosterVersion) -> Result<(), SessionError> {
        require(self.participant != [0; 16] && cursor < self.head_epoch && self.publication.0 > 0)
    }
}

impl HistoryRequest {
    fn validate(self) -> Result<(), SessionError> {
        self.session.validate(self.nonce)?;
        match self.snapshot {
            None => require(self.cursor.0 == 0),
            Some(snapshot) => {
                require(self.cursor.0 > 0)?;
                snapshot.validate(self.cursor)
            }
        }
    }

    /// Check scope against authority supplied independently by the live TLS session.
    ///
    /// # Errors
    /// Refuses invalid request fields or a mismatched scope, generation or participant.
    pub fn validate_for(
        &self,
        session: HistorySession,
        participant: [u8; 16],
    ) -> Result<(), SessionError> {
        self.validate()?;
        if participant == [0; 16]
            || self.session != session
            || self
                .snapshot
                .is_some_and(|snapshot| snapshot.participant != participant)
        {
            return Err(SessionError::Correlation);
        }
        Ok(())
    }

    /// Encode the exact request transport frame.
    ///
    /// # Errors
    /// Refuses invalid request fields.
    pub fn frame(&self) -> Result<Frame, SessionError> {
        let mut body = Vec::with_capacity(CONTINUATION_BODY);
        write_prefix(&mut body, self.session, self.nonce, self.cursor);
        if let Some(snapshot) = self.snapshot {
            write_snapshot(&mut body, snapshot);
        }
        Frame::new(FrameKind::HistoryRequest, body)
    }

    /// Read a typed request from an existing transport frame.
    ///
    /// # Errors
    /// Refuses a different operation or invalid request fields.
    pub fn from_frame(frame: &Frame) -> Result<Self, SessionError> {
        require(frame.kind() == FrameKind::HistoryRequest)?;
        read_request(frame.body())
    }
}

impl HistoryOrigin {
    /// Match the assertion to the independently supplied custody and enrolled instance.
    /// The caller obtains the assertion on verified TLS and verifies its durable anchor
    /// predates this consumption and its capture journal has remained intact.
    ///
    /// # Errors
    /// Refuses invalid origin fields and mismatched issuer, key, participant, generation
    /// or first consumption instance.
    pub fn validate_for(
        &self,
        session: HistorySession,
        participant: [u8; 16],
        enrolled_at_unix_ms: u64,
    ) -> Result<(), SessionError> {
        self.validate_binding(session, participant)?;
        if self.enrolled_at_unix_ms != enrolled_at_unix_ms {
            return Err(SessionError::Correlation);
        }
        Ok(())
    }

    fn validate_binding(
        &self,
        session: HistorySession,
        participant: [u8; 16],
    ) -> Result<(), SessionError> {
        require(
            self.session.generation == 1
                && self.participant != [0; 16]
                && self.enrolled_at_unix_ms > 0,
        )?;
        if self.session != session || self.participant != participant {
            return Err(SessionError::Correlation);
        }
        Ok(())
    }
}

impl HistoryItem {
    fn validate(
        &self,
        session: HistorySession,
        previous: RosterVersion,
        head_epoch: RosterVersion,
        projection_len: usize,
    ) -> Result<(), SessionError> {
        require(
            previous < self.epoch
                && self.epoch <= head_epoch
                && self.generation > 0
                && self.generation <= session.generation
                && self.valid_from_unix_ms <= self.issued_at_unix_ms
                && self.issued_at_unix_ms < self.valid_until_unix_ms
                && projection_len > 0,
        )
    }
}

impl HistoryPage {
    fn validate_header(&self) -> Result<(), SessionError> {
        self.session.validate(self.nonce)?;
        self.snapshot.validate(self.cursor)?;
        if let Some(origin) = self.origin {
            origin.validate_binding(self.session, self.snapshot.participant)?;
        }
        Ok(())
    }

    fn validate_end(&self, last: RosterVersion) -> Result<(), SessionError> {
        require(self.complete || (last > self.cursor && last < self.snapshot.head_epoch))
    }

    fn body_len(&self) -> Result<usize, SessionError> {
        require(self.items.len() <= MAX_HISTORY_ITEMS)?;
        let header_len = MIN_PAGE_BODY + self.origin.map_or(0, |_| ORIGIN_BYTES);
        self.items.iter().try_fold(header_len, |len, item| {
            len.checked_add(ITEM_HEADER)
                .and_then(|len| len.checked_add(item.projection.len()))
                .filter(|len| *len <= MAX_FRAME_BODY)
                .ok_or(SessionError::Frame)
        })
    }

    /// Correlate a page with a pending request on verified TLS. Supply the pinned
    /// participant even for a fresh open if it was previously bound.
    ///
    /// # Errors
    /// Refuses invalid fields or mismatched nonce, session, cursor, snapshot or participant.
    pub fn validate_for(
        &self,
        request: &HistoryRequest,
        pinned_participant: Option<[u8; 16]>,
    ) -> Result<(), SessionError> {
        request.validate_for(self.session, self.snapshot.participant)?;
        self.validate_header()?;
        if self.nonce != request.nonce
            || self.cursor != request.cursor
            || request
                .snapshot
                .is_some_and(|snapshot| self.snapshot != snapshot)
            || pinned_participant
                .is_some_and(|participant| self.snapshot.participant != participant)
        {
            return Err(SessionError::Correlation);
        }
        self.validate_items()
    }

    /// Resume an incomplete validated page from its last explicit epoch.
    #[must_use]
    pub fn next_cursor(&self) -> Option<RosterVersion> {
        if self.complete {
            None
        } else {
            self.items.last().map(|item| item.epoch)
        }
    }

    /// Verify replayed projections after correlating the page on verified TLS.
    /// Checks the original issuance window, signed scope, epoch, issue time,
    /// snapshot publication bound and roster signature. There is no current clock,
    /// live admission value, or update to publication or attribution floors.
    ///
    /// # Errors
    /// Refuses invalid page fields, invalid signed roster bytes, inconsistent issuance
    /// or an invalid signature.
    pub fn verify_projections(&self) -> Result<(), SessionError> {
        self.validate_header()?;
        self.validate_items()?;
        for item in &self.items {
            let signed = SignedRoster::decode(&item.projection)?;
            let roster = &signed.content;
            if roster.issuer != self.session.scope.issuer
                || roster.recipient != self.session.scope.recipient
                || roster.attribution_epoch != item.epoch
                || roster.issued_at_unix_ms != item.issued_at_unix_ms
                || roster.version > self.snapshot.publication
            {
                return Err(AccountError::Authority.into());
            }
            verify(
                roster.issuer,
                ROSTER_DOMAIN,
                &roster.canonical()?,
                &signed.signature,
            )
            .map_err(|_| AccountError::Signature)?;
        }
        Ok(())
    }

    fn validate_items(&self) -> Result<(), SessionError> {
        self.body_len()?;
        let mut previous = self.cursor;
        for item in &self.items {
            item.validate(
                self.session,
                previous,
                self.snapshot.head_epoch,
                item.projection.len(),
            )?;
            previous = item.epoch;
        }
        self.validate_end(previous)
    }

    /// Encode a bounded page with the original projection bytes.
    ///
    /// # Errors
    /// Refuses invalid fields and bounds. Signature verification is separate.
    pub fn frame(&self) -> Result<Frame, SessionError> {
        let mut body = Vec::with_capacity(self.body_len()?);
        write_prefix(&mut body, self.session, self.nonce, self.cursor);
        write_snapshot(&mut body, self.snapshot);
        body.push(
            (u8::from(self.complete) * COMPLETE) | (u8::from(self.origin.is_some()) * ORIGIN),
        );
        if let Some(origin) = self.origin {
            write_scope(&mut body, origin.session.scope);
            body.extend_from_slice(&origin.participant);
            body.extend_from_slice(&origin.session.generation.to_be_bytes());
            body.extend_from_slice(&origin.enrolled_at_unix_ms.to_be_bytes());
        }
        let count = u16::try_from(self.items.len()).map_err(|_| SessionError::Frame)?;
        body.extend_from_slice(&count.to_be_bytes());
        for item in &self.items {
            for field in [
                item.epoch.0,
                item.generation,
                item.issued_at_unix_ms,
                item.valid_from_unix_ms,
                item.valid_until_unix_ms,
            ] {
                body.extend_from_slice(&field.to_be_bytes());
            }
            let length = u32::try_from(item.projection.len()).map_err(|_| SessionError::Frame)?;
            body.extend_from_slice(&length.to_be_bytes());
            body.extend_from_slice(&item.projection);
        }
        Frame::new(FrameKind::HistoryPage, body)
    }

    /// Read a typed page from an existing transport frame.
    ///
    /// # Errors
    /// Refuses other operations or invalid page fields. Verify replayed signatures separately.
    pub fn from_frame(frame: &Frame) -> Result<Self, SessionError> {
        require(frame.kind() == FrameKind::HistoryPage)?;
        read_page(frame.body(), true)
    }
}

fn require(valid: bool) -> Result<(), SessionError> {
    if valid {
        Ok(())
    } else {
        Err(SessionError::Frame)
    }
}

fn write_scope(body: &mut Vec<u8>, scope: ParticipantRosterScope) {
    body.extend_from_slice(scope.issuer.as_bytes());
    body.extend_from_slice(scope.recipient.as_bytes());
}

fn write_prefix(
    body: &mut Vec<u8>,
    session: HistorySession,
    nonce: [u8; 16],
    cursor: RosterVersion,
) {
    write_scope(body, session.scope);
    body.extend_from_slice(&nonce);
    body.push(VERSION);
    body.extend_from_slice(&session.generation.to_be_bytes());
    body.extend_from_slice(&cursor.0.to_be_bytes());
}

fn write_snapshot(body: &mut Vec<u8>, snapshot: HistorySnapshot) {
    body.extend_from_slice(&snapshot.participant);
    body.extend_from_slice(&snapshot.head_epoch.0.to_be_bytes());
    body.extend_from_slice(&snapshot.publication.0.to_be_bytes());
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], SessionError> {
        let (part, rest) = self.0.split_at_checked(len).ok_or(SessionError::Frame)?;
        self.0 = rest;
        Ok(part)
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], SessionError> {
        self.take(N)?.try_into().map_err(|_| SessionError::Frame)
    }

    fn u64(&mut self) -> Result<u64, SessionError> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    fn scope(&mut self) -> Result<ParticipantRosterScope, SessionError> {
        Ok(ParticipantRosterScope {
            issuer: IdentityKey::try_from(self.take(32)?).map_err(|_| SessionError::Frame)?,
            recipient: IdentityKey::try_from(self.take(32)?).map_err(|_| SessionError::Frame)?,
        })
    }

    fn prefix(&mut self) -> Result<HistoryRequest, SessionError> {
        let scope = self.scope()?;
        let nonce = self.fixed()?;
        if self.fixed()? != [VERSION] {
            return Err(SessionError::Version);
        }
        Ok(HistoryRequest {
            nonce,
            session: HistorySession {
                scope,
                generation: self.u64()?,
            },
            cursor: RosterVersion(self.u64()?),
            snapshot: None,
        })
    }

    fn snapshot(&mut self) -> Result<HistorySnapshot, SessionError> {
        Ok(HistorySnapshot {
            participant: self.fixed()?,
            head_epoch: RosterVersion(self.u64()?),
            publication: RosterVersion(self.u64()?),
        })
    }

    fn origin(&mut self) -> Result<HistoryOrigin, SessionError> {
        let scope = self.scope()?;
        let participant = self.fixed()?;
        Ok(HistoryOrigin {
            session: HistorySession {
                scope,
                generation: self.u64()?,
            },
            participant,
            enrolled_at_unix_ms: self.u64()?,
        })
    }
}

fn read_request(body: &[u8]) -> Result<HistoryRequest, SessionError> {
    let mut reader = Reader(body);
    let mut request = reader.prefix()?;
    if !reader.0.is_empty() {
        request.snapshot = Some(reader.snapshot()?);
    }
    require(reader.0.is_empty())?;
    request.validate()?;
    Ok(request)
}

fn read_page(body: &[u8], collect: bool) -> Result<HistoryPage, SessionError> {
    let mut reader = Reader(body);
    let prefix = reader.prefix()?;
    let snapshot = reader.snapshot()?;
    let [flags] = reader.fixed()?;
    require(flags & !(COMPLETE | ORIGIN) == 0)?;
    let origin = (flags & ORIGIN != 0).then(|| reader.origin()).transpose()?;
    let count = usize::from(u16::from_be_bytes(reader.fixed()?));
    require(count <= MAX_HISTORY_ITEMS && count <= reader.0.len() / (ITEM_HEADER + 1))?;
    let mut page = HistoryPage {
        nonce: prefix.nonce,
        session: prefix.session,
        cursor: prefix.cursor,
        snapshot,
        complete: flags & COMPLETE != 0,
        origin,
        items: Vec::new(),
    };
    page.validate_header()?;
    let mut previous = page.cursor;
    for _ in 0..count {
        let mut item = HistoryItem {
            epoch: RosterVersion(reader.u64()?),
            generation: reader.u64()?,
            issued_at_unix_ms: reader.u64()?,
            valid_from_unix_ms: reader.u64()?,
            valid_until_unix_ms: reader.u64()?,
            projection: Vec::new(),
        };
        let projection_len = usize::try_from(u32::from_be_bytes(reader.fixed()?))
            .map_err(|_| SessionError::Frame)?;
        let projection = reader.take(projection_len)?;
        item.validate(
            page.session,
            previous,
            page.snapshot.head_epoch,
            projection_len,
        )?;
        previous = item.epoch;
        if collect {
            item.projection = projection.to_vec();
            page.items.push(item);
        }
    }
    require(reader.0.is_empty())?;
    page.validate_end(previous)?;
    Ok(page)
}

pub(super) fn validate_body(kind: FrameKind, body: &[u8]) -> Result<(), SessionError> {
    match kind {
        FrameKind::HistoryRequest => read_request(body).map(|_| ()),
        FrameKind::HistoryPage => read_page(body, false).map(|_| ()),
        _ => Err(SessionError::Frame),
    }
}
