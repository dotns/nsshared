//! Exact sizes for compact mailbox and found replies.

use super::{Response, encode_response};
use crate::{
    error::ErrorCode,
    message::{Found, Kind, MailboxId, MailboxMessage, MailboxView, Stage, Waiting},
};
use std::sync::LazyLock;

static SIZES: LazyLock<Result<ReplySizes, ErrorCode>> = LazyLock::new(ReplySizes::from_encoder);

pub(crate) struct ReplySizes {
    open: usize,
    admitted: usize,
    waiting: usize,
    message: usize,
    found: usize,
}

impl ReplySizes {
    pub(crate) fn get(refusal: ErrorCode) -> Result<&'static Self, ErrorCode> {
        SIZES.as_ref().map_err(|_| refusal)
    }

    fn from_encoder() -> Result<Self, ErrorCode> {
        let mailbox_size = |stage, peer| {
            encode_response(&Response::Mailbox(MailboxView {
                stage,
                waiting: Vec::new(),
                peer,
                messages: Vec::new(),
            }))
            .map(|text| text.len())
        };
        let waiting = Waiting {
            actor: [0; 32],
            intro: Vec::new(),
        };
        let message = MailboxMessage {
            seq: 1,
            data: Vec::new(),
        };
        let found = Found {
            id: MailboxId([0; 16]),
            kind: Kind::parse("a").map_err(|_| ErrorCode::InvalidMessage)?,
            expires: 1,
            intro: Vec::new(),
        };
        let found_variable = found.kind.as_str().len() + decimal_len(found.expires);
        Ok(Self {
            open: mailbox_size(Stage::Open, None)?,
            admitted: mailbox_size(Stage::Admitted, Some([0; 32]))?,
            waiting: serde_json::to_vec(&waiting)
                .map_err(|_| ErrorCode::InvalidMessage)?
                .len(),
            message: serde_json::to_vec(&message)
                .map_err(|_| ErrorCode::InvalidMessage)?
                .len()
                - decimal_len(message.seq),
            found: encode_response(&Response::Found(found))?.len() - found_variable,
        })
    }

    pub(crate) fn found(&self, kind: &Kind, expires: u64, intro_len: usize) -> usize {
        self.found + kind.as_str().len() + decimal_len(expires) + base64url_len(intro_len)
    }

    pub(crate) const fn admitted(&self) -> usize {
        self.admitted
    }

    pub(crate) fn with_waiting(&self, waiting: &[Waiting], intro_len: usize) -> usize {
        self.open
            + waiting.len() // one comma for each existing item when appending
            + waiting
                .iter()
                .map(|item| self.waiting + base64url_len(item.intro.len()))
                .sum::<usize>()
            + self.waiting
            + base64url_len(intro_len)
    }

    pub(crate) fn with_message<'a>(
        &self,
        queued: impl Iterator<Item = &'a MailboxMessage>,
        seq: u64,
        data_len: usize,
    ) -> usize {
        self.admitted
            + queued
                .map(|item| self.message(item.seq, item.data.len()) + 1)
                .sum::<usize>()
            + self.message(seq, data_len)
    }

    fn message(&self, seq: u64, data_len: usize) -> usize {
        self.message + decimal_len(seq) + base64url_len(data_len)
    }
}

fn decimal_len(value: u64) -> usize {
    value.checked_ilog10().unwrap_or(0) as usize + 1
}

// Only used for validated intro and data lengths.
fn base64url_len(bytes: usize) -> usize {
    (bytes * 4).div_ceil(3)
}
