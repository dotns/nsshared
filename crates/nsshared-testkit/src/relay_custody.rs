//! Independent custody-control mock transcripts; no persistent authority is simulated.
//!
//! Seeds 1, 2, 3 and 4 (each repeated 32 times) sign the root, NSD, derived record
//! and participant identities. Time is 100 seconds; the exclusive binding minimum
//! is 600,000 milliseconds. The fresh-nonce retry has identical logical bytes and
//! the original receipt. Consumers can withhold a response to simulate lost COMMIT,
//! then serve the retry transcript without inventing a second acquisition.

use crate::vectors::{Vector, parse};

/// Complete independently generated positive and negative codec/mock transcripts.
#[must_use]
pub fn vectors() -> Vec<Vector> {
    parse(include_str!("../tests/vectors/relay-custody.vec"))
}

/// Golden signed acquisition, immutable receipt and fresh-nonce replay transcript.
#[must_use]
pub fn committed() -> Vector {
    vectors().remove(0)
}
