//! Signed opaque control carriers; service-control message bytes stay unchanged.

use crate::{
    account::control::bootstrap::BootstrapError, account::control::bootstrap::ControlBoundary,
    account::control::bootstrap::EnvelopePins, account::control::bootstrap::MAX_CONTROL_BODY,
    account::control::bootstrap::validate_control_input, account::domains::ACCOUNT_REQUEST_DOMAIN,
    account::domains::ACCOUNT_RESPONSE_DOMAIN, account::limits::MAX_TEXT_BYTES,
    account::signing::SignatureFailure, account::signing::signing_input, account::signing::verify,
};
use nsshared_codec::{cbor::CborReader, cbor::CborWriter};
use nsshared_identity::keys::IdentityKey;

/// Inclusive absolute timestamp skew in seconds.
pub const CONTROL_CLOCK_SKEW_SECONDS: u64 = 60;
/// Inclusive nonce observation retention in seconds.
pub const CONTROL_REPLAY_WINDOW_SECONDS: u64 = 120;

/// Signed request or response direction, with distinct signature domains.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum EnvelopeDirection {
    /// Request from an authorized caller.
    Request = 0,
    /// Response from the control authority.
    Response = 1,
}

impl EnvelopeDirection {
    fn domain(self) -> &'static [u8] {
        match self {
            Self::Request => ACCOUNT_REQUEST_DOMAIN,
            Self::Response => ACCOUNT_RESPONSE_DOMAIN,
        }
    }
}

/// Authentication expectations and replay facts supplied by the consumer.
#[derive(Debug)]
pub struct EnvelopeExpectation<'a> {
    /// Effective pins for the expected issuer, established from authenticated trust.
    pub pins: &'a EnvelopePins,
    /// Expected request/response signature domain.
    pub direction: EnvelopeDirection,
    /// Expected identity when the carrier names a recipient.
    pub recipient: IdentityKey,
    /// Exact expected nonempty operation identifier.
    pub kind: &'a str,
    /// Current Unix seconds; no clock is read internally.
    pub now_seconds: u64,
    /// Retained acceptance time for this exact signer/direction/nonce, if any.
    pub previous_acceptance_seconds: Option<u64>,
}

/// Canonical authenticated carrier; its payload is opaque, including M6 bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapEnvelope {
    /// Signed direction selecting the signature domain.
    pub direction: EnvelopeDirection,
    /// Issuer's Ed25519 identity, always checked against effective pins.
    pub signer: IdentityKey,
    /// Optional recipient; bootstrap responses may omit it.
    pub recipient: Option<IdentityKey>,
    /// Nonempty operation identifier of at most 256 UTF-8 bytes.
    pub kind: String,
    /// Signed Unix timestamp in seconds.
    pub unix_seconds: u64,
    /// Caller-generated nonce whose replay observations remain external.
    pub nonce: [u8; 16],
    /// Exact opaque payload; no parallel service-control message is defined.
    pub payload: Vec<u8>,
    /// Ed25519 signature of the domain and canonical content bytes.
    pub signature: [u8; 64],
}

/// Evidence that this exact envelope passed verification with the supplied expectations.
///
/// The witness borrows the envelope, so its signed fields remain immutable while
/// it is used. Its trust is established by the pins supplied at verification.
/// Callers still authorize the operation and maintain replay observations.
///
/// A witness can still be used to decode requests outside the inclusive
/// 60-second clock-skew window. At each dispatch freshness checkpoint, callers
/// must call [`Self::check_freshness`] with a fresh time sample and propagate
/// [`BootstrapError::Clock`] as a refusal.
///
/// ```compile_fail
/// use nsshared_control::account::control::{BootstrapEnvelope, VerifiedEnvelope};
///
/// fn forge(envelope: &BootstrapEnvelope) -> VerifiedEnvelope<'_> {
///     VerifiedEnvelope(envelope)
/// }
/// ```
///
/// ```compile_fail
/// use nsshared_control::account::control::{BootstrapEnvelope, EnvelopeExpectation};
///
/// fn change(mut envelope: BootstrapEnvelope, expected: &EnvelopeExpectation<'_>) {
///     let witness = envelope.verify_with_witness(expected).unwrap();
///     envelope.nonce = [0; 16];
///     assert_eq!(witness.envelope().nonce, envelope.nonce);
/// }
/// ```
pub struct VerifiedEnvelope<'a>(&'a BootstrapEnvelope);

impl<'a> VerifiedEnvelope<'a> {
    /// Returns the exact authenticated envelope.
    #[must_use]
    pub const fn envelope(&self) -> &'a BootstrapEnvelope {
        self.0
    }

    /// Rechecks the signed timestamp with a fresh caller-supplied Unix clock.
    /// # Errors
    /// Refuses skew beyond the inclusive control clock window.
    pub fn check_freshness(&self, now_seconds: u64) -> Result<(), BootstrapError> {
        self.0.check_freshness(now_seconds)
    }
}

impl BootstrapEnvelope {
    fn content(&self) -> Result<Vec<u8>, BootstrapError> {
        if self.kind.is_empty() || self.kind.len() > MAX_TEXT_BYTES {
            return Err(BootstrapError::Kind);
        }
        validate_control_input(ControlBoundary::CallBody, &self.payload)?;
        let mut out = CborWriter::default();
        out.array(8)
            .uint(1)
            .uint(self.direction as u64)
            .bytes(self.signer.as_bytes());
        if let Some(recipient) = self.recipient {
            out.bytes(recipient.as_bytes());
        } else {
            out.null();
        }
        out.text(&self.kind)
            .uint(self.unix_seconds)
            .bytes(&self.nonce)
            .bytes(&self.payload);
        Ok(out.into_bytes())
    }

    /// Returns the existing direction domain followed by canonical content bytes.
    ///
    /// # Errors
    /// Rejects invalid kind or oversized opaque payload.
    pub fn signing_input(&self) -> Result<Vec<u8>, BootstrapError> {
        Ok(signing_input(self.direction.domain(), &self.content()?))
    }

    /// Encodes the canonical signed carrier without changing opaque payload bytes.
    ///
    /// # Errors
    /// Rejects invalid kind or a carrier exceeding the call-body limit.
    pub fn canonical(&self) -> Result<Vec<u8>, BootstrapError> {
        let content = self.content()?;
        let mut out = CborWriter::default();
        out.array(2).bytes(&content).bytes(&self.signature);
        let bytes = out.into_bytes();
        validate_control_input(ControlBoundary::CallBody, &bytes)?;
        Ok(bytes)
    }

    /// Decodes canonical carrier/content bytes; authentication requires [`Self::verify`].
    ///
    /// # Errors
    /// Rejects unsupported/missing versions, invalid identities, bounds and encodings.
    pub fn decode(bytes: &[u8]) -> Result<Self, BootstrapError> {
        let mut carrier = CborReader::new(bytes, MAX_CONTROL_BODY)?;
        carrier.array(2)?;
        let content = carrier.bytes_up_to(MAX_CONTROL_BODY)?;
        let signature = carrier.fixed_bytes()?;
        carrier.finish()?;
        let mut input = CborReader::new(content, MAX_CONTROL_BODY)?;
        input.array(8)?;
        if input.take_null() || input.uint()? != 1 {
            return Err(BootstrapError::Version);
        }
        let direction = match input.uint()? {
            0 => EnvelopeDirection::Request,
            1 => EnvelopeDirection::Response,
            _ => return Err(BootstrapError::Direction),
        };
        let signer =
            IdentityKey::from_bytes(&input.fixed_bytes()?).map_err(|_| BootstrapError::Signer)?;
        let recipient = if input.take_null() {
            None
        } else {
            Some(
                IdentityKey::from_bytes(&input.fixed_bytes()?)
                    .map_err(|_| BootstrapError::Recipient)?,
            )
        };
        let kind = input.text_up_to(MAX_TEXT_BYTES)?.to_owned();
        let unix_seconds = input.uint()?;
        let nonce = input.fixed_bytes()?;
        let payload = input.bytes_up_to(MAX_CONTROL_BODY)?.to_vec();
        input.finish()?;
        let value = Self {
            direction,
            signer,
            recipient,
            kind,
            unix_seconds,
            nonce,
            payload,
            signature,
        };
        value.content()?;
        Ok(value)
    }

    /// Verifies every signature and supplied trust, scope, time and replay expectation.
    ///
    /// The caller authenticates discovery, retains nonce observations for at least
    /// the replay window, and atomically records successful acceptance externally.
    ///
    /// # Errors
    /// Refuses invalid content, domain, pin, recipient, kind, skew, replay or signature.
    pub fn verify(&self, expected: &EnvelopeExpectation<'_>) -> Result<(), BootstrapError> {
        self.verify_with_witness(expected).map(|_| ())
    }

    /// Verifies the supplied expectations and returns a witness for this envelope.
    ///
    /// The witness borrows this envelope independently of the expectation's
    /// lifetime. Recheck freshness after delays with [`VerifiedEnvelope::check_freshness`].
    /// # Errors
    /// Refuses the same input as [`Self::verify`].
    pub fn verify_with_witness(
        &self,
        expected: &EnvelopeExpectation<'_>,
    ) -> Result<VerifiedEnvelope<'_>, BootstrapError> {
        self.canonical()?;
        if self.direction != expected.direction {
            return Err(BootstrapError::Direction);
        }
        if !expected.pins.trusts(self.signer) {
            return Err(BootstrapError::Signer);
        }
        if self
            .recipient
            .is_some_and(|recipient| recipient != expected.recipient)
        {
            return Err(BootstrapError::Recipient);
        }
        if self.kind != expected.kind {
            return Err(BootstrapError::Kind);
        }
        self.check_freshness(expected.now_seconds)?;
        #[cfg(test)]
        tests::OUTER_VERIFY_CALLS.with(|calls| calls.set(calls.get() + 1));
        verify(
            self.signer,
            self.direction.domain(),
            &self.content()?,
            &self.signature,
        )
        .map_err(|failure| match failure {
            SignatureFailure::Key => BootstrapError::Signer,
            SignatureFailure::Signature => BootstrapError::Signature,
        })?;
        if expected.previous_acceptance_seconds.is_some_and(|seen| {
            expected.now_seconds.saturating_sub(seen) <= CONTROL_REPLAY_WINDOW_SECONDS
        }) {
            return Err(BootstrapError::Replay);
        }
        Ok(VerifiedEnvelope(self))
    }

    fn check_freshness(&self, now_seconds: u64) -> Result<(), BootstrapError> {
        if self.unix_seconds.abs_diff(now_seconds) > CONTROL_CLOCK_SKEW_SECONDS {
            return Err(BootstrapError::Clock);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::{
        control::{CONFIG_SNAPSHOT, PendingRequest, SERVICE_CONTROL},
        publication::PublicationSnapshotRequest,
    };
    use std::cell::Cell;

    thread_local! {
        pub(super) static OUTER_VERIFY_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    #[test]
    fn ordinary_service_request_checks_one_outer_signature()
    -> Result<(), Box<dyn std::error::Error>> {
        let vectors = nsshared_testkit::vectors!("account/control/service-control");
        let vector = vectors
            .iter()
            .find(|vector| vector.name() == "lease-bound-request-lease.acquire-valid")
            .ok_or("missing Service request fixture")?;
        let envelope = BootstrapEnvelope::decode(&vector.hex("bytes"))?;
        let pins = EnvelopePins::intersect(&[vector.get("node_pin").into()], &[])?;
        let expected = EnvelopeExpectation {
            pins: &pins,
            direction: EnvelopeDirection::Request,
            recipient: IdentityKey::from_bytes(&vector.hex_array("authority"))?,
            kind: SERVICE_CONTROL,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        OUTER_VERIFY_CALLS.set(0);
        let pending = PendingRequest::from_envelope(&envelope, &expected)?;
        assert_eq!(OUTER_VERIFY_CALLS.get(), 1);

        OUTER_VERIFY_CALLS.set(0);
        let verified = envelope.verify_with_witness(&expected)?;
        assert!(std::ptr::eq(verified.envelope(), &envelope));
        assert_eq!(PendingRequest::from_verified_envelope(&verified)?, pending);
        assert_eq!(OUTER_VERIFY_CALLS.get(), 1);
        Ok(())
    }

    #[test]
    fn publication_snapshot_request_checks_one_outer_signature()
    -> Result<(), Box<dyn std::error::Error>> {
        let vectors = nsshared_testkit::vectors!("account/publication/snapshot-request");
        let vector = vectors
            .iter()
            .find(|vector| vector.name() == "signed-request")
            .ok_or("missing Publication Snapshot request fixture")?;
        let envelope = BootstrapEnvelope::decode(&vector.hex("bytes"))?;
        let pins = EnvelopePins::intersect(&[vector.get("pin").into()], &[])?;
        let expected = EnvelopeExpectation {
            pins: &pins,
            direction: EnvelopeDirection::Request,
            recipient: IdentityKey::from_bytes(&vector.hex_array("issuer"))?,
            kind: CONFIG_SNAPSHOT,
            now_seconds: 100,
            previous_acceptance_seconds: None,
        };
        OUTER_VERIFY_CALLS.set(0);
        let verified = envelope.verify_with_witness(&expected)?;
        verified.check_freshness(40)?;
        verified.check_freshness(160)?;
        for now in [39, 161] {
            assert!(matches!(
                verified.check_freshness(now),
                Err(BootstrapError::Clock)
            ));
        }
        let request = PublicationSnapshotRequest::from_verified_envelope(&verified)?;
        assert_eq!(request.correlation, envelope.nonce);
        assert_eq!(OUTER_VERIFY_CALLS.get(), 1);
        Ok(())
    }
}
