//! Opted-in signed stream hints that repeat the existing `config.snapshot` poll.
//!
//! A refresh names no collection, version or application evidence. It only asks
//! the subscriber to make another signed snapshot poll for one admitted scope of
//! its current subscription attempt.

use crate::{
    account::AccountError, account::codec::realm, account::codec::require, account::codec::token,
    account::control::BootstrapEnvelope, account::control::BootstrapError,
    account::control::CONFIG_SNAPSHOT_REFRESH, account::control::CONFIG_SNAPSHOT_REFRESH_EVENT,
    account::control::EnvelopeDirection, account::control::EnvelopeExpectation,
    account::limits::MAX_TEXT_BYTES, account::publication::source_binding::SignedSourceBinding,
    account::publication::source_binding::SourceError,
    account::publication::subscription::PublicationSubscriptionRequest,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nsshared_codec::{cbor::CborReader, cbor::CborWriter};
use nsshared_identity::keys::IdentityKey;
use nsshared_identity::realm::RealmId;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

/// Subscription capability opting into `config-snapshot-refresh.v1` events.
pub const SNAPSHOT_REFRESH_CAPABILITY: &str = "snapshot_refresh_v1";
/// Producer declaration, carried in the signed `info.get` capability list, that
/// a refresh follows every committed change a `config.snapshot` poll would
/// return for a `SNAPSHOT_REFRESH_CAPABILITY` subscription.
pub const SNAPSHOT_REFRESH_ON_CHANGE_CAPABILITY: &str = "snapshot_refresh_on_change_v1";
/// Inclusive canonical refresh payload ceiling, excluding the signed carrier.
pub const MAX_SNAPSHOT_REFRESH_BYTES: usize = 512;
/// Inclusive ceiling of one event's Base64 data, the encoded signed carrier.
pub const MAX_SNAPSHOT_REFRESH_EVENT_BYTES: usize = 1024;

/// Typed refusal; no refusal changes accepted publications or source custody.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum SnapshotRefreshError {
    /// Invalid canonical payload or fields.
    #[error(transparent)]
    Contract(#[from] AccountError),
    /// Invalid or unauthenticated signed carrier.
    #[error(transparent)]
    Envelope(#[from] BootstrapError),
    /// Invalid current source binding.
    #[error(transparent)]
    Source(#[from] SourceError),
    /// Wrong event name, oversized or noncanonical Base64 data.
    #[error("snapshot refresh event encoding mismatch")]
    Encoding,
    /// Carrier signer differs from the subscription issuer.
    #[error("snapshot refresh signer mismatch")]
    Signer,
    /// Carrier recipient differs from the subscriber.
    #[error("snapshot refresh recipient mismatch")]
    Recipient,
    /// Boot nonce or attempt differs from the active subscription.
    #[error("snapshot refresh attempt mismatch")]
    Attempt,
    /// Realm and scope are not one requested scope of this issuer.
    #[error("snapshot refresh scope mismatch")]
    Scope,
    /// Digest differs from the single current source binding of the scope.
    #[error("snapshot refresh source binding mismatch")]
    Binding,
    /// Sequence does not exceed the last accepted one; a consumer may drop it.
    #[error("snapshot refresh sequence is not newer")]
    Stale,
}
crate::account::contract_error!(SnapshotRefreshError);

/// Version-1 payload `[1, boot_nonce, attempt_counter, served_realm, scope,
/// source_binding_digest, sequence]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotRefresh {
    /// Active subscription boot identity.
    pub boot_nonce: [u8; 16],
    /// Active subscription attempt.
    pub attempt_counter: u32,
    /// Exact admitted served realm.
    pub served_realm: RealmId,
    /// Exact admitted authority scope.
    pub scope: String,
    /// SHA-256 of the canonical current signed source binding of the scope.
    pub source_binding_digest: [u8; 32],
    /// Positive per-connection sequence, increasing for each sent hint.
    pub sequence: u64,
}

impl SnapshotRefresh {
    /// SHA-256 over the exact canonical [`SignedSourceBinding`] bytes.
    /// # Errors
    /// Refuses invalid binding fields.
    pub fn source_binding_digest(
        binding: &SignedSourceBinding,
    ) -> Result<[u8; 32], SnapshotRefreshError> {
        Ok(Sha256::digest(binding.canonical()?).into())
    }

    fn validate(&self) -> Result<(), AccountError> {
        require(self.boot_nonce != [0; 16] && self.attempt_counter > 0 && self.sequence > 0)?;
        token(&self.scope)
    }

    /// Encodes the exact payload without normalizing fields.
    /// # Errors
    /// Refuses zero nonce, attempt or sequence, invalid scope and oversized output.
    pub fn canonical(&self) -> Result<Vec<u8>, SnapshotRefreshError> {
        self.validate()?;
        let mut out = CborWriter::default();
        out.array(7)
            .uint(1)
            .bytes(&self.boot_nonce)
            .uint(u64::from(self.attempt_counter))
            .text(&self.served_realm.to_string())
            .text(&self.scope)
            .bytes(&self.source_binding_digest)
            .uint(self.sequence);
        let bytes = out.into_bytes();
        require(bytes.len() <= MAX_SNAPSHOT_REFRESH_BYTES)?;
        Ok(bytes)
    }

    /// Decodes bounded canonical CBOR; decoding confers no authority.
    /// # Errors
    /// Refuses unsupported versions, unknown fields, malformed and invalid input.
    pub fn decode(bytes: &[u8]) -> Result<Self, SnapshotRefreshError> {
        let mut input = CborReader::new(bytes, MAX_SNAPSHOT_REFRESH_BYTES)?;
        input.array(7)?;
        require(input.uint()? == 1)?;
        let value = Self {
            boot_nonce: input.fixed_bytes()?,
            attempt_counter: u32::try_from(input.uint()?).map_err(|_| AccountError::Field)?,
            served_realm: realm(&mut input)?,
            scope: input.text_up_to(MAX_TEXT_BYTES)?.to_owned(),
            source_binding_digest: input.fixed_bytes()?,
            sequence: input.uint()?,
        };
        input.finish()?;
        value.validate()?;
        Ok(value)
    }

    /// Frames one signed refresh carrier as canonical URL-safe unpadded Base64
    /// event data. The producer signs the carrier and authorizes the recipient.
    /// # Errors
    /// Refuses another operation or direction, a missing recipient, an invalid
    /// payload or carrier and data above [`MAX_SNAPSHOT_REFRESH_EVENT_BYTES`].
    pub fn event_data(envelope: &BootstrapEnvelope) -> Result<String, SnapshotRefreshError> {
        if envelope.direction != EnvelopeDirection::Response
            || envelope.kind != CONFIG_SNAPSHOT_REFRESH
        {
            return Err(BootstrapError::Kind.into());
        }
        if envelope.recipient.is_none() {
            return Err(SnapshotRefreshError::Recipient);
        }
        require(envelope.nonce != [0; 16])?;
        Self::decode(&envelope.payload)?;
        let data = URL_SAFE_NO_PAD.encode(envelope.canonical()?);
        if data.len() > MAX_SNAPSHOT_REFRESH_EVENT_BYTES {
            return Err(SnapshotRefreshError::Encoding);
        }
        Ok(data)
    }
}

/// Consumer facts of the active opted-in subscription, without durable state.
#[derive(Debug)]
pub struct SnapshotRefreshExpectation<'a> {
    /// Independently accepted publication issuer that signs the carrier.
    pub issuer: IdentityKey,
    /// The active admitted subscription request.
    pub subscription: &'a PublicationSubscriptionRequest,
    /// Independently accepted current source bindings of the subscription.
    pub current: &'a [SignedSourceBinding],
    /// Last accepted refresh sequence of this boot and attempt, if any.
    pub last_sequence: Option<u64>,
}

/// Decodes and authenticates one `config-snapshot-refresh.v1` event.
///
/// The carrier must verify under `carrier` (response direction,
/// `config.snapshot.refresh`, subscriber recipient, clock and replay facts), be
/// signed by the subscription issuer and name the subscriber. Its payload must
/// carry the active boot and attempt, one requested scope of that issuer and the
/// digest of the single current source binding of that scope.
/// # Errors
/// Refuses encoding, authentication, attempt, scope or binding mismatches; a
/// sequence not above `last_sequence` is [`SnapshotRefreshError::Stale`].
pub fn validate_snapshot_refresh_event(
    event_name: &str,
    data: &str,
    carrier: &EnvelopeExpectation<'_>,
    expected: &SnapshotRefreshExpectation<'_>,
) -> Result<SnapshotRefresh, SnapshotRefreshError> {
    if event_name != CONFIG_SNAPSHOT_REFRESH_EVENT || data.len() > MAX_SNAPSHOT_REFRESH_EVENT_BYTES
    {
        return Err(SnapshotRefreshError::Encoding);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(data)
        .map_err(|_| SnapshotRefreshError::Encoding)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != data {
        return Err(SnapshotRefreshError::Encoding);
    }
    let envelope = BootstrapEnvelope::decode(&bytes)?;
    if carrier.direction != EnvelopeDirection::Response || carrier.kind != CONFIG_SNAPSHOT_REFRESH {
        return Err(BootstrapError::Kind.into());
    }
    envelope.verify(carrier)?;
    let subscription = expected.subscription;
    if envelope.recipient != Some(subscription.subscriber)
        || carrier.recipient != subscription.subscriber
    {
        return Err(SnapshotRefreshError::Recipient);
    }
    if envelope.signer != expected.issuer {
        return Err(SnapshotRefreshError::Signer);
    }
    require(envelope.nonce != [0; 16])?;
    let refresh = SnapshotRefresh::decode(&envelope.payload)?;
    if refresh.boot_nonce != subscription.boot_nonce
        || refresh.attempt_counter != subscription.attempt_counter
    {
        return Err(SnapshotRefreshError::Attempt);
    }
    if !subscription.scopes.iter().any(|scope| {
        scope.issuer == envelope.signer
            && scope.recipient == subscription.subscriber
            && scope.served_realm == refresh.served_realm
            && scope.scope == refresh.scope
    }) {
        return Err(SnapshotRefreshError::Scope);
    }
    let mut bindings = expected.current.iter().filter(|signed| {
        let binding = &signed.binding;
        binding.nsd == envelope.signer
            && binding.recipient == subscription.subscriber
            && binding.served_realm == refresh.served_realm
            && binding.scope == refresh.scope
    });
    let (Some(binding), None) = (bindings.next(), bindings.next()) else {
        return Err(SnapshotRefreshError::Binding);
    };
    if SnapshotRefresh::source_binding_digest(binding)? != refresh.source_binding_digest {
        return Err(SnapshotRefreshError::Binding);
    }
    if expected
        .last_sequence
        .is_some_and(|last| refresh.sequence <= last)
    {
        return Err(SnapshotRefreshError::Stale);
    }
    Ok(refresh)
}
