//! Pure M6 carrier correlation; durable ownership and effects remain external.

use crate::{
    account::AccountError, account::control::BootstrapEnvelope, account::control::BootstrapError,
    account::control::EnvelopeDirection, account::control::EnvelopeExpectation,
    account::control::MAX_CONTROL_BODY, account::control::SERVICE_CONTROL,
    account::control::VerifiedEnvelope, service::ContractError, service::Id, service::LeaseAcquire,
    service::LeaseBatchRefusalAction, service::MAX_LEASE_BATCH, service::Message,
    service::MessageBody, service::PUBLISHER_NOT_READY, service::PublisherState,
    service::STREAM_ATTESTATION_STALE, service::STREAM_NOT_ATTESTED, service::Snapshot,
    service::SnapshotPush, service::StreamAttestationRef,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use nsshared_codec::{cbor::CborReader, cbor::CborWriter};
use nsshared_identity::keys::IdentityKey;
use thiserror::Error;

/// Exact admitted session carried by a subscription, without session state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceControlBinding {
    /// Accepted NSD identity identifier.
    pub nsd_id: Id,
    /// Exact contributing Network identifier.
    pub network_id: Id,
    /// Persistent Node runtime generation.
    pub runtime_generation: u64,
    /// Current nonzero Node runtime identifier.
    pub runtime_id: Id,
    /// Accepted M6 authority epoch.
    pub authority_epoch: u64,
    /// Accepted connection attempt sequence.
    pub session_seq: u64,
    /// Nonzero logical request identifier of the accepted SessionOpen.
    pub session_request_id: Id,
}
impl ServiceControlBinding {
    pub(in crate::account) fn validate(&self) -> Result<(), AccountError> {
        crate::account::codec::require(
            self.runtime_generation > 0
                && self.authority_epoch > 0
                && self.session_seq > 0
                && self.runtime_id != [0; 16]
                && self.session_request_id != [0; 16],
        )
    }
    pub(in crate::account) fn write(&self, out: &mut CborWriter) {
        out.array(7)
            .bytes(&self.nsd_id)
            .bytes(&self.network_id)
            .uint(self.runtime_generation)
            .bytes(&self.runtime_id)
            .uint(self.authority_epoch)
            .uint(self.session_seq)
            .bytes(&self.session_request_id);
    }
    pub(in crate::account) fn read(input: &mut CborReader<'_>) -> Result<Self, AccountError> {
        input.array(7)?;
        let value = Self {
            nsd_id: input.fixed_bytes()?,
            network_id: input.fixed_bytes()?,
            runtime_generation: input.uint()?,
            runtime_id: input.fixed_bytes()?,
            authority_epoch: input.uint()?,
            session_seq: input.uint()?,
            session_request_id: input.fixed_bytes()?,
        };
        value.validate()?;
        Ok(value)
    }
}

/// A carrier or context refusal never grants authority.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ServiceControlError {
    /// Existing authenticated envelope checks failed.
    #[error(transparent)]
    Envelope(#[from] BootstrapError),
    /// Existing M6 decoder refused the payload.
    #[error(transparent)]
    Message(#[from] ContractError),
    /// Carrier direction, body, recipient or correlation differs.
    #[error("service control context mismatch")]
    Context,
    /// A correlated lease success exceeds the pending request's ceiling. This supplies no fence.
    #[error("service lease duration exceeds the pending request bound")]
    LeaseBound,
    /// SSE data is not canonical bounded base64url.
    #[error("invalid service control event encoding")]
    Encoding,
    /// A signed `lease.results` reply correlated with a pending batched
    /// `lease.acquire` has an item that does not decode, such as an item code
    /// this library does not know. The reply carries no verdict for any
    /// Service; [`Self::lease_batch_action`] gives
    /// [`LeaseBatchRefusalAction::Unbatch`].
    #[error("undecodable service lease batch item: {0}")]
    LeaseBatchItem(ContractError),
    /// A signed `lease.results` reply correlated with a pending batched
    /// `lease.acquire`, with one entry per requested Service, whose entries
    /// decode but do not answer the batch. The boxed error is the refusal the
    /// reply would otherwise get: [`Self::LeaseBound`] for an entry above the
    /// request's ceiling, [`Self::Context`] for an entry with another Service,
    /// consumer sequence or snapshot, or [`Self::Message`] for entries out of
    /// request order or a repeated Service. The reply carries no verdict for
    /// any Service; [`Self::lease_batch_action`] gives
    /// [`LeaseBatchRefusalAction::Unbatch`].
    #[error("invalid service lease batch reply: {0}")]
    LeaseBatchReply(Box<ServiceControlError>),
}

impl ServiceControlError {
    /// The batch action for this refusal of a reply to a batched `lease.acquire`.
    ///
    /// [`Self::LeaseBatchItem`] and [`Self::LeaseBatchReply`] give
    /// [`LeaseBatchRefusalAction::Unbatch`]: the caller withdraws batch support for the endpoint and epoch, keeps
    /// every permit to its original deadline, and sends each Service in its
    /// own single-Service request. Every other error gives `None`: the reply
    /// has no verdict and no lease effect, batch support stays, and the
    /// caller handles the request as unanswered.
    #[must_use]
    pub const fn lease_batch_action(&self) -> Option<LeaseBatchRefusalAction> {
        match self {
            Self::LeaseBatchItem(_) | Self::LeaseBatchReply(_) => {
                Some(LeaseBatchRefusalAction::Unbatch)
            }
            _ => None,
        }
    }
}
fn require(value: bool) -> Result<(), ServiceControlError> {
    if value {
        Ok(())
    } else {
        Err(ServiceControlError::Context)
    }
}

fn verify<'a>(
    envelope: &'a BootstrapEnvelope,
    expected: &EnvelopeExpectation<'_>,
    direction: EnvelopeDirection,
) -> Result<VerifiedEnvelope<'a>, ServiceControlError> {
    require(expected.kind == SERVICE_CONTROL && expected.direction == direction)?;
    let verified = envelope.verify_with_witness(expected)?;
    require(envelope.recipient == Some(expected.recipient))?;
    Ok(verified)
}

/// Validates an authenticated Node request, including the singleton lease rule.
/// # Errors
/// Refuses invalid authentication, subject, body, encoding or service count.
pub fn validate_unary_request(
    envelope: &BootstrapEnvelope,
    expected: &EnvelopeExpectation<'_>,
) -> Result<Message, ServiceControlError> {
    let verified = verify(envelope, expected, EnvelopeDirection::Request)?;
    decode_unary_request(&verified, false)
}

/// Validates an authenticated Node request that may be a batched `lease.acquire`.
///
/// Only an authority that implements and advertises `service_lease_batch.v1`
/// uses this entry point. A batch carries 2 to [`MAX_LEASE_BATCH`] Services
/// with distinct Service references.
/// # Errors
/// Refuses invalid authentication, subject, body, encoding or service count.
pub fn validate_unary_request_batch(
    envelope: &BootstrapEnvelope,
    expected: &EnvelopeExpectation<'_>,
) -> Result<Message, ServiceControlError> {
    let verified = verify(envelope, expected, EnvelopeDirection::Request)?;
    decode_unary_request(&verified, true)
}

fn decode_unary_request(
    verified: &VerifiedEnvelope<'_>,
    batch: bool,
) -> Result<Message, ServiceControlError> {
    let envelope = verified.envelope();
    let message = Message::decode(&envelope.payload)?;
    require(message.subject_identity == *envelope.signer.as_bytes())?;
    validate_request_body(&message, batch)?;
    Ok(message)
}

/// The acquire when `body` is a batched `lease.acquire` of at least two Services.
fn lease_batch(body: &MessageBody) -> Option<&LeaseAcquire> {
    match body {
        MessageBody::LeaseAcquire(body) if body.services.len() > 1 => Some(body),
        _ => None,
    }
}

fn valid_lease_batch(body: &LeaseAcquire) -> bool {
    (2..=MAX_LEASE_BATCH).contains(&body.services.len())
        && body.services.iter().enumerate().all(|(index, service)| {
            body.services[..index]
                .iter()
                .all(|earlier| earlier.service_ref != service.service_ref)
        })
}

fn validate_request_body(message: &Message, batch: bool) -> Result<(), ServiceControlError> {
    require(match &message.body {
        MessageBody::RuntimeFloor
        | MessageBody::RuntimeBind(_)
        | MessageBody::RuntimeBindV2(_)
        | MessageBody::SessionOpen
        | MessageBody::ReportHead
        | MessageBody::ReportReplace(_)
        | MessageBody::ListenerReady(_)
        | MessageBody::LeaseRefresh(_)
        | MessageBody::SnapshotAck(_)
        | MessageBody::PortResult(_)
        | MessageBody::PortQueryResult(_)
        | MessageBody::ServiceRetryPort(_) => true,
        MessageBody::LeaseAcquire(body) => {
            body.services.len() == 1 || (batch && valid_lease_batch(body))
        }
        _ => false,
    })
}

/// Authenticated pending association; consumers fence it on ownership changes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRequest {
    message: Message,
    authority: IdentityKey,
    nonce: [u8; 16],
    floor: Option<crate::service::FloorReportMessage>,
}
impl PendingRequest {
    /// Retains the exact authenticated request and outer correlation facts.
    /// # Errors
    /// Refuses invalid authentication or an invalid Service unary request.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
    ) -> Result<Self, ServiceControlError> {
        let verified = verify(envelope, expected, EnvelopeDirection::Request)?;
        Self::from_verified_envelope(&verified)
    }

    /// As [`Self::from_envelope`], also accepting a batched `lease.acquire`.
    /// # Errors
    /// Refuses invalid authentication or an invalid Service unary request.
    pub fn from_envelope_batch(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
    ) -> Result<Self, ServiceControlError> {
        let verified = verify(envelope, expected, EnvelopeDirection::Request)?;
        Self::from_verified_envelope_batch(&verified)
    }

    /// As [`Self::from_verified_envelope`], also accepting a batched `lease.acquire`.
    ///
    /// An authority uses it only while it implements and advertises
    /// `service_lease_batch.v1`; [`Self::from_verified_envelope`] keeps
    /// refusing batches.
    /// # Errors
    /// Refuses the wrong direction or operation, a missing named recipient, or
    /// an invalid payload, including a subject mismatch or an invalid batch.
    pub fn from_verified_envelope_batch(
        verified: &VerifiedEnvelope<'_>,
    ) -> Result<Self, ServiceControlError> {
        Self::decode_verified(verified, true)
    }

    /// Decodes a pending Service unary request under the trust of the witness.
    ///
    /// This decoder can succeed outside the inclusive 60-second clock-skew
    /// window. At each dispatch freshness checkpoint, callers must call
    /// [`VerifiedEnvelope::check_freshness`] with a fresh time sample and
    /// propagate [`BootstrapError::Clock`] as a refusal.
    /// # Errors
    /// Refuses the wrong direction or operation, a missing named recipient, or
    /// an invalid payload, including a subject mismatch or nonsingleton lease.
    pub fn from_verified_envelope(
        verified: &VerifiedEnvelope<'_>,
    ) -> Result<Self, ServiceControlError> {
        Self::decode_verified(verified, false)
    }

    fn decode_verified(
        verified: &VerifiedEnvelope<'_>,
        batch: bool,
    ) -> Result<Self, ServiceControlError> {
        let envelope = verified.envelope();
        require(
            envelope.kind == SERVICE_CONTROL && envelope.direction == EnvelopeDirection::Request,
        )?;
        let authority = envelope.recipient.ok_or(ServiceControlError::Context)?;
        let floor = crate::service::FloorReportMessage::decode(&envelope.payload).ok();
        let message = if let Some(floor) = &floor {
            let message = floor.context().clone();
            require(message.subject_identity == *envelope.signer.as_bytes())?;
            message
        } else {
            decode_unary_request(verified, batch)?
        };
        Ok(Self {
            message,
            authority,
            nonce: envelope.nonce,
            floor,
        })
    }
    /// Complete retained floor, when this request carries report.replace.
    #[must_use]
    pub const fn floor_report(&self) -> Option<&crate::service::FloorReportMessage> {
        self.floor.as_ref()
    }
    /// Retained envelope context and legacy declaration projection.
    /// For complete floor retry bytes use [`Self::floor_report`].
    #[must_use]
    pub const fn message(&self) -> &Message {
        &self.message
    }
}

/// Authenticated outcome; failure and carrier acceptance are distinct from results.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UnaryReply {
    /// Zero-byte carrier acceptance, with no service effect.
    Receipt,
    /// A correlated existing Error, never a successful result.
    Failure(Message),
    /// Existing typed result, including its unchanged negative outcomes.
    Message(Message),
}
fn accepts_receipt(body: &MessageBody) -> bool {
    matches!(
        body,
        MessageBody::SnapshotAck(_)
            | MessageBody::PortResult(_)
            | MessageBody::PortQueryResult(_)
            | MessageBody::ServiceRetryPort(_)
    )
}
fn same_context(request: &Message, reply: &Message) -> bool {
    request.nsd_id == reply.nsd_id
        && request.network_id == reply.network_id
        && request.subject_identity == reply.subject_identity
        && request.request_id == reply.request_id
        && request.runtime_generation == reply.runtime_generation
        && request.runtime_id == reply.runtime_id
}

/// Compares a signed reply with an exact retained pending request.
/// # Errors
/// Refuses authentication, nonce, legal-pair or M6 context/content mismatches,
/// and lease successes above the pending request's ceiling.
pub fn validate_unary_reply(
    envelope: &BootstrapEnvelope,
    expected: &EnvelopeExpectation<'_>,
    pending: &PendingRequest,
) -> Result<UnaryReply, ServiceControlError> {
    verify(envelope, expected, EnvelopeDirection::Response)?;
    let request = &pending.message;
    require(
        envelope.signer == pending.authority
            && envelope.nonce == pending.nonce
            && *expected.recipient.as_bytes() == request.subject_identity,
    )?;
    if envelope.payload.is_empty() {
        require(accepts_receipt(&request.body))?;
        return Ok(UnaryReply::Receipt);
    }
    let reply = Message::decode(&envelope.payload)
        .map_err(|error| refused_batch_reply(request, &envelope.payload, error))?;
    require(same_context(request, &reply))?;
    let bootstrap = matches!(
        request.body,
        MessageBody::RuntimeFloor | MessageBody::RuntimeBind(_) | MessageBody::RuntimeBindV2(_)
    );
    if !bootstrap {
        require(request.authority_epoch == reply.authority_epoch)?;
    }
    let refusal = match &reply.body {
        MessageBody::Error(code) => Some(match code.as_str() {
            // A batch reports Service-specific codes, including
            // `publisher-not-ready`, per item, never for the whole request.
            _ if lease_batch(&request.body).is_some() => {
                crate::service::is_lease_batch_request_code(code)
                    && (!matches!(
                        code.as_str(),
                        STREAM_NOT_ATTESTED | STREAM_ATTESTATION_STALE
                    ) || stream_attestation(&request.body).is_some())
            }
            PUBLISHER_NOT_READY => matches!(&request.body, MessageBody::LeaseAcquire(_)),
            STREAM_NOT_ATTESTED | STREAM_ATTESTATION_STALE => {
                stream_attestation(&request.body).is_some()
            }
            _ => true,
        }),
        MessageBody::PublisherNotReady(body) => Some(matches!(
            &request.body,
            MessageBody::LeaseAcquire(acquire)
                if acquire.services.len() == 1 && continues(acquire, &body.successor.snapshot)
        )),
        _ => None,
    };
    if let Some(legal) = refusal {
        require(
            legal
                && request.runtime_generation.is_some()
                && request.runtime_id.is_some()
                && reply.authority_epoch.is_some_and(|epoch| epoch > 0)
                && reply.session_seq.is_none(),
        )?;
        return Ok(UnaryReply::Failure(reply));
    }
    require(request.session_seq == reply.session_seq)?;
    if let Some(floor) = &pending.floor {
        floor.validate_accepted(&reply)?;
    } else {
        validate_pair(request, &reply)
            .map_err(|error| invalid_batch_reply(request, &reply, error))?;
    }
    Ok(UnaryReply::Message(reply))
}
/// The refusal for a reply that [`Message::decode`] refused.
///
/// The caller has already authenticated the reply and correlated its signer,
/// recipient and outer nonce with `request`. For a batch, a `lease.results`
/// reply is an Unbatch refusal when its header also matches the batch's NSD,
/// Network, subject, request ID, runtime pair, epoch and session and its
/// results array has one entry per requested Service: an entry that does not
/// decode gives [`ServiceControlError::LeaseBatchItem`], and entries that each
/// decode but are out of order or repeated give
/// [`ServiceControlError::LeaseBatchReply`]. Any other reply keeps `error`.
fn refused_batch_reply(
    request: &Message,
    payload: &[u8],
    error: ContractError,
) -> ServiceControlError {
    let Some(batch) = lease_batch(&request.body) else {
        return error.into();
    };
    let Some(reply) = Message::refused_lease_results(payload) else {
        return error.into();
    };
    if !(same_context(request, &reply.header)
        && reply.header.authority_epoch == request.authority_epoch
        && reply.header.session_seq == request.session_seq
        && reply.items == batch.services.len())
    {
        return error.into();
    }
    match reply.item_error {
        Some(item) => ServiceControlError::LeaseBatchItem(item),
        None => ServiceControlError::LeaseBatchReply(Box::new(error.into())),
    }
}

/// The refusal for a decoded, correlated reply that [`validate_pair`] refused.
///
/// A `lease.results` reply to a batch with one entry per requested Service
/// gives [`ServiceControlError::LeaseBatchReply`]: an entry is above the
/// request's ceiling or has another Service, consumer sequence or snapshot.
/// A reply with another entry count, or to any other request, keeps `error`.
fn invalid_batch_reply(
    request: &Message,
    reply: &Message,
    error: ServiceControlError,
) -> ServiceControlError {
    match (lease_batch(&request.body), &reply.body) {
        (Some(batch), MessageBody::LeaseResults(results))
            if results.len() == batch.services.len() =>
        {
            ServiceControlError::LeaseBatchReply(Box::new(error))
        }
        _ => error,
    }
}

/// The stream attestation reference carried by a lease request, if any.
fn stream_attestation(body: &MessageBody) -> Option<StreamAttestationRef> {
    match body {
        MessageBody::LeaseAcquire(body) => body.stream_attestation,
        MessageBody::ListenerReady(body) | MessageBody::LeaseRefresh(body) => {
            body.stream_attestation
        }
        _ => None,
    }
}

/// A carried head names a waiting successor for the refused Service at a
/// revision strictly newer than the acquire's applied snapshot proof.
fn continues(acquire: &LeaseAcquire, successor: &Snapshot) -> bool {
    successor.snapshot_revision > acquire.snapshot_revision
        && acquire.services.first().is_some_and(|service| {
            successor.routes.iter().any(|route| {
                route.service_ref == service.service_ref
                    && route.publisher_state == PublisherState::WaitingSuccessor
            })
        })
}

/// Derives the successor push carried by a `publisher-not-ready` refusal.
///
/// `reply` must come from [`validate_unary_reply`] for `pending`. The result is
/// the `SnapshotPush` message on the acquire's exact context and session, as
/// the accepted stream would deliver it, and is checked against the stream
/// binding as [`validate_stream_event`] checks a stream event. Other replies
/// yield `None`. The caller applies the push through its stream snapshot gates
/// together with the refusal; see the Service contract for the ordering rules.
/// # Errors
/// Refuses a carried head that does not continue the pending acquire or whose
/// context is not the accepted stream.
pub fn carried_successor(
    pending: &PendingRequest,
    reply: &UnaryReply,
    stream: &StreamExpectation<'_>,
) -> Result<Option<Message>, ServiceControlError> {
    let UnaryReply::Failure(reply) = reply else {
        return Ok(None);
    };
    let MessageBody::PublisherNotReady(refusal) = &reply.body else {
        return Ok(None);
    };
    let request = &pending.message;
    require(
        same_context(request, reply)
            && matches!(
                &request.body,
                MessageBody::LeaseAcquire(acquire) if continues(acquire, &refusal.successor.snapshot)
            )
            && pending.authority == stream.authority,
    )?;
    let push = Message {
        body: MessageBody::SnapshotPush(SnapshotPush {
            snapshot: refusal.successor.snapshot.clone(),
        }),
        ..request.clone()
    };
    require(current_stream(&push, stream))?;
    Ok(Some(push))
}

fn current_stream(message: &Message, stream: &StreamExpectation<'_>) -> bool {
    let binding = stream.binding;
    binding.validate().is_ok()
        && message.nsd_id == binding.nsd_id
        && message.network_id == binding.network_id
        && message.subject_identity == *stream.subject.as_bytes()
        && message.runtime_generation == Some(binding.runtime_generation)
        && message.runtime_id == Some(binding.runtime_id)
        && message.authority_epoch == Some(binding.authority_epoch)
        && message.session_seq == Some(binding.session_seq)
}

fn validate_pair(request: &Message, reply: &Message) -> Result<(), ServiceControlError> {
    require(match (&request.body, &reply.body) {
        (MessageBody::RuntimeFloor, MessageBody::RuntimeFloorResult(body)) => {
            body.authority_epoch > 0 && reply.authority_epoch == Some(body.authority_epoch)
        }
        (MessageBody::RuntimeBind(_), MessageBody::RuntimeBindResult(epoch)) => {
            *epoch > 0 && reply.authority_epoch == Some(*epoch)
        }
        (MessageBody::RuntimeBindV2(_), MessageBody::RuntimeBindResultV2(body)) => {
            body.authority_epoch > 0 && reply.authority_epoch == Some(body.authority_epoch)
        }
        (MessageBody::SessionOpen, MessageBody::SessionOpenResult(seq)) => {
            Some(*seq) == request.session_seq
        }
        (MessageBody::ReportHead, MessageBody::ReportHeadResult(_)) => true,
        (MessageBody::ReportReplace(body), MessageBody::ReportAccepted(result)) => {
            let (_, digest) = body.report.canonical()?;
            result.accepted_revision == body.report_revision && result.report_digest == Some(digest)
        }
        (
            MessageBody::ListenerReady(body) | MessageBody::LeaseRefresh(body),
            MessageBody::LeaseResult(result),
        ) => {
            require(
                result.service.service_ref == body.proposal.service_ref
                    && result.service.listener_revision == body.proposal.listener_revision
                    && result.service.intent_digest == body.proposal.intent_digest
                    && result.refresh_seq == Some(body.refresh_seq)
                    && result.consumer_seq.is_none(),
            )?;
            return validate_lease_bound(result.remaining_ms, body.max_lease_ms);
        }
        (MessageBody::LeaseAcquire(body), MessageBody::LeaseResults(results)) => {
            require(
                body.services.len() > 1
                    && results.len() == body.services.len()
                    && results.iter().zip(&body.services).all(|(result, service)| {
                        result.service == *service
                            && result.consumer_seq == Some(body.consumer_seq)
                            && result.refresh_seq.is_none()
                            && result.snapshot_revision == Some(body.snapshot_revision)
                            && result.snapshot_digest == Some(body.snapshot_digest)
                    }),
            )?;
            for result in results {
                validate_lease_bound(result.remaining_ms, body.max_lease_ms)?;
            }
            return Ok(());
        }
        (MessageBody::LeaseAcquire(body), MessageBody::LeaseResult(result)) => {
            require(
                body.services.len() == 1
                    && body.services.first() == Some(&result.service)
                    && result.consumer_seq == Some(body.consumer_seq)
                    && result.refresh_seq.is_none()
                    && result.snapshot_revision == Some(body.snapshot_revision)
                    && result.snapshot_digest == Some(body.snapshot_digest),
            )?;
            return validate_lease_bound(result.remaining_ms, body.max_lease_ms);
        }
        _ => false,
    })
}

fn validate_lease_bound(remaining_ms: u64, max_lease_ms: u64) -> Result<(), ServiceControlError> {
    if remaining_ms > max_lease_ms {
        return Err(ServiceControlError::LeaseBound);
    }
    Ok(())
}

/// Accepted stream facts supplied by the consumer, without durable state.
#[derive(Debug)]
pub struct StreamExpectation<'a> {
    /// Exact authenticated NSD signing identity, distinct from its M6 identifier.
    pub authority: IdentityKey,
    /// Exact authenticated Node recipient/subject.
    pub subject: IdentityKey,
    /// Current accepted session tuple, independently checked against contribution custody.
    pub binding: &'a ServiceControlBinding,
}

/// Decodes and verifies one bounded canonical SSE event against its accepted stream.
/// # Errors
/// Refuses encoding, authentication, non-event bodies or any stream context mismatch.
pub fn validate_stream_event(
    event_name: &str,
    data: &str,
    expected: &EnvelopeExpectation<'_>,
    stream: &StreamExpectation<'_>,
) -> Result<Message, ServiceControlError> {
    require(event_name == SERVICE_CONTROL)?;
    if data.len() > MAX_CONTROL_BODY.div_ceil(3) * 4 {
        return Err(ServiceControlError::Encoding);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(data)
        .map_err(|_| ServiceControlError::Encoding)?;
    if URL_SAFE_NO_PAD.encode(&bytes) != data {
        return Err(ServiceControlError::Encoding);
    }
    let envelope = BootstrapEnvelope::decode(&bytes)?;
    verify(&envelope, expected, EnvelopeDirection::Response)?;
    require(envelope.signer == stream.authority && expected.recipient == stream.subject)?;
    let message = Message::decode(&envelope.payload)?;
    require(matches!(
        message.body,
        MessageBody::SnapshotPush(_) | MessageBody::PortCancel(_) | MessageBody::PortQuery(_)
    ))?;
    require(current_stream(&message, stream))?;
    Ok(message)
}

/// Compares a reverse-operation answer with its retained authenticated operation.
/// # Errors
/// Refuses invalid M6 values, operation/result kinds, context or proposal fields.
pub fn validate_reverse_result(
    operation: &Message,
    answer: &Message,
) -> Result<(), ServiceControlError> {
    operation.encode()?;
    answer.encode()?;
    require(
        same_context(operation, answer)
            && operation.authority_epoch == answer.authority_epoch
            && operation.session_seq == answer.session_seq,
    )?;
    require(match (&operation.body, &answer.body) {
        (MessageBody::PortCancel(proposal), MessageBody::PortResult(result))
        | (MessageBody::PortQuery(proposal), MessageBody::PortQueryResult(result)) => {
            *proposal == result.proposal
        }
        _ => false,
    })
}

impl crate::service::FloorReportMessage {
    /// Validates an authenticated complete-floor request under the Node runtime fence.
    /// Current custody, explicit-profile admission and revision persistence remain external.
    /// # Errors
    /// Refuses authentication, signer/subject, canonical floor or M6 context mismatches.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
    ) -> Result<Self, ServiceControlError> {
        verify(envelope, expected, EnvelopeDirection::Request)?;
        let message = Self::decode(&envelope.payload)?;
        require(message.context().subject_identity == *envelope.signer.as_bytes())?;
        Ok(message)
    }
}
