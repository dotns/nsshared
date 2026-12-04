//! Ordinary Node liveness contracts and persisted-context validation.
use super::{
    ControlReportOperation, FencedGatewayReportRequest, GatewayRttObservation, HeartbeatRequest,
    HeartbeatResponse, LeaseRenewal, NodePostureRequest, PairTransportSnapshot, RenewalResult,
    node_observations::{read_rtt, write_rtt},
};
use crate::{
    account::AccountError,
    account::MAX_BYTES,
    account::codec::{bounded, reader, require},
    account::control::{
        BootstrapEnvelope, BootstrapError, EnvelopeDirection, EnvelopeExpectation, MembershipScope,
    },
    service::{Id, StreamAttestationRef},
};
use nsshared_codec::{cbor::CborReader, cbor::CborWriter};
use nsshared_identity::keys::IdentityKey;
use thiserror::Error;

/// Accepted runtime identity; freshness is checked against consumer storage.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeRuntimeFence {
    /// Nonzero identifier from the accepted service runtime.
    pub runtime_id: Id,
    /// Positive persistent runtime generation.
    pub runtime_generation: u64,
    /// Positive accepted authority epoch.
    pub authority_epoch: u64,
}
impl NodeRuntimeFence {
    pub(in crate::account::control) fn write(
        &self,
        out: &mut CborWriter,
    ) -> Result<(), AccountError> {
        require(
            self.runtime_id != [0; 16] && self.runtime_generation > 0 && self.authority_epoch > 0,
        )?;
        out.array(3)
            .bytes(&self.runtime_id)
            .uint(self.runtime_generation)
            .uint(self.authority_epoch);
        Ok(())
    }
    pub(in crate::account::control) fn read(
        input: &mut CborReader<'_>,
    ) -> Result<Self, AccountError> {
        input.array(3)?;
        Ok(Self {
            runtime_id: input.fixed_bytes()?,
            runtime_generation: input.uint()?,
            authority_epoch: input.uint()?,
        })
    }
}

/// Ordinary Node liveness observations within one accepted membership/runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeHeartbeatRequest {
    /// Exact accepted provisioned membership IDs.
    pub scope: MembershipScope,
    /// Accepted runtime fence, not an assertion of freshness.
    pub fence: NodeRuntimeFence,
    /// Existing process observations and pending request identifier.
    pub heartbeat: HeartbeatRequest,
    /// Node transport verdict; omission preserves the consumer's observation.
    pub udp_reachable: Option<bool>,
    /// Complete unhealthy-pair set; omission is no change, empty is a clear.
    pub pair_transport: Option<PairTransportSnapshot>,
    /// Gateway measurements; omission supplies no measurement.
    pub gateway_rtt: Option<Vec<GatewayRttObservation>>,
    /// Attestation of the bound stream carrying this heartbeat. `None` keeps the
    /// per-operation declaration pattern and the four- or seven-item form.
    pub stream_attestation: Option<StreamAttestationRef>,
    /// Held long Service leases renewed by this heartbeat
    /// (`service_lease_renewal.v1`). `Some` selects the nine-item form, in
    /// which the observations and the stream attestation may each be null.
    pub lease_renewal: Option<LeaseRenewal>,
}
impl NodeHeartbeatRequest {
    /// Encodes bounded membership, fence, observations, the optional stream
    /// attestation and the optional renewal section.
    /// # Errors
    /// Refuses invalid runtime shape, heartbeat fields, attestation or renewal
    /// section and oversized input.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let mut out = CborWriter::default();
        let renewing = self.lease_renewal.is_some();
        let attested = renewing || self.stream_attestation.is_some();
        let extended = attested
            || self.udp_reachable.is_some()
            || self.pair_transport.is_some()
            || self.gateway_rtt.is_some();
        out.array(match (extended, attested, renewing) {
            (_, _, true) => 9,
            (_, true, false) => 8,
            (true, false, false) => 7,
            (false, false, false) => 4,
        })
        .uint(1);
        self.scope.write(&mut out);
        self.fence.write(&mut out)?;
        out.bytes(&self.heartbeat.canonical()?);
        if extended {
            if let Some(value) = self.udp_reachable {
                out.boolean(value);
            } else {
                out.null();
            }
            if let Some(snapshot) = &self.pair_transport {
                require(snapshot.runtime_id == self.fence.runtime_id)?;
                snapshot.write(&mut out)?;
            } else {
                out.null();
            }
            if let Some(entries) = &self.gateway_rtt {
                write_rtt(&mut out, entries)?;
            } else {
                out.null();
            }
        }
        if let Some(attestation) = self.stream_attestation {
            require(attestation.bind_id != [0; 16] && attestation.declaration_seq > 0)?;
            out.array(2)
                .bytes(&attestation.bind_id)
                .uint(attestation.declaration_seq);
        } else if renewing {
            out.null();
        }
        if let Some(renewal) = &self.lease_renewal {
            renewal.write(&mut out, &self.scope.nsd_id)?;
        }
        bounded(out.into_bytes())
    }
    /// Decodes the exact Node form, distinct from gateway heartbeat bytes.
    /// # Errors
    /// Refuses wrong arity, version, malformed fields and excessive bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        // Canonical arrays of four, seven, eight and nine items have single-byte headers.
        let renewing = bytes.first() == Some(&0x89);
        let attested = renewing || bytes.first() == Some(&0x88);
        let extended = attested || bytes.first() == Some(&0x87);
        let mut input = reader(
            bytes,
            match (extended, attested, renewing) {
                (_, _, true) => 9,
                (_, true, false) => 8,
                (true, false, false) => 7,
                (false, false, false) => 4,
            },
        )?;
        let mut value = Self {
            scope: MembershipScope::read(&mut input)?,
            fence: NodeRuntimeFence::read(&mut input)?,
            heartbeat: HeartbeatRequest::decode(input.bytes_up_to(MAX_BYTES)?)?,
            udp_reachable: None,
            pair_transport: None,
            gateway_rtt: None,
            stream_attestation: None,
            lease_renewal: None,
        };
        if extended {
            if !input.take_null() {
                value.udp_reachable = Some(input.boolean()?);
            }
            if !input.take_null() {
                value.pair_transport = Some(PairTransportSnapshot::read(&mut input)?);
            }
            if !input.take_null() {
                value.gateway_rtt = Some(read_rtt(&mut input)?);
            }
            // A null reference is refused in the eight-item form: its
            // canonical form has four or seven items. The nine-item form
            // allows it.
            if attested && !(renewing && input.take_null()) {
                input.array(2)?;
                value.stream_attestation = Some(StreamAttestationRef {
                    bind_id: input.fixed_bytes()?,
                    declaration_seq: input.uint()?,
                });
            }
            if renewing {
                // A null section is refused: its canonical form has at most eight items.
                value.lease_renewal = Some(LeaseRenewal::read(&mut input, &value.scope.nsd_id)?);
            }
            require(
                value.lease_renewal.is_some()
                    || value.stream_attestation.is_some()
                    || value.udp_reachable.is_some()
                    || value.pair_transport.is_some()
                    || value.gateway_rtt.is_some(),
            )?;
        }
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
}

/// Receipt for an exact Node heartbeat membership and runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeHeartbeatResponse {
    /// Echo of the accepted request membership.
    pub scope: MembershipScope,
    /// Echo of the accepted request runtime fence.
    pub fence: NodeRuntimeFence,
    /// Exact request receipt and endpoint-supported features; empty withdraws optional reporting.
    pub heartbeat: HeartbeatResponse,
    /// Result of the request's renewal section. `Some` exactly when the request
    /// carried one, and selects the five-item form.
    pub lease_renewal: Option<RenewalResult>,
}

/// A Node heartbeat receipt checked against its retained request
/// ([`NodeHeartbeatResponse::receipt_for`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NodeHeartbeatReceipt {
    /// A valid receipt. Apply the heartbeat and, when the request carried a
    /// renewal section, each item of the renewal result.
    Accepted(NodeHeartbeatResponse),
    /// The receipt matches the pending heartbeat's membership, runtime fence and
    /// request ID, but the request carried a renewal section and the receipt
    /// lacks its result, or the result does not decode or does not match the
    /// section. Apply `Unrenew`. The receipt has no other effect: the
    /// heartbeat stays unanswered and every permit keeps its deadline.
    Unrenew,
}

impl NodeHeartbeatResponse {
    /// Encodes the bounded receipt.
    /// # Errors
    /// Refuses invalid runtime shape, features, renewal result or bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let mut out = CborWriter::default();
        out.array(if self.lease_renewal.is_some() { 5 } else { 4 })
            .uint(1);
        self.scope.write(&mut out);
        self.fence.write(&mut out)?;
        out.bytes(&self.heartbeat.canonical()?);
        if let Some(result) = &self.lease_renewal {
            result.write(&mut out)?;
        }
        bounded(out.into_bytes())
    }
    /// Decodes the exact Node receipt.
    /// # Errors
    /// Refuses malformed, noncanonical or oversized values.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let (mut value, rest) = Self::decode_receipt(bytes)?;
        if let Some(rest) = rest {
            value.lease_renewal = Some(Self::decode_result(rest)?);
        }
        value.canonical()?;
        Ok(value)
    }
    /// Decodes the four receipt items, and returns the bytes of a fifth item
    /// undecoded.
    fn decode_receipt(bytes: &[u8]) -> Result<(Self, Option<&[u8]>), AccountError> {
        // Canonical arrays of four and five items have single-byte headers.
        let renewed = bytes.first() == Some(&0x85);
        let mut input = reader(bytes, if renewed { 5 } else { 4 })?;
        let value = Self {
            scope: MembershipScope::read(&mut input)?,
            fence: NodeRuntimeFence::read(&mut input)?,
            heartbeat: HeartbeatResponse::decode(input.bytes_up_to(MAX_BYTES)?)?,
            lease_renewal: None,
        };
        if renewed {
            let rest = bytes
                .get(input.consumed().len()..)
                .ok_or(AccountError::Field)?;
            return Ok((value, Some(rest)));
        }
        input.finish()?;
        Ok((value, None))
    }
    fn decode_result(bytes: &[u8]) -> Result<RenewalResult, AccountError> {
        // A null result is refused: its canonical form has four items.
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        let result = RenewalResult::read(&mut input)?;
        input.finish()?;
        Ok(result)
    }
    /// Correlates a receipt with its retained request.
    ///
    /// Compares membership, runtime fence and request ID. A request with a
    /// renewal section needs a matching renewal result
    /// ([`RenewalResult::validate_for`]); a request without one needs none.
    /// # Errors
    /// Refuses any scope, runtime, request identifier or renewal difference.
    pub fn validate_for(&self, pending: &NodeHeartbeatRequest) -> Result<(), AccountError> {
        self.validate_heartbeat_for(pending)?;
        match (&pending.lease_renewal, &self.lease_renewal) {
            (None, None) => Ok(()),
            (Some(section), Some(result)) => result.validate_for(section),
            _ => Err(AccountError::Field),
        }
    }
    fn validate_heartbeat_for(&self, pending: &NodeHeartbeatRequest) -> Result<(), AccountError> {
        self.canonical()?;
        pending.canonical()?;
        require(self.scope == pending.scope && self.fence == pending.fence)?;
        self.heartbeat.validate_for(&pending.heartbeat)
    }
    /// Decodes the payload of an authenticated heartbeat response and checks it
    /// against the retained request, applying the `Unrenew` rule.
    ///
    /// The membership, runtime fence, request ID and features must decode and
    /// match first. Then, for a request with a renewal section, a receipt
    /// without a result, or with a result that does not decode or does not
    /// match the section, gives [`NodeHeartbeatReceipt::Unrenew`]. A request
    /// without a section takes only the four-item receipt.
    /// # Errors
    /// Refuses a receipt whose four receipt items are malformed or do not
    /// match, and a renewal result for a request without a section. Such a
    /// reply has no effect and leaves renewal support unchanged.
    pub fn receipt_for(
        bytes: &[u8],
        pending: &NodeHeartbeatRequest,
    ) -> Result<NodeHeartbeatReceipt, AccountError> {
        let (mut receipt, rest) = Self::decode_receipt(bytes)?;
        receipt.validate_heartbeat_for(pending)?;
        match (&pending.lease_renewal, rest) {
            (None, None) => Ok(NodeHeartbeatReceipt::Accepted(receipt)),
            (None, Some(_)) => Err(AccountError::Field),
            (Some(_), None) => Ok(NodeHeartbeatReceipt::Unrenew),
            (Some(section), Some(rest)) => {
                let Ok(result) = Self::decode_result(rest) else {
                    return Ok(NodeHeartbeatReceipt::Unrenew);
                };
                if result.validate_for(section).is_err() {
                    return Ok(NodeHeartbeatReceipt::Unrenew);
                }
                receipt.lease_renewal = Some(result);
                Ok(NodeHeartbeatReceipt::Accepted(receipt))
            }
        }
    }
}

/// Intent to disconnect one exact ordinary Node runtime.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeDisconnectRequest {
    /// Exact accepted provisioned membership IDs.
    pub scope: MembershipScope,
    /// Runtime to disconnect; current custody is compared by the consumer.
    pub fence: NodeRuntimeFence,
    /// Node-minted pending request identifier.
    pub request_id: [u8; 16],
}
impl NodeDisconnectRequest {
    /// Encodes the scoped disconnect intent.
    /// # Errors
    /// Refuses an invalid runtime fence.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let mut out = CborWriter::default();
        out.array(4).uint(1);
        self.scope.write(&mut out);
        self.fence.write(&mut out)?;
        out.bytes(&self.request_id);
        bounded(out.into_bytes())
    }
    /// Decodes a bounded canonical disconnect intent.
    /// # Errors
    /// Refuses malformed, noncanonical or invalid runtime fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = reader(bytes, 4)?;
        let value = Self {
            scope: MembershipScope::read(&mut input)?,
            fence: NodeRuntimeFence::read(&mut input)?,
            request_id: input.fixed_bytes()?,
        };
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
}

/// Receipt of the exact disconnect intent after consumer commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeDisconnectResponse {
    /// Exact accepted request, including scope and runtime fence.
    pub request: NodeDisconnectRequest,
}
impl NodeDisconnectResponse {
    /// Encodes an exact receipt.
    /// # Errors
    /// Refuses an invalid nested request.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let mut out = CborWriter::default();
        out.array(2).uint(1).bytes(&self.request.canonical()?);
        bounded(out.into_bytes())
    }
    /// Decodes a canonical receipt.
    /// # Errors
    /// Refuses malformed, noncanonical or invalid nested request bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = reader(bytes, 2)?;
        let value = Self {
            request: NodeDisconnectRequest::decode(input.bytes_up_to(MAX_BYTES)?)?,
        };
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
    /// Correlates every field with a retained request.
    /// # Errors
    /// Refuses invalid fields or any mismatch.
    pub fn validate_for(&self, pending: &NodeDisconnectRequest) -> Result<(), AccountError> {
        self.canonical()?;
        pending.canonical()?;
        require(&self.request == pending)
    }
}

/// Trusted membership and endpoint identities read from persisted consumer state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeReportContext {
    /// Accepted membership from enrollment and source custody, never the request.
    pub scope: MembershipScope,
    /// Enrolled Node signing identity.
    pub subject: IdentityKey,
    /// Trusted NSD signing identity for the accepted membership.
    pub authority: IdentityKey,
}
/// Typed carrier, contract or persisted-context refusal.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum NodeReportError {
    /// Existing carrier authentication failed.
    #[error(transparent)]
    Envelope(#[from] BootstrapError),
    /// Canonical contract decoding failed.
    #[error(transparent)]
    Contract(#[from] AccountError),
    /// Operation or direction differs from the selected Node report contract.
    #[error("invalid Node report operation or direction")]
    Operation,
    /// Node signer or response recipient differs from the enrolled Node.
    #[error("Node report subject mismatch")]
    Subject,
    /// NSD signer or request recipient differs from the persisted authority.
    #[error("Node report authority mismatch")]
    Authority,
    /// Either provisioned membership identifier differs.
    #[error("Node report membership scope mismatch")]
    Scope,
}
impl NodeReportContext {
    /// Authenticates a Node report request against persisted membership custody.
    /// Runtime freshness and durable effects remain the consumer's responsibility.
    /// # Errors
    /// Refuses authentication, operation, subject, authority, scope or shape mismatch.
    pub fn validate_envelope(
        &self,
        operation: ControlReportOperation,
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
    ) -> Result<(), NodeReportError> {
        envelope.verify(expected)?;
        if envelope.direction != EnvelopeDirection::Request || envelope.kind != operation.as_str() {
            return Err(NodeReportError::Operation);
        }
        let scope = match operation {
            ControlReportOperation::Gateway => {
                FencedGatewayReportRequest::decode(&envelope.payload)?.scope
            }
            ControlReportOperation::NodePosture => {
                NodePostureRequest::decode(&envelope.payload)?.scope
            }
            ControlReportOperation::NodeHeartbeat => {
                NodeHeartbeatRequest::decode(&envelope.payload)?.scope
            }
            ControlReportOperation::NodeDisconnect => {
                NodeDisconnectRequest::decode(&envelope.payload)?.scope
            }
            _ => return Err(NodeReportError::Operation),
        };
        if envelope.signer != self.subject {
            return Err(NodeReportError::Subject);
        }
        if envelope.recipient != Some(self.authority) {
            return Err(NodeReportError::Authority);
        }
        if scope != self.scope {
            return Err(NodeReportError::Scope);
        }
        Ok(())
    }
}
