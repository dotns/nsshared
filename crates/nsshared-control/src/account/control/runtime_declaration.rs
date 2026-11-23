//! Ordinary Node runtime support declarations; current custody remains caller-owned.

use crate::{
    account::{
        AccountError,
        codec::{ensure, reader, require},
        control::{
            BootstrapEnvelope, EnvelopeDirection, EnvelopeExpectation, ExchangeError,
            MembershipScope, NODE_RUNTIME_DECLARE, NODE_RUNTIME_DECLARE_V2, NodeReportContext,
            NodeRuntimeFence, RegistrationCondition,
        },
        node::{
            MAX_CAPABILITIES, MAX_CAPABILITY_BYTES, NodeBinding, enrollment::validate_capabilities,
        },
        publication::{MAX_SOURCE_BYTES, SignedSourceBinding},
    },
    service::{Id, domain_digest},
};
use nsshared_codec::cbor::{CborReader, CborWriter};
use nsshared_identity::realm::RealmId;

/// Inclusive ceiling for the complete canonical declaration request payload.
pub const MAX_RUNTIME_DECLARATION_BYTES: usize = 65_536;

/// Complete support snapshot after independently accepted registration, source and runtime bind.
/// Decoding does not authenticate the source or establish current Account custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeDeclarationRequest {
    /// Exact provisioned NSD and Network identifiers, both nonzero.
    pub scope: MembershipScope,
    /// Exact accepted Node identity, WireGuard key and independent binding counters.
    pub binding: NodeBinding,
    /// Original server Node, credential incarnation and Account activation identifiers.
    pub registration: RegistrationCondition,
    /// Unchanged canonical source witness retained from shared authentication.
    pub signed_source: SignedSourceBinding,
    /// Real bound runtime, in id, generation, authority-epoch order.
    pub fence: NodeRuntimeFence,
    /// Positive persist-before-send sequence, independent of all other counters.
    pub declaration_seq: u64,
    /// Actual complete supported set, sorted and unique; unknown identifiers grant nothing.
    pub capabilities: Vec<String>,
}

impl RuntimeDeclarationRequest {
    /// Encodes exactly eight fields, preserving the full source and capability set.
    /// # Errors
    /// Refuses invalid bindings, source self-binding, registration, fence, sequence or bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        require(self.scope.nsd_id != [0; 16] && self.scope.network_id != [0; 16])?;
        self.binding.validate()?;
        require(self.declaration_seq > 0)?;
        validate_capabilities(&self.capabilities)?;
        let source = &self.signed_source.binding;
        require(
            source.scope == "nodes"
                && source.served_realm == RealmId::from_bytes(self.scope.network_id)
                && source.recipient == self.binding.identity
                && source.source_node == self.binding.identity,
        )?;
        let signed_source = self.signed_source.canonical()?;
        ensure(
            signed_source.len() <= MAX_SOURCE_BYTES,
            AccountError::Bounds,
        )?;
        let mut out = CborWriter::default();
        out.array(8).uint(1);
        self.scope.write(&mut out);
        self.binding.write(&mut out);
        self.registration.write(&mut out)?;
        out.bytes(&signed_source);
        self.fence.write(&mut out)?;
        out.uint(self.declaration_seq)
            .array(self.capabilities.len());
        for capability in &self.capabilities {
            out.text(capability);
        }
        let bytes = out.into_bytes();
        ensure(
            bytes.len() <= MAX_RUNTIME_DECLARATION_BYTES,
            AccountError::Bounds,
        )?;
        Ok(bytes)
    }

    /// Decodes strict canonical nested arrays and the unchanged signed-source byte string.
    /// # Errors
    /// Refuses unsupported versions, arities, nonminimal encodings, trailing bytes or bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        ensure(
            bytes.len() <= MAX_RUNTIME_DECLARATION_BYTES,
            AccountError::Bounds,
        )?;
        let mut input = reader(bytes, 8)?;
        let scope = MembershipScope::read(&mut input)?;
        let binding = NodeBinding::read(&mut input)?;
        let registration = RegistrationCondition::read(&mut input)?;
        let signed_source = SignedSourceBinding::decode(
            input
                .bytes_up_to(MAX_SOURCE_BYTES)
                .map_err(AccountError::from)?,
        )?;
        let fence = NodeRuntimeFence::read(&mut input)?;
        let declaration_seq = input.uint().map_err(AccountError::from)?;
        let count = input
            .array_up_to(MAX_CAPABILITIES)
            .map_err(AccountError::from)?;
        let mut capabilities = Vec::with_capacity(count);
        for _ in 0..count {
            capabilities.push(
                input
                    .text_up_to(MAX_CAPABILITY_BYTES)
                    .map_err(AccountError::from)?
                    .to_owned(),
            );
        }
        input.finish().map_err(AccountError::from)?;
        let value = Self {
            scope,
            binding,
            registration,
            signed_source,
            fence,
            declaration_seq,
            capabilities,
        };
        require(value.canonical()? == bytes)?;
        Ok(value)
    }

    /// Checks membership, subject and source signature against independently retained trust.
    /// Current enrollment, registration, Account, source and runtime admission remain external.
    /// # Errors
    /// Refuses scope, subject or source issuer/signature disagreement.
    pub fn validate_context(&self, context: &NodeReportContext) -> Result<(), ExchangeError> {
        self.canonical()?;
        if self.scope != context.scope {
            return Err(ExchangeError::Scope);
        }
        if self.binding.identity != context.subject {
            return Err(ExchangeError::Binding);
        }
        self.signed_source.verify(context.authority)?;
        Ok(())
    }

    /// Authenticates the exact operation, full signer, mandatory recipient and nested source.
    /// The caller supplies replay facts and atomically records nonce acceptance externally.
    /// # Errors
    /// Refuses carrier authentication, context mismatch, zero nonce or any contract violation.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        context: &NodeReportContext,
    ) -> Result<Self, ExchangeError> {
        authenticate_request(envelope, expected, context, NODE_RUNTIME_DECLARE)?;
        let request = Self::decode(&envelope.payload)?;
        request.validate_context(context)?;
        Ok(request)
    }
}

fn authenticate_request(
    envelope: &BootstrapEnvelope,
    expected: &EnvelopeExpectation<'_>,
    context: &NodeReportContext,
    operation: &str,
) -> Result<(), ExchangeError> {
    envelope.verify(expected)?;
    require(
        envelope.direction == EnvelopeDirection::Request
            && envelope.kind == operation
            && envelope.signer == context.subject
            && envelope.recipient == Some(context.authority)
            && expected.recipient == context.authority
            && envelope.nonce != [0; 16],
    )?;
    Ok(())
}

/// Complete runtime support declaration for one NSD-issued bind instance.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeDeclarationRequestV2 {
    /// Canonical legacy declaration with the full custody and capability snapshot.
    pub declaration: RuntimeDeclarationRequest,
    /// Nonzero evidence returned by the accepted version-2 bind.
    pub bind_id: Id,
}

impl RuntimeDeclarationRequestV2 {
    /// Encodes exactly `[2, declaration_v1_bytes, bind_id]`.
    /// # Errors
    /// Refuses an invalid declaration, zero bind ID or oversized request.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        require(self.bind_id != [0; 16])?;
        let declaration = self.declaration.canonical()?;
        let mut out = CborWriter::default();
        out.array(3)
            .uint(2)
            .bytes(&declaration)
            .bytes(&self.bind_id);
        let bytes = out.into_bytes();
        ensure(
            bytes.len() <= MAX_RUNTIME_DECLARATION_BYTES,
            AccountError::Bounds,
        )?;
        Ok(bytes)
    }

    /// Decodes an exact canonical version-2 tuple and its enclosed declaration.
    /// # Errors
    /// Refuses wrong versions, arity, malformed bytes, bind ID or bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        let mut input =
            CborReader::new(bytes, MAX_RUNTIME_DECLARATION_BYTES).map_err(AccountError::from)?;
        input.array(3).map_err(AccountError::from)?;
        require(input.uint().map_err(AccountError::from)? == 2)?;
        let declaration = RuntimeDeclarationRequest::decode(
            input
                .bytes_up_to(MAX_RUNTIME_DECLARATION_BYTES)
                .map_err(AccountError::from)?,
        )?;
        let bind_id = input.fixed_bytes().map_err(AccountError::from)?;
        input.finish().map_err(AccountError::from)?;
        require(bind_id != [0; 16])?;
        Ok(Self {
            declaration,
            bind_id,
        })
    }

    /// Authenticates the signed declaration and its nested source witness.
    /// Use [`Self::decide_update`] under the admission writer lock.
    /// # Errors
    /// Refuses carrier, source, context and encoding mismatches.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        context: &NodeReportContext,
    ) -> Result<Self, ExchangeError> {
        authenticate_request(envelope, expected, context, NODE_RUNTIME_DECLARE_V2)?;
        let request = Self::decode(&envelope.payload)?;
        request.declaration.validate_context(context)?;
        Ok(request)
    }

    /// Compares signed evidence against the current live bind selected by the caller.
    /// Admission must use the locked bind for the authenticated scope, subject and fence.
    /// # Errors
    /// Refuses a zero or different bind ID.
    pub fn validate_current_bind(&self, current_bind_id: Id) -> Result<(), ExchangeError> {
        if self.bind_id == [0; 16] || self.bind_id != current_bind_id {
            return Err(ExchangeError::Binding);
        }
        Ok(())
    }

    /// Compares an authenticated declaration with the committed state of the same live bind.
    /// The caller selects the bind and its last accepted v2 receipt under the admission writer.
    /// On advance, commit the receipt and the capability decision atomically.
    /// # Errors
    /// Refuses a bind mismatch, an invalid request, or a stale or conflicting sequence.
    pub fn decide_update(
        &self,
        current_bind_id: Id,
        previous: Option<&RuntimeDeclarationAccepted>,
    ) -> Result<RuntimeDeclarationUpdate, ExchangeError> {
        self.validate_current_bind(current_bind_id)?;
        let accepted = RuntimeDeclarationAccepted::for_request_v2(self)?;
        match previous {
            Some(previous) if *previous == accepted => Ok(RuntimeDeclarationUpdate::Retry),
            Some(previous) if previous.declaration_seq >= accepted.declaration_seq => {
                Err(ExchangeError::DeclarationOrder)
            }
            _ => Ok(RuntimeDeclarationUpdate::Advance(accepted)),
        }
    }
}

/// Decision for an authenticated, bind-scoped runtime declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeDeclarationUpdate {
    /// Commit this receipt with the new capability snapshot.
    Advance(RuntimeDeclarationAccepted),
    /// Return the existing receipt without applying any capability update.
    Retry,
}

/// SHA-256 over the fixed ASCII domain, a zero byte and the complete canonical request.
/// Callers validate canonical request bytes before using this digest for admission.
#[must_use]
pub fn runtime_declaration_digest(payload: &[u8]) -> [u8; 32] {
    domain_digest("ns.node.runtime.declaration.v1", payload)
}

/// Exact committed declaration receipt; carries no token, renewal or policy grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeDeclarationAccepted {
    /// Positive sequence from the accepted request.
    pub declaration_seq: u64,
    /// Domain digest over every byte of the canonical request, including the source signature.
    pub request_digest: [u8; 32],
}

impl RuntimeDeclarationAccepted {
    /// Constructs a receipt for an exact request; the caller must commit before signing success.
    /// # Errors
    /// Refuses an invalid request; does not perform current-authority admission.
    pub fn for_request(request: &RuntimeDeclarationRequest) -> Result<Self, ExchangeError> {
        Ok(Self {
            declaration_seq: request.declaration_seq,
            request_digest: runtime_declaration_digest(&request.canonical()?),
        })
    }

    /// Constructs a receipt whose digest covers the signed version-2 bind ID.
    /// # Errors
    /// Refuses an invalid request. Admission must be committed separately.
    pub fn for_request_v2(request: &RuntimeDeclarationRequestV2) -> Result<Self, ExchangeError> {
        Ok(Self {
            declaration_seq: request.declaration.declaration_seq,
            request_digest: domain_digest("ns.node.runtime.declaration.v2", &request.canonical()?),
        })
    }

    /// Encodes exactly `[1, declaration_seq, request_digest]`.
    /// # Errors
    /// Refuses a zero sequence.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        require(self.declaration_seq > 0)?;
        let mut out = CborWriter::default();
        out.array(3)
            .uint(1)
            .uint(self.declaration_seq)
            .bytes(&self.request_digest);
        Ok(out.into_bytes())
    }

    /// Decodes the exact canonical three-element receipt.
    /// # Errors
    /// Refuses version, arity, width, zero sequence, noncanonical or trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        let mut input = reader(bytes, 3)?;
        let value = Self {
            declaration_seq: input.uint().map_err(AccountError::from)?,
            request_digest: input.fixed_bytes().map_err(AccountError::from)?,
        };
        input.finish().map_err(AccountError::from)?;
        require(value.canonical()? == bytes)?;
        Ok(value)
    }

    /// Correlates sequence and every pending request byte without asserting current authority.
    /// # Errors
    /// Refuses invalid fields or any difference from the retained request.
    pub fn validate_for(&self, pending: &RuntimeDeclarationRequest) -> Result<(), ExchangeError> {
        self.canonical()?;
        require(self == &Self::for_request(pending)?)?;
        Ok(())
    }

    /// Authenticates the pinned issuer, exact operation, mandatory recipient and pending nonce.
    /// Consumers must recheck their current attachment, registration and runtime before acceptance.
    /// # Errors
    /// Refuses carrier/source trust, correlation, sequence or digest disagreement.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        pending: &RuntimeDeclarationRequest,
        pending_nonce: [u8; 16],
    ) -> Result<Self, ExchangeError> {
        authenticate_response(
            envelope,
            expected,
            pending,
            pending_nonce,
            NODE_RUNTIME_DECLARE,
        )?;
        let accepted = Self::decode(&envelope.payload)?;
        accepted.validate_for(pending)?;
        Ok(accepted)
    }

    /// Authenticates and correlates a receipt for the exact pending version-2 request.
    /// The caller also checks that its current local bind still matches the pending request.
    /// # Errors
    /// Refuses carrier, source, nonce, sequence or digest mismatch.
    pub fn from_envelope_v2(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        pending: &RuntimeDeclarationRequestV2,
        pending_nonce: [u8; 16],
    ) -> Result<Self, ExchangeError> {
        authenticate_response(
            envelope,
            expected,
            &pending.declaration,
            pending_nonce,
            NODE_RUNTIME_DECLARE_V2,
        )?;
        let accepted = Self::decode(&envelope.payload)?;
        require(accepted == Self::for_request_v2(pending)?)?;
        Ok(accepted)
    }
}

fn authenticate_response(
    envelope: &BootstrapEnvelope,
    expected: &EnvelopeExpectation<'_>,
    pending: &RuntimeDeclarationRequest,
    pending_nonce: [u8; 16],
    operation: &str,
) -> Result<(), ExchangeError> {
    envelope.verify(expected)?;
    require(
        envelope.direction == EnvelopeDirection::Response
            && envelope.kind == operation
            && envelope.signer == pending.signed_source.binding.nsd
            && envelope.recipient == Some(pending.binding.identity)
            && expected.recipient == pending.binding.identity
            && pending_nonce != [0; 16]
            && envelope.nonce == pending_nonce,
    )?;
    pending.signed_source.verify(envelope.signer)?;
    Ok(())
}
