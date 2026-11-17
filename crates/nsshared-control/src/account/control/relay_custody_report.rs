//! Exact Network payload evidence submitted over the authenticated Node carrier.

mod evidence;
mod response;

pub use evidence::{
    MAX_RELAY_CUSTODY_BINDING_BYTES, MAX_RELAY_CUSTODY_BINDINGS, MAX_RELAY_CUSTODY_DIRECTORY_BYTES,
    RelayCustodyDirectory, RelayCustodySlot, relay_custody_deadline,
    relay_custody_directory_digest,
};
pub use response::{
    MAX_RELAY_CUSTODY_RESPONSE_BYTES, RelayCustodyReportAccepted, RelayCustodyReportFailure,
    RelayCustodyReportOutcome, RelayCustodyReportReason, RelayCustodyReportResponse,
};

use crate::{
    account::{
        AccountError,
        codec::{ensure, reader, require},
        control::{
            BootstrapEnvelope, EnvelopeDirection, EnvelopeExpectation, ExchangeError,
            MembershipScope, NodeReportContext, NodeRuntimeFence, RegistrationCondition,
        },
        node::NodeBinding,
        publication::{MAX_SOURCE_BYTES, SignedSourceBinding},
    },
    service::domain_digest,
};
use nsshared_codec::cbor::{CborReader, CborWriter};
use nsshared_identity::{
    keys::IdentityKey,
    realm::RealmId,
    record::{
        MAX_NETWORK_IDENTITY_PROOF_BYTES, MAX_NETWORK_NODE_RECORD_BYTES, NetworkIdentityProof,
        NetworkNodeRecord,
    },
};

/// Versioned Node control operation, distinct from the strict private root report.
pub const RELAY_CUSTODY_REPORT: &str = "node.relay.custody.report.v1";
/// Authenticated capability for acquisition, independent of cohort activation.
pub const RELAY_PAYLOAD_CUSTODY_CAPABILITY: &str = "relay_payload_custody_v1";
/// Inclusive complete canonical request ceiling.
pub const MAX_RELAY_CUSTODY_REPORT_BYTES: usize = 65_536;

/// Exact durable comparison token, including a terminal predecessor's floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayCustodyVersion {
    /// Nonzero stable custody incarnation, independent of a socket or writer lease.
    pub custody_id: [u8; 16],
    /// Positive revision, increasing across renewals and successor incarnations.
    pub revision: u64,
}
impl RelayCustodyVersion {
    fn write(&self, out: &mut CborWriter) -> Result<(), AccountError> {
        require(self.custody_id != [0; 16] && self.revision > 0)?;
        out.array(2).bytes(&self.custody_id).uint(self.revision);
        Ok(())
    }
    fn read(input: &mut CborReader<'_>) -> Result<Self, AccountError> {
        input.array(2)?;
        Ok(Self {
            custody_id: input.fixed_bytes()?,
            revision: input.uint()?,
        })
    }
}

/// A serialized compare-and-set condition; never an assertion of current authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayCustodyCondition {
    /// No prior owner custody or anti-replay floor may exist.
    FirstAcquisition,
    /// Match both fields of the current version, even when terminal.
    Expected(RelayCustodyVersion),
}
impl RelayCustodyCondition {
    fn write(&self, out: &mut CborWriter) -> Result<(), AccountError> {
        match self {
            Self::FirstAcquisition => {
                out.null();
                Ok(())
            }
            Self::Expected(version) => version.write(out),
        }
    }
    fn read(input: &mut CborReader<'_>) -> Result<Self, AccountError> {
        if input.take_null() {
            Ok(Self::FirstAcquisition)
        } else {
            Ok(Self::Expected(RelayCustodyVersion::read(input)?))
        }
    }
}

/// Bounded signed witnesses. Only a consumer transaction can grant durable custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayCustodyReportRequest {
    /// Exact provisioned logical NSD and Network IDs.
    pub scope: MembershipScope,
    /// Current accepted root identity, WireGuard key and root generation.
    pub binding: NodeBinding,
    /// Exact current enrollment, credential and activation.
    pub registration: RegistrationCondition,
    /// Original independently authenticated source witness.
    pub signed_source: SignedSourceBinding,
    /// Admission-time runtime and authority fence.
    pub fence: NodeRuntimeFence,
    /// Unchanged root authorization for this Network's derived identity.
    pub proof: NetworkIdentityProof,
    /// Exact derived-signed Network envelope, with independent record generation.
    pub record: NetworkNodeRecord,
    /// Installed publication reference and signed matching-slot witnesses.
    pub directory: RelayCustodyDirectory,
    /// First acquisition or exact expected durable version.
    pub condition: RelayCustodyCondition,
}
impl RelayCustodyReportRequest {
    fn write_fields(&self, out: &mut CborWriter) -> Result<(), ExchangeError> {
        require(self.scope.nsd_id != [0; 16] && self.scope.network_id != [0; 16])?;
        self.binding.validate()?;
        let source = &self.signed_source.binding;
        let realm = RealmId::from_bytes(self.scope.network_id);
        let derived = IdentityKey::from_bytes(self.record.record().identity())
            .map_err(|_| AccountError::Field)?;
        require(
            source.scope == "nodes"
                && source.served_realm == realm
                && source.recipient == self.binding.identity
                && source.source_node == self.binding.identity
                && self.record.record().wg_key() == &self.binding.wg_key,
        )?;
        self.proof
            .verify_for(self.binding.identity, realm, derived)
            .map_err(|_| AccountError::Field)?;
        self.record
            .verify_for(realm)
            .map_err(|_| AccountError::Field)?;
        let source = self.signed_source.canonical()?;
        ensure(source.len() <= MAX_SOURCE_BYTES, AccountError::Bounds)?;
        out.uint(1);
        self.scope.write(out);
        self.binding.write(out);
        self.registration.write(out)?;
        out.bytes(&source);
        self.fence.write(out)?;
        out.bytes(self.proof.as_bytes())
            .bytes(self.record.as_bytes())
            .bytes(&self.directory.canonical()?);
        self.condition.write(out)?;
        Ok(())
    }

    /// Digest all logical fields, excluding the derived digest and carrier nonce.
    /// # Errors
    /// Refuses invalid joins, fields or component bounds.
    pub fn request_digest(&self) -> Result<[u8; 32], ExchangeError> {
        let mut out = CborWriter::default();
        out.array(10);
        self.write_fields(&mut out)?;
        Ok(domain_digest(
            "ns.node.relay.custody.report.v1",
            &out.into_bytes(),
        ))
    }

    /// Digest exact source, proof, Network envelope and installed directory witnesses.
    /// # Errors
    /// Refuses invalid constructed source or directory fields.
    pub fn evidence_digest(&self) -> Result<[u8; 32], ExchangeError> {
        let mut out = CborWriter::default();
        out.array(5)
            .uint(1)
            .bytes(&self.signed_source.canonical()?)
            .bytes(self.proof.as_bytes())
            .bytes(self.record.as_bytes())
            .bytes(&self.directory.canonical()?);
        Ok(domain_digest(
            "ns.node.relay.custody.evidence.v1",
            &out.into_bytes(),
        ))
    }

    /// Encode the exact eleven-field request, deriving its wire idempotency digest.
    /// # Errors
    /// Refuses invalid joins, fields or the aggregate size ceiling.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        let mut out = CborWriter::default();
        out.array(11);
        self.write_fields(&mut out)?;
        out.bytes(&self.request_digest()?);
        let bytes = out.into_bytes();
        ensure(
            bytes.len() <= MAX_RELAY_CUSTODY_REPORT_BYTES,
            AccountError::Bounds,
        )?;
        Ok(bytes)
    }

    /// Decode strict canonical fields and verify both immutable Network signatures.
    /// # Errors
    /// Refuses wrong encoding/version/digest, joins, nested signatures or size bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        ensure(
            bytes.len() <= MAX_RELAY_CUSTODY_REPORT_BYTES,
            AccountError::Bounds,
        )?;
        let mut input = reader(bytes, 11)?;
        let scope = MembershipScope::read(&mut input)?;
        let binding = NodeBinding::read(&mut input)?;
        let registration = RegistrationCondition::read(&mut input)?;
        let signed_source = SignedSourceBinding::decode(
            input
                .bytes_up_to(MAX_SOURCE_BYTES)
                .map_err(AccountError::from)?,
        )?;
        let fence = NodeRuntimeFence::read(&mut input)?;
        let proof = NetworkIdentityProof::decode(
            input
                .bytes_up_to(MAX_NETWORK_IDENTITY_PROOF_BYTES)
                .map_err(AccountError::from)?,
        )
        .map_err(|_| AccountError::Field)?;
        let record = NetworkNodeRecord::decode(
            input
                .bytes_up_to(MAX_NETWORK_NODE_RECORD_BYTES)
                .map_err(AccountError::from)?,
        )
        .map_err(|_| AccountError::Field)?;
        let directory = RelayCustodyDirectory::decode(
            input
                .bytes_up_to(MAX_RELAY_CUSTODY_DIRECTORY_BYTES)
                .map_err(AccountError::from)?,
        )?;
        let condition = RelayCustodyCondition::read(&mut input)?;
        let digest: [u8; 32] = input.fixed_bytes().map_err(AccountError::from)?;
        input.finish().map_err(AccountError::from)?;
        let value = Self {
            scope,
            binding,
            registration,
            signed_source,
            fence,
            proof,
            record,
            directory,
            condition,
        };
        require(value.request_digest()? == digest && value.canonical()? == bytes)?;
        Ok(value)
    }

    /// Verify exact independently retained source/root/scope trust, without DB admission.
    /// # Errors
    /// Refuses wrong scope, root, source signature or structurally invalid evidence.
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

    /// Authenticate the exact operation and mandatory configured NSD recipient.
    /// # Errors
    /// Refuses wrong carrier, nonce, subject, source or request bytes.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        context: &NodeReportContext,
    ) -> Result<Self, ExchangeError> {
        envelope.verify(expected)?;
        require(
            envelope.direction == EnvelopeDirection::Request
                && envelope.kind == RELAY_CUSTODY_REPORT
                && envelope.signer == context.subject
                && envelope.recipient == Some(context.authority)
                && expected.recipient == context.authority
                && envelope.nonce != [0; 16],
        )?;
        let request = Self::decode(&envelope.payload)?;
        request.validate_context(context)?;
        Ok(request)
    }
}
