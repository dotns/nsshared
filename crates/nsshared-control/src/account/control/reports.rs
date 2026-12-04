//! Pure observations and authenticated report operation dispatch.
mod build_capabilities;
mod component_report;
mod fenced_gateway;
mod lease_renewal;
mod node;
mod node_liveness_refusal;
mod node_observations;
mod node_posture;
pub use build_capabilities::*;
pub use component_report::*;
pub use fenced_gateway::*;
pub use lease_renewal::*;
pub use node::*;
pub use node_liveness_refusal::*;
pub use node_observations::*;
pub use node_posture::*;

use crate::{
    account::AccountError, account::MAX_BYTES, account::codec::bounded, account::codec::data_text,
    account::codec::read_optional_text, account::codec::read_optional_uint,
    account::codec::read_texts, account::codec::reader, account::codec::require,
    account::codec::write_optional_text, account::codec::write_optional_uint,
    account::codec::write_text_sequence, account::codec::write_texts,
    account::control::BootstrapEnvelope, account::control::EnvelopeDirection,
    account::control::EnvelopeExpectation, account::control::exchange::*,
    account::control::methods::*, account::edge::EdgeMaterialAck,
    account::edge::EdgeServiceRequest, account::edge::EdgeServiceResponse,
    account::edge::MAX_EDGE_ITEMS, account::limits::MAX_TEXT_BYTES, account::usage::UsageAnswer,
    account::usage::UsageReport,
};
use nsshared_codec::{cbor::CborReader, cbor::CborWriter};

/// Process liveness observations, never authorization or applied-policy evidence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeartbeatRequest {
    /// Gateway-minted unique pending request id.
    pub request_id: [u8; 16],
    /// Process uptime in seconds.
    pub uptime_seconds: u64,
    /// Supplied IP literals, preserving order and valid empty distinctly.
    pub local_ips: Vec<String>,
    /// Last observed diagnostic policy counter, absent until received.
    pub policy_version: Option<u64>,
}
impl HeartbeatRequest {
    /// Encodes bounded observations without interpreting policy authority.
    /// # Errors
    /// Refuses invalid IP literals, text or list bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        require(
            self.local_ips
                .iter()
                .all(|value| value.parse::<std::net::IpAddr>().is_ok()),
        )?;
        let mut out = CborWriter::default();
        out.array(5)
            .uint(1)
            .bytes(&self.request_id)
            .uint(self.uptime_seconds);
        write_text_sequence(&mut out, &self.local_ips, data_text)?;
        write_optional_uint(&mut out, self.policy_version);
        bounded(out.into_bytes())
    }
    /// Decodes exact canonical heartbeat bytes.
    /// # Errors
    /// Refuses malformed, noncanonical or oversized values.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = reader(bytes, 5)?;
        let value = Self {
            request_id: input.fixed_bytes()?,
            uptime_seconds: input.uint()?,
            local_ips: read_texts(&mut input, MAX_TEXT_BYTES)?,
            policy_version: read_optional_uint(&mut input)?,
        };
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
}
/// Exact heartbeat receipt and optional inert feature observations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HeartbeatResponse {
    /// Echo of the exact pending request id.
    pub request_id: [u8; 16],
    /// Ordered unique feature tokens; unknown tokens remain inert data.
    pub features: Vec<String>,
}
impl HeartbeatResponse {
    /// Encodes a receipt without creating permissions.
    /// # Errors
    /// Refuses invalid feature text, ordering or bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let mut out = CborWriter::default();
        out.array(3).uint(1).bytes(&self.request_id);
        write_texts(&mut out, &self.features, data_text)?;
        bounded(out.into_bytes())
    }
    /// Decodes canonical receipt bytes.
    /// # Errors
    /// Refuses malformed or noncanonical input.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = reader(bytes, 3)?;
        let value = Self {
            request_id: input.fixed_bytes()?,
            features: read_texts(&mut input, MAX_TEXT_BYTES)?,
        };
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
    /// Correlates an authenticated receipt with its retained request.
    /// # Errors
    /// Refuses invalid content or a different request id.
    pub fn validate_for(&self, pending: &HeartbeatRequest) -> Result<(), AccountError> {
        self.canonical()?;
        pending.canonical()?;
        require(self.request_id == pending.request_id)
    }
}
/// Nonsecret certificate activation observations; never material-fetch authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayCertificateObservation {
    /// Exact certificate reference observation.
    pub id: String,
    /// Ordered unique covered hostnames.
    pub hostnames: Vec<String>,
    /// Opaque issuer observation, empty with the fingerprint on refusal.
    pub issuer: String,
    /// Observed certificate expiry in Unix seconds.
    pub not_after_seconds: u64,
    /// Opaque fingerprint observation, empty with the issuer on refusal.
    pub fingerprint: String,
    /// Optional positive activation generation.
    pub ack_generation: Option<u64>,
    /// Optional explicit error code.
    pub last_error: Option<String>,
}
impl GatewayCertificateObservation {
    fn write(&self, out: &mut CborWriter) -> Result<(), AccountError> {
        data_text(&self.id)?;
        let refusal_without_metadata = self.issuer.is_empty()
            && self.fingerprint.is_empty()
            && self.ack_generation.is_none()
            && self.last_error.is_some();
        if !refusal_without_metadata {
            data_text(&self.issuer)?;
            data_text(&self.fingerprint)?;
        }
        require(self.ack_generation.is_none_or(|value| value > 0))?;
        out.array(7).text(&self.id);
        write_texts(out, &self.hostnames, data_text)?;
        out.text(&self.issuer)
            .uint(self.not_after_seconds)
            .text(&self.fingerprint);
        write_optional_uint(out, self.ack_generation);
        write_optional_text(out, self.last_error.as_deref(), data_text)
    }
    fn read(input: &mut CborReader<'_>) -> Result<Self, AccountError> {
        input.array(7)?;
        Ok(Self {
            id: input.text_up_to(MAX_TEXT_BYTES)?.into(),
            hostnames: read_texts(input, MAX_TEXT_BYTES)?,
            issuer: input.text_up_to(MAX_TEXT_BYTES)?.into(),
            not_after_seconds: input.uint()?,
            fingerprint: input.text_up_to(MAX_TEXT_BYTES)?.into(),
            ack_generation: read_optional_uint(input)?,
            last_error: read_optional_text(input, MAX_TEXT_BYTES)?,
        })
    }
}
/// Gateway-local observations, distinct from accepted Node records and grants.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayReport {
    /// Gateway-minted unique pending observation id.
    pub request_id: [u8; 16],
    /// Optional exact software version.
    pub software_version: Option<String>,
    /// Optional exact source revision.
    pub source_revision: Option<String>,
    /// Legacy connection-count observation; absent means unknown, not zero.
    pub connections: Option<u32>,
    /// Optional local service termination intent.
    pub terminate_enabled: Option<bool>,
    /// Optional observed public HTTP port.
    pub public_http_port: Option<u16>,
    /// Optional observed internal HTTP port.
    pub internal_http_port: Option<u16>,
    /// Public ingress DNS name or IP literal, independent of WG transport.
    pub public_host: Option<String>,
    /// Current local drain intent.
    pub draining: bool,
    /// Existing enrollment capability syntax, without grants.
    pub capabilities: Vec<String>,
    /// Ordered unique declared ingress scopes.
    pub public_ingress_scopes: Vec<String>,
    /// Nonsecret activation observations in supplied order.
    pub certificates: Vec<GatewayCertificateObservation>,
    /// Optional exact Exit observation; absence cannot withdraw a confirmation.
    pub exit_installation: Option<crate::account::subnet::ExitInstallObservation>,
    /// Optional build capability observation. `None` encodes schema 2, `Some` schema 3.
    pub build_capabilities: Option<BuildCapabilities>,
}
impl GatewayReport {
    /// Encodes observations, preserving missing values distinctly.
    ///
    /// Without build capabilities the bytes are the 14-element schema-2 form; with them,
    /// the 15-element schema-3 form appends `[capability_version, features]`.
    /// # Errors
    /// Refuses invalid ports, text, capabilities, build capabilities or collection bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        require(self.certificates.len() <= MAX_EDGE_ITEMS)?;
        crate::account::node::enrollment::validate_capabilities(&self.capabilities)
            .map_err(|_| AccountError::Field)?;
        require(self.public_http_port != Some(0) && self.internal_http_port != Some(0))?;
        if let Some(host) = self.public_host.as_deref() {
            if let Some(address) = host
                .strip_prefix('[')
                .and_then(|value| value.strip_suffix(']'))
            {
                let parsed: std::net::Ipv6Addr =
                    address.parse().map_err(|_| AccountError::Field)?;
                require(parsed.to_string() == address)?;
            } else {
                crate::account::codec::hostname(host)?;
            }
        }
        let mut out = CborWriter::default();
        if self.build_capabilities.is_some() {
            out.array(15).uint(3);
        } else {
            out.array(14).uint(2);
        }
        out.bytes(&self.request_id);
        write_optional_text(&mut out, self.software_version.as_deref(), data_text)?;
        write_optional_text(&mut out, self.source_revision.as_deref(), data_text)?;
        write_optional_uint(&mut out, self.connections.map(u64::from));
        if let Some(value) = self.terminate_enabled {
            out.boolean(value);
        } else {
            out.null();
        }
        write_optional_uint(&mut out, self.public_http_port.map(u64::from));
        write_optional_uint(&mut out, self.internal_http_port.map(u64::from));
        out.boolean(self.draining);
        write_texts(&mut out, &self.capabilities, data_text)?;
        write_texts(&mut out, &self.public_ingress_scopes, data_text)?;
        out.array(self.certificates.len());
        for value in &self.certificates {
            value.write(&mut out)?;
        }
        write_optional_text(&mut out, self.public_host.as_deref(), data_text)?;
        if let Some(observation) = &self.exit_installation {
            out.bytes(&observation.canonical()?);
        } else {
            out.null();
        }
        if let Some(build) = &self.build_capabilities {
            build.write(&mut out)?;
        }
        bounded(out.into_bytes())
    }
    /// Decodes canonical gateway observations with bounds before allocation.
    ///
    /// Accepts exactly the schema-2 (14 elements) and schema-3 (15 elements) forms.
    /// # Errors
    /// Refuses malformed fields, overflows or noncanonical input.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        let arity = input.array_up_to(15)?;
        let schema = input.uint()?;
        require((arity, schema) == (14, 2) || (arity, schema) == (15, 3))?;
        let request_id = input.fixed_bytes()?;
        let software_version = read_optional_text(&mut input, MAX_TEXT_BYTES)?;
        let source_revision = read_optional_text(&mut input, MAX_TEXT_BYTES)?;
        let connections = read_optional_uint(&mut input)?
            .map(u32::try_from)
            .transpose()
            .map_err(|_| AccountError::Field)?;
        let terminate_enabled = if input.take_null() {
            None
        } else {
            Some(input.boolean()?)
        };
        let public_http_port = read_optional_uint(&mut input)?
            .map(u16::try_from)
            .transpose()
            .map_err(|_| AccountError::Field)?;
        let internal_http_port = read_optional_uint(&mut input)?
            .map(u16::try_from)
            .transpose()
            .map_err(|_| AccountError::Field)?;
        let draining = input.boolean()?;
        let capabilities = read_texts(&mut input, MAX_TEXT_BYTES)?;
        let public_ingress_scopes = read_texts(&mut input, MAX_TEXT_BYTES)?;
        let count = input.array_up_to(MAX_EDGE_ITEMS)?;
        let certificates = (0..count)
            .map(|_| GatewayCertificateObservation::read(&mut input))
            .collect::<Result<_, _>>()?;
        let public_host = read_optional_text(&mut input, MAX_TEXT_BYTES)?;
        let exit_installation = if input.take_null() {
            None
        } else {
            Some(crate::account::subnet::ExitInstallObservation::decode(
                input.bytes_up_to(MAX_BYTES)?,
            )?)
        };
        let build_capabilities = if schema == 3 {
            Some(BuildCapabilities::read(&mut input)?)
        } else {
            None
        };
        input.finish()?;
        let value = Self {
            request_id,
            software_version,
            source_revision,
            connections,
            terminate_enabled,
            public_http_port,
            internal_http_port,
            public_host,
            exit_installation,
            draining,
            capabilities,
            public_ingress_scopes,
            certificates,
            build_capabilities,
        };
        value.canonical()?;
        Ok(value)
    }
}
/// Operational receipt with separate exact Exit acceptance and next observation challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayReportResponse {
    /// Exact pending request id.
    pub request_id: [u8; 16],
    /// Exact accepted observation digest; health success alone is no Exit ACK.
    pub accepted_exit_installation: Option<[u8; 32]>,
    /// Next retained context; receiving it does not confirm installation.
    pub exit_challenge: Option<crate::account::subnet::ExitInstallContext>,
}
impl GatewayReportResponse {
    /// Encodes health receipt, independent Exit acceptance and optional challenge.
    /// # Errors
    /// Refuses an invalid nested challenge or excessive size.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let mut out = CborWriter::default();
        out.array(4).uint(2).bytes(&self.request_id);
        if let Some(digest) = self.accepted_exit_installation {
            out.bytes(&digest);
        } else {
            out.null();
        }
        if let Some(context) = &self.exit_challenge {
            out.bytes(&context.canonical()?);
        } else {
            out.null();
        }
        bounded(out.into_bytes())
    }
    /// Decodes only the clean-break exact response form.
    /// # Errors
    /// Refuses malformed, retired, extended or invalid fields.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        input.array(4)?;
        require(input.uint()? == 2)?;
        let request_id = input.fixed_bytes()?;
        let accepted_exit_installation = if input.take_null() {
            None
        } else {
            Some(input.fixed_bytes()?)
        };
        let exit_challenge = if input.take_null() {
            None
        } else {
            Some(crate::account::subnet::ExitInstallContext::decode(
                input.bytes_up_to(MAX_BYTES)?,
            )?)
        };
        input.finish()?;
        let value = Self {
            request_id,
            accepted_exit_installation,
            exit_challenge,
        };
        value.canonical()?;
        Ok(value)
    }
    /// Correlates the exact health request and independently accepted Exit content.
    /// # Errors
    /// Refuses request mismatch, missing observation or wrong accepted digest.
    pub fn validate_for(&self, pending: &GatewayReport) -> Result<(), AccountError> {
        self.canonical()?;
        pending.canonical()?;
        require(self.request_id == pending.request_id)?;
        if let Some(digest) = self.accepted_exit_installation {
            let Some(observation) = &pending.exit_installation else {
                return Err(AccountError::Field);
            };
            require(digest == observation.digest()?)?;
        }
        Ok(())
    }
}
/// Authority receipt of an exact material installation or rejection report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MaterialStatusResponse {
    /// Exact echoed report; a rejection does not become installation.
    pub report: EdgeMaterialAck,
}
impl MaterialStatusResponse {
    /// Encodes the exact accepted report without private configuration.
    /// # Errors
    /// Refuses invalid material/scope fields or oversized values.
    pub fn canonical(&self) -> Result<Vec<u8>, AccountError> {
        let mut out = CborWriter::default();
        out.array(2).uint(1).bytes(&self.report.canonical()?);
        bounded(out.into_bytes())
    }
    /// Decodes one exact material status receipt.
    /// # Errors
    /// Refuses malformed, noncanonical or invalid nested report bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = reader(bytes, 2)?;
        let value = Self {
            report: EdgeMaterialAck::decode(input.bytes_up_to(MAX_BYTES)?)?,
        };
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
    /// Matches realm, scope, request id, material reference, generation and status.
    /// # Errors
    /// Refuses any difference from the exact pending report.
    pub fn validate_for(&self, pending: &EdgeMaterialAck) -> Result<(), AccountError> {
        self.canonical()?;
        pending.canonical()?;
        require(&self.report == pending)
    }
}

/// Retained report operations, without a runtime dispatcher or private payloads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlReportOperation {
    /// Process heartbeat.
    Heartbeat,
    /// Scoped ordinary Node heartbeat.
    NodeHeartbeat,
    /// Scoped ordinary Node disconnect.
    NodeDisconnect,
    /// Complete ordinary Node device posture.
    NodePosture,
    /// Gateway observations.
    Gateway,
    /// Existing complete M6 service and local Exit floor.
    Services,
    /// Immutable service or relay usage part.
    Usage,
    /// Exact material installation status.
    MaterialStatus,
}
impl ControlReportOperation {
    /// Selects one known operation; no unknown-operation fallback exists.
    /// # Errors
    /// Refuses names outside this report contract.
    pub fn parse(name: &str) -> Result<Self, AccountError> {
        match name {
            NODE_POSTURE => Ok(Self::NodePosture),
            NODE_HEARTBEAT => Ok(Self::NodeHeartbeat),
            MACHINE_DISCONNECT => Ok(Self::NodeDisconnect),
            MACHINE_HEARTBEAT => Ok(Self::Heartbeat),
            GATEWAY_REPORT => Ok(Self::Gateway),
            GATEWAY_SERVICES_REPORT => Ok(Self::Services),
            GATEWAY_USAGE_REPORT => Ok(Self::Usage),
            GATEWAY_MATERIAL_STATUS => Ok(Self::MaterialStatus),
            _ => Err(AccountError::Field),
        }
    }
    /// Exact signed operation identifier, defined in the shared exchange constants.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Heartbeat => MACHINE_HEARTBEAT,
            Self::NodeHeartbeat => NODE_HEARTBEAT,
            Self::NodePosture => NODE_POSTURE,
            Self::NodeDisconnect => MACHINE_DISCONNECT,
            Self::Gateway => GATEWAY_REPORT,
            Self::Services => GATEWAY_SERVICES_REPORT,
            Self::Usage => GATEWAY_USAGE_REPORT,
            Self::MaterialStatus => GATEWAY_MATERIAL_STATUS,
        }
    }
    /// Validates a canonical request or response payload without transport or I/O.
    /// # Errors
    /// Refuses malformed bytes or a payload outside the selected operation form.
    pub fn validate_payload(
        self,
        direction: EnvelopeDirection,
        bytes: &[u8],
    ) -> Result<(), AccountError> {
        match (self, direction) {
            (Self::NodePosture, EnvelopeDirection::Request) => {
                NodePostureRequest::decode(bytes)?;
            }
            (Self::NodePosture, EnvelopeDirection::Response) => {
                NodePostureResponse::decode(bytes)?;
            }
            (Self::NodeHeartbeat, EnvelopeDirection::Request) => {
                NodeHeartbeatRequest::decode(bytes)?;
            }
            (Self::NodeHeartbeat, EnvelopeDirection::Response) => {
                NodeHeartbeatResponse::decode(bytes)?;
            }
            (Self::NodeDisconnect, EnvelopeDirection::Request) => {
                NodeDisconnectRequest::decode(bytes)?;
            }
            (Self::NodeDisconnect, EnvelopeDirection::Response) => {
                NodeDisconnectResponse::decode(bytes)?;
            }
            (Self::Heartbeat, EnvelopeDirection::Request) => {
                HeartbeatRequest::decode(bytes)?;
            }
            (Self::Heartbeat, EnvelopeDirection::Response) => {
                HeartbeatResponse::decode(bytes)?;
            }
            (Self::Gateway, EnvelopeDirection::Request) => {
                FencedGatewayReportRequest::decode(bytes)?;
            }
            (Self::Gateway, EnvelopeDirection::Response) => {
                FencedGatewayReportResponse::decode(bytes)?;
            }
            (Self::Services, EnvelopeDirection::Request) => {
                require(EdgeServiceRequest::decode(bytes)?.body.kind() == 1)?;
            }
            (Self::Services, EnvelopeDirection::Response) => {
                require(EdgeServiceResponse::decode(bytes)?.body_kind == 1)?;
            }
            (Self::Usage, EnvelopeDirection::Request) => {
                UsageReport::decode(bytes).map_err(|_| AccountError::Field)?;
            }
            (Self::Usage, EnvelopeDirection::Response) => {
                UsageAnswer::decode(bytes).map_err(|_| AccountError::Field)?;
            }
            (Self::MaterialStatus, EnvelopeDirection::Request) => {
                EdgeMaterialAck::decode(bytes)?;
            }
            (Self::MaterialStatus, EnvelopeDirection::Response) => {
                MaterialStatusResponse::decode(bytes)?;
            }
        }
        Ok(())
    }
    /// Authenticates the carrier before checking its report payload form.
    /// Node and gateway operations require [`NodeReportContext::validate_envelope`] instead.
    /// # Errors
    /// Refuses trust, expected direction/operation/recipient or invalid payloads.
    pub fn validate_envelope(
        self,
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
    ) -> Result<(), ExchangeError> {
        envelope.verify(expected)?;
        // Node and gateway operations require the persisted membership context API.
        if matches!(
            self,
            Self::NodeHeartbeat | Self::NodeDisconnect | Self::NodePosture | Self::Gateway
        ) {
            return Err(ExchangeError::Scope);
        }
        if envelope.kind != self.as_str() {
            return Err(crate::account::control::BootstrapError::Kind.into());
        }
        self.validate_payload(envelope.direction, &envelope.payload)?;
        if envelope.direction == EnvelopeDirection::Request {
            match self {
                Self::Services => require(
                    EdgeServiceRequest::decode(&envelope.payload)?.publisher == envelope.signer,
                )?,
                Self::Usage => require(
                    UsageReport::decode(&envelope.payload)
                        .map_err(|_| AccountError::Field)?
                        .reporter
                        == envelope.signer,
                )?,
                _ => {}
            }
        }
        Ok(())
    }
}
