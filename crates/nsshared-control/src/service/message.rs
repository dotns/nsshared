//! Strongly typed service-control messages. The raw CBOR value is private.

use super::contract::{Digest, Id, Identity, ReportContent, ServiceRef, StreamAttestationRef};
use super::snapshot::PublisherIncarnation;

/// Signed acquire refusal for an authorized successor awaiting confirmation.
pub const PUBLISHER_NOT_READY: &str = "publisher-not-ready";

/// The bound consumer runtime accepts a `publisher-not-ready` refusal that
/// carries its successor head ([`MessageBody::PublisherNotReady`]).
///
/// NSD sends a carried successor only to a runtime whose authenticated
/// Service session holds this capability alongside `service_control.v1` and
/// `service_snapshot.v3`. Without it the refusal stays the bare error.
pub const SUCCESSOR_HEAD_CAPABILITY: &str = "service_successor_head.v1";
/// The authenticated runtime supports long Service grants and runtime leases.
pub const LONG_LEASE_CAPABILITY: &str = "service_lease_long.v1";
/// The decoding authority supports bind-instance evidence for long Service leases.
pub const RUNTIME_BIND_V2_CAPABILITY: &str = "service_runtime_bind.v2";
/// Signed `info.get` status indicating a temporary gap in current Service authority.
pub const SERVICE_AUTHORITY_NOT_CURRENT_CAPABILITY: &str = "service_authority_not_current.v1";
/// The authority on this bound stream accepts one runtime declaration per stream.
///
/// Advertised in the signed `info.get` capability list of the same stream.
/// Later long lease requests and Node heartbeats on that stream carry a
/// [`StreamAttestationRef`] instead of replaying the declaration.
pub const STREAM_ATTESTATION_CAPABILITY: &str = "service_stream_attestation.v1";
/// Signed refusal: the bound stream holds no attestation matching the request reference.
pub const STREAM_NOT_ATTESTED: &str = "stream-not-attested";
/// Signed refusal: the referenced stream attestation no longer names the current
/// bind or its last committed declaration.
pub const STREAM_ATTESTATION_STALE: &str = "stream-attestation-stale";
/// The authority accepts a `lease.acquire` with several Services and answers
/// it with per-Service results ([`MessageBody::LeaseResults`]).
///
/// Advertised in the signed `info.get` capability list. Without it, a caller
/// sends exactly one Service per `lease.acquire`.
pub const LEASE_BATCH_CAPABILITY: &str = "service_lease_batch.v1";
/// Largest number of Services in one `lease.acquire` and its `lease.results`.
pub const MAX_LEASE_BATCH: usize = 16;
/// A Service whose own renewal time falls within this window after a batch's
/// renewal time joins that batch early, in milliseconds.
///
/// It equals the largest renewal delay (30 seconds), so after one batch every
/// Service of the group shares one renewal time.
pub const LEASE_BATCH_WINDOW_MS: u64 = 30_000;

/// Every message kind in schema 1. Unknown kinds are rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MessageKind {
    /// Read the current runtime floor without taking authority.
    RuntimeFloor,
    /// Return the current runtime floor.
    RuntimeFloorResult,
    /// Bind a daemon runtime to current authority.
    RuntimeBind,
    /// Return the current authority epoch.
    RuntimeBindResult,
    /// Bind a runtime and request bind-instance evidence.
    RuntimeBindV2,
    /// Return the epoch and bind-instance evidence.
    RuntimeBindResultV2,
    /// Open a new stream session.
    SessionOpen,
    /// Confirm a stream session.
    SessionOpenResult,
    /// Read the accepted report head.
    ReportHead,
    /// Return the report head.
    ReportHeadResult,
    /// Replace the full declaration catalogue.
    ReportReplace,
    /// Confirm the accepted report.
    ReportAccepted,
    /// Deliver a full recipient snapshot.
    SnapshotPush,
    /// Acknowledge configured phases.
    SnapshotAck,
    /// Prove the publisher listener is installed closed.
    ListenerReady,
    /// Refresh a publisher grant.
    LeaseRefresh,
    /// Acquire consumer use leases.
    LeaseAcquire,
    /// Return one service use lease result.
    LeaseResult,
    /// Return one consumer lease result per Service of a batched acquire.
    LeaseResults,
    /// Return a fully bound port decision.
    PortResult,
    /// Cancel a proposal with a durable terminal fence.
    PortCancel,
    /// Query one exact proposal.
    PortQuery,
    /// Return a proposal state.
    PortQueryResult,
    /// Explicitly request another allocation round.
    ServiceRetryPort,
    /// Return a stable error code.
    Error,
}

impl MessageKind {
    /// The stable wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RuntimeFloor => "runtime.floor",
            Self::RuntimeFloorResult => "runtime.floor.result",
            Self::RuntimeBind => "runtime.bind",
            Self::RuntimeBindResult => "runtime.bind.result",
            Self::RuntimeBindV2 => "runtime.bind.v2",
            Self::RuntimeBindResultV2 => "runtime.bind.result.v2",
            Self::SessionOpen => "session.open",
            Self::SessionOpenResult => "session.open.result",
            Self::ReportHead => "report.head",
            Self::ReportHeadResult => "report.head.result",
            Self::ReportReplace => "report.replace",
            Self::ReportAccepted => "report.accepted",
            Self::SnapshotPush => "snapshot.push",
            Self::SnapshotAck => "snapshot.ack",
            Self::ListenerReady => "listener.ready",
            Self::LeaseRefresh => "lease.refresh",
            Self::LeaseAcquire => "lease.acquire",
            Self::LeaseResult => "lease.result",
            Self::LeaseResults => "lease.results",
            Self::PortResult => "port.result",
            Self::PortCancel => "port.cancel",
            Self::PortQuery => "port.query",
            Self::PortQueryResult => "port.query.result",
            Self::ServiceRetryPort => "service.retry-port",
            Self::Error => "error",
        }
    }
}

impl TryFrom<&str> for MessageKind {
    type Error = super::contract::ContractError;

    fn try_from(kind: &str) -> Result<Self, super::contract::ContractError> {
        Ok(match kind {
            "runtime.floor" => Self::RuntimeFloor,
            "runtime.floor.result" => Self::RuntimeFloorResult,
            "runtime.bind" => Self::RuntimeBind,
            "runtime.bind.result" => Self::RuntimeBindResult,
            "runtime.bind.v2" => Self::RuntimeBindV2,
            "runtime.bind.result.v2" => Self::RuntimeBindResultV2,
            "session.open" => Self::SessionOpen,
            "session.open.result" => Self::SessionOpenResult,
            "report.head" => Self::ReportHead,
            "report.head.result" => Self::ReportHeadResult,
            "report.replace" => Self::ReportReplace,
            "report.accepted" => Self::ReportAccepted,
            "snapshot.push" => Self::SnapshotPush,
            "snapshot.ack" => Self::SnapshotAck,
            "listener.ready" => Self::ListenerReady,
            "lease.refresh" => Self::LeaseRefresh,
            "lease.acquire" => Self::LeaseAcquire,
            "lease.result" => Self::LeaseResult,
            "lease.results" => Self::LeaseResults,
            "port.result" => Self::PortResult,
            "port.cancel" => Self::PortCancel,
            "port.query" => Self::PortQuery,
            "port.query.result" => Self::PortQueryResult,
            "service.retry-port" => Self::ServiceRetryPort,
            "error" => Self::Error,
            _ => return Err(super::contract::ContractError::UnsupportedField),
        })
    }
}

/// Runtime recovery proof sent during bootstrap bind.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeBind {
    /// True only when the local generation was lost and floor was read.
    pub recovery: bool,
    /// Observed server generation when recovering.
    pub observed_generation: Option<u64>,
    /// Observed runtime ID when recovering.
    pub observed_runtime_id: Option<Id>,
    /// Explicit local-owner recovery approval; never implied by floor alone.
    pub owner_recovery: bool,
}

/// Current authority epoch and NSD-issued evidence of the exact committed bind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeBindResultV2 {
    /// Positive epoch, equal to the response header.
    pub authority_epoch: u64,
    /// Nonzero identifier unique to this bind instance.
    pub bind_id: Id,
}

/// Read-only server runtime floor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeFloorResult {
    /// Current generation, if any.
    pub current_generation: Option<u64>,
    /// Current runtime ID, if any.
    pub current_runtime_id: Option<Id>,
    /// Whether the prior runtime is still active.
    pub active: bool,
    /// Current server authority epoch.
    pub authority_epoch: u64,
}

/// Full report with a one-based revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportReplace {
    /// One-based report revision.
    pub report_revision: u64,
    /// Full declaration content.
    pub report: ReportContent,
}

/// Binding returned for each accepted declaration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportBinding {
    /// Stable declaration key.
    pub declaration_key: String,
    /// Stable service reference.
    pub service_ref: ServiceRef,
    /// Published port when assigned.
    pub port: Option<u16>,
    /// Proposal or ready state.
    pub proposal_state: String,
}

/// Accepted full report head.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReportAccepted {
    /// Zero means no report.
    pub accepted_revision: u64,
    /// Null only when revision is zero.
    pub report_digest: Option<Digest>,
    /// Bindings sorted by declaration-key bytes.
    pub bindings: Vec<ReportBinding>,
}

/// A fully bound candidate port proposal.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortProposal {
    /// Stable resource reference.
    pub service_ref: ServiceRef,
    /// Current listener revision.
    pub listener_revision: u64,
    /// Current listener digest.
    pub intent_digest: Digest,
    /// One-based allocation round.
    pub allocation_round: u64,
    /// Per-service persistent proposal sequence.
    pub proposal_seq: u64,
    /// Random nonzero proposal identifier.
    pub proposal_id: Id,
    /// Proposed port.
    pub port: u16,
}

/// Publisher ready or refresh proof.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadyProof {
    /// Exact proposal.
    pub proposal: PortProposal,
    /// Per-runtime persistent refresh sequence.
    pub refresh_seq: u64,
    /// Snapshot revision whose enforcement was applied.
    pub snapshot_revision: u64,
    /// Snapshot digest whose enforcement was applied.
    pub snapshot_digest: Digest,
    /// Compiled service enforcement digest.
    pub enforcement_policy_digest: Digest,
    /// Maximum accepted reply duration, in milliseconds. The legacy bound is omitted on the wire.
    pub max_lease_ms: u64,
    /// Attestation of the bound stream carrying this request; requires the long ceiling.
    /// `None` keeps the per-operation declaration pattern and omits the field on the wire.
    pub stream_attestation: Option<StreamAttestationRef>,
}

/// One consumer service request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceLeaseRef {
    /// Stable resource reference.
    pub service_ref: ServiceRef,
    /// Listener revision.
    pub listener_revision: u64,
    /// Listener digest.
    pub intent_digest: Digest,
}

/// Consumer actively acquires leases after snapshot application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseAcquire {
    /// Consumer persistent sequence.
    pub consumer_seq: u64,
    /// Applied snapshot revision.
    pub snapshot_revision: u64,
    /// Applied snapshot digest.
    pub snapshot_digest: Digest,
    /// Sorted per-service requests.
    pub services: Vec<ServiceLeaseRef>,
    /// Maximum accepted reply duration, in milliseconds. The legacy bound is omitted on the wire.
    pub max_lease_ms: u64,
    /// Attestation of the bound stream carrying this request; requires the long ceiling.
    /// `None` keeps the per-operation declaration pattern and omits the field on the wire.
    pub stream_attestation: Option<StreamAttestationRef>,
}

/// One service lease result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseResult {
    /// Exact service listener.
    pub service: ServiceLeaseRef,
    /// Grant ID on success.
    pub grant_id: Option<Id>,
    /// Publisher refresh sequence, or null for a consumer.
    pub refresh_seq: Option<u64>,
    /// Consumer sequence, or null for a publisher.
    pub consumer_seq: Option<u64>,
    /// Remaining milliseconds at reply time.
    ///
    /// The codec enforces the wire ceiling. The caller checks the limit from the exact
    /// pending request before applying a reply.
    pub remaining_ms: u64,
    /// `ok` or a stable error code.
    pub result: String,
    /// Consumer snapshot revision, null for publisher.
    pub snapshot_revision: Option<u64>,
    /// Consumer snapshot digest, null for publisher.
    pub snapshot_digest: Option<Digest>,
    /// Required for consumer success; omitted for publisher and failed results.
    pub publisher_incarnation: Option<PublisherIncarnation>,
}

/// Port result with an optional durable pure-termination floor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PortResult {
    /// Exact proposal.
    pub proposal: PortProposal,
    /// Stable proposal result.
    pub result: String,
    /// Durable termination floor, required for `terminated-pure`.
    pub terminal_floor: Option<u64>,
}

/// A phased snapshot application acknowledgement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotAck {
    /// Exact snapshot revision.
    pub snapshot_revision: u64,
    /// Exact snapshot digest.
    pub snapshot_digest: Digest,
    /// Content accepted.
    pub accepted: bool,
    /// Enforcement installed with the use gate closed.
    pub enforcement_applied: bool,
    /// Local DNS view applied.
    pub dns_applied: bool,
    /// Stable error code, if a phase failed.
    pub error: Option<String>,
}

/// Snapshot delivery binds a full typed snapshot to the target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SnapshotPush {
    /// Full snapshot content.
    pub snapshot: super::snapshot::Snapshot,
}

/// Signed `publisher-not-ready` acquire refusal carrying the successor head.
///
/// The wire body is `{code: "publisher-not-ready", successor}`, where
/// `successor` is the exact `snapshot.push` body of the complete consumer
/// snapshot that NSD committed for the refused subject and Network. The
/// enclosing Response envelope signature covers it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublisherNotReady {
    /// Complete successor head scoped to the reply subject, NSD and Network.
    pub successor: SnapshotPush,
}

/// Complete authenticated envelope exposed to consumers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Message {
    /// NSD identifier.
    pub nsd_id: Id,
    /// Network identifier.
    pub network_id: Id,
    /// Full subject identity.
    pub subject_identity: Identity,
    /// Current daemon generation, absent only for runtime floor.
    pub runtime_generation: Option<u64>,
    /// Current daemon runtime ID, absent only for runtime floor.
    pub runtime_id: Option<Id>,
    /// Current authority epoch, absent only for bootstrap requests.
    pub authority_epoch: Option<u64>,
    /// Logical request ID.
    pub request_id: Id,
    /// Stream session sequence for session-bound messages.
    pub session_seq: Option<u64>,
    /// Strongly typed body; its variant determines kind.
    pub body: MessageBody,
}

/// Exhaustive schema-1 bodies. No caller can insert an arbitrary CBOR value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MessageBody {
    /// Empty runtime-floor request.
    RuntimeFloor,
    /// Runtime floor response.
    RuntimeFloorResult(RuntimeFloorResult),
    /// Bind a runtime.
    RuntimeBind(RuntimeBind),
    /// Bind response current epoch.
    RuntimeBindResult(u64),
    /// Versioned runtime bind request with the existing recovery proof.
    RuntimeBindV2(RuntimeBind),
    /// Versioned bind reply identifying the committed bind instance.
    RuntimeBindResultV2(RuntimeBindResultV2),
    /// Empty session-open request; sequence is in the envelope.
    SessionOpen,
    /// Confirmed session sequence.
    SessionOpenResult(u64),
    /// Empty report-head request.
    ReportHead,
    /// Report-head response.
    ReportHeadResult(ReportAccepted),
    /// Replace a report.
    ReportReplace(ReportReplace),
    /// Report acceptance response.
    ReportAccepted(ReportAccepted),
    /// Full snapshot delivery.
    SnapshotPush(SnapshotPush),
    /// Phased snapshot ACK.
    SnapshotAck(SnapshotAck),
    /// Publisher ready.
    ListenerReady(ReadyProof),
    /// Publisher refresh.
    LeaseRefresh(ReadyProof),
    /// Consumer acquire.
    LeaseAcquire(LeaseAcquire),
    /// Per-service lease result.
    LeaseResult(LeaseResult),
    /// Consumer results of a batched acquire, one per requested Service in request order.
    LeaseResults(Vec<LeaseResult>),
    /// Port proposal result.
    PortResult(PortResult),
    /// Cancel one exact proposal.
    PortCancel(PortProposal),
    /// Query one exact proposal.
    PortQuery(PortProposal),
    /// Query response.
    PortQueryResult(PortResult),
    /// Explicit new allocation round.
    ServiceRetryPort(ServiceRef),
    /// Stable error code.
    Error(String),
    /// `publisher-not-ready` error with its carried successor head.
    PublisherNotReady(PublisherNotReady),
}

impl MessageBody {
    /// The kind fixed by this variant.
    #[must_use]
    pub const fn kind(&self) -> MessageKind {
        match self {
            Self::RuntimeFloor => MessageKind::RuntimeFloor,
            Self::RuntimeFloorResult(_) => MessageKind::RuntimeFloorResult,
            Self::RuntimeBind(_) => MessageKind::RuntimeBind,
            Self::RuntimeBindResult(_) => MessageKind::RuntimeBindResult,
            Self::RuntimeBindV2(_) => MessageKind::RuntimeBindV2,
            Self::RuntimeBindResultV2(_) => MessageKind::RuntimeBindResultV2,
            Self::SessionOpen => MessageKind::SessionOpen,
            Self::SessionOpenResult(_) => MessageKind::SessionOpenResult,
            Self::ReportHead => MessageKind::ReportHead,
            Self::ReportHeadResult(_) => MessageKind::ReportHeadResult,
            Self::ReportReplace(_) => MessageKind::ReportReplace,
            Self::ReportAccepted(_) => MessageKind::ReportAccepted,
            Self::SnapshotPush(_) => MessageKind::SnapshotPush,
            Self::SnapshotAck(_) => MessageKind::SnapshotAck,
            Self::ListenerReady(_) => MessageKind::ListenerReady,
            Self::LeaseRefresh(_) => MessageKind::LeaseRefresh,
            Self::LeaseAcquire(_) => MessageKind::LeaseAcquire,
            Self::LeaseResult(_) => MessageKind::LeaseResult,
            Self::LeaseResults(_) => MessageKind::LeaseResults,
            Self::PortResult(_) => MessageKind::PortResult,
            Self::PortCancel(_) => MessageKind::PortCancel,
            Self::PortQuery(_) => MessageKind::PortQuery,
            Self::PortQueryResult(_) => MessageKind::PortQueryResult,
            Self::ServiceRetryPort(_) => MessageKind::ServiceRetryPort,
            Self::Error(_) | Self::PublisherNotReady(_) => MessageKind::Error,
        }
    }
}
