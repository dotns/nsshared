//! Conversion between typed message bodies and their exact CBOR maps.

use super::contract::{
    ContractError, Envelope as RawEnvelope, LEASE_BOUND_FIELD, MAX_LEASE_MS,
    STREAM_ATTESTATION_FIELD, StreamAttestationRef, bytes, exact_map, field, fixed,
    lease_request_attestation, lease_request_bound, map, option_bytes, option_text, option_uint,
    optional_fixed, optional_text, optional_uint, port, text, unsigned,
    validate_lease_results_item,
};
use super::message::{
    LeaseAcquire, LeaseResult, Message, MessageBody, MessageKind, PUBLISHER_NOT_READY, PortResult,
    PublisherNotReady, ReadyProof, ReportAccepted, ReportBinding, ReportReplace, RuntimeBind,
    RuntimeBindResultV2, RuntimeFloorResult, ServiceLeaseRef, SnapshotAck, SnapshotPush,
};
use super::snapshot::{PublisherIncarnation, Snapshot, proposal_from_value, proposal_value};
use nsshared_codec::cbor::value::{Value, encode_canonical};
use sha2::{Digest as _, Sha256};

impl ReadyProof {
    /// Returns the `refresh_proof_digest` of a publisher renewal item: the
    /// SHA-256 of this proof's canonical `lease.refresh` body.
    ///
    /// A publisher names the proof of the `LeaseRefresh` that confirmed the
    /// grant it renews. It renews the listener in a heartbeat only while its
    /// current proof facts are that proof's.
    ///
    /// # Errors
    /// Returns an error for an invalid stream attestation reference or CBOR bounds.
    pub fn refresh_proof_digest(&self) -> Result<super::contract::Digest, ContractError> {
        let encoded = encode_canonical(&ready_value(self)?)?;
        Ok(Sha256::digest(&encoded).into())
    }
}

impl Message {
    /// Encodes an exact schema-1 message. The body variant fixes the wire kind.
    ///
    /// # Errors
    /// Returns an error for invalid binding, content or canonical CBOR.
    pub fn encode(&self) -> Result<Vec<u8>, ContractError> {
        let envelope = RawEnvelope {
            kind: self.body.kind().as_str().to_owned(),
            nsd_id: self.nsd_id,
            network_id: self.network_id,
            subject_identity: self.subject_identity,
            runtime_generation: self.runtime_generation,
            runtime_id: self.runtime_id,
            authority_epoch: self.authority_epoch,
            request_id: self.request_id,
            session_seq: self.session_seq,
            body: self.body.value()?,
        };
        envelope.validate()?;
        Ok(encode_canonical(&envelope.value())?)
    }

    /// Decodes canonical CBOR to an exhaustive typed body.
    ///
    /// # Errors
    /// Returns an error for an unsupported kind or any unknown/invalid body field.
    pub fn decode(input: &[u8]) -> Result<Self, ContractError> {
        let raw = RawEnvelope::decode(input)?;
        let kind = MessageKind::try_from(raw.kind.as_str())?;
        let body = MessageBody::from_value(kind, &raw.body)?;
        Ok(Self {
            nsd_id: raw.nsd_id,
            network_id: raw.network_id,
            subject_identity: raw.subject_identity,
            runtime_generation: raw.runtime_generation,
            runtime_id: raw.runtime_id,
            authority_epoch: raw.authority_epoch,
            request_id: raw.request_id,
            session_seq: raw.session_seq,
            body,
        })
    }
}

/// A canonical `lease.results` message whose header and results array decode
/// while [`Message::decode`] refuses its entries.
#[derive(Debug)]
pub(crate) struct RefusedLeaseResults {
    /// The decoded header. Its body is an empty `LeaseResults`.
    pub(crate) header: Message,
    /// Number of entries in the results array.
    pub(crate) items: usize,
    /// Decoder error of the first item that does not decode, or `None` when
    /// every item decodes on its own and the array as a whole is refused:
    /// entries out of order, a repeated Service or a count out of bounds.
    pub(crate) item_error: Option<ContractError>,
}

impl Message {
    /// Reads the header and results array of a `lease.results` message that
    /// [`Self::decode`] refused.
    ///
    /// Returns `None` unless the bytes are canonical CBOR with a valid header
    /// of kind `lease.results` and a body of exactly one `results` array.
    pub(crate) fn refused_lease_results(input: &[u8]) -> Option<RefusedLeaseResults> {
        let raw = RawEnvelope::decode_header(input).ok()?;
        if raw.kind != MessageKind::LeaseResults.as_str() {
            return None;
        }
        let fields = exact_map(&raw.body, &["results"]).ok()?;
        let Value::Array(items) = field(fields, "results").ok()? else {
            return None;
        };
        let item_error = items
            .iter()
            .find_map(|item| lease_results_item(item, &raw).err());
        Some(RefusedLeaseResults {
            header: Self {
                nsd_id: raw.nsd_id,
                network_id: raw.network_id,
                subject_identity: raw.subject_identity,
                runtime_generation: raw.runtime_generation,
                runtime_id: raw.runtime_id,
                authority_epoch: raw.authority_epoch,
                request_id: raw.request_id,
                session_seq: raw.session_seq,
                body: MessageBody::LeaseResults(Vec::new()),
            },
            items: items.len(),
            item_error,
        })
    }
}

fn lease_results_item(item: &Value, envelope: &RawEnvelope) -> Result<LeaseResult, ContractError> {
    validate_lease_results_item(item, envelope)?;
    let Value::Map(fields) = item else {
        return Err(ContractError::InvalidField);
    };
    lease_result_from_value(fields)
}

impl MessageBody {
    fn value(&self) -> Result<Value, ContractError> {
        Ok(match self {
            Self::RuntimeFloor | Self::SessionOpen | Self::ReportHead => map(vec![]),
            Self::RuntimeFloorResult(body) => map(vec![
                ("current_generation", option_uint(body.current_generation)),
                ("current_runtime_id", option_bytes(body.current_runtime_id)),
                ("active", Value::Bool(body.active)),
                ("authority_epoch", Value::UInt(body.authority_epoch)),
            ]),
            Self::RuntimeBind(body) | Self::RuntimeBindV2(body) => map(vec![
                ("recovery", Value::Bool(body.recovery)),
                ("observed_generation", option_uint(body.observed_generation)),
                (
                    "observed_runtime_id",
                    option_bytes(body.observed_runtime_id),
                ),
                ("owner_recovery", Value::Bool(body.owner_recovery)),
            ]),
            Self::RuntimeBindResult(epoch) => map(vec![("authority_epoch", Value::UInt(*epoch))]),
            Self::RuntimeBindResultV2(body) => map(vec![
                ("authority_epoch", Value::UInt(body.authority_epoch)),
                ("bind_id", bytes(body.bind_id)),
            ]),
            Self::SessionOpenResult(seq) => map(vec![("session_seq", Value::UInt(*seq))]),
            Self::ReportReplace(body) => {
                let (content, digest) = body.report.canonical()?;
                map(vec![
                    ("report_revision", Value::UInt(body.report_revision)),
                    ("report_digest", bytes(digest)),
                    ("report_content", Value::Bytes(content)),
                ])
            }
            Self::ReportHeadResult(body) | Self::ReportAccepted(body) => {
                report_accepted_value(body)
            }
            Self::SnapshotPush(body) => snapshot_push_value(&body.snapshot)?,
            Self::SnapshotAck(body) => map(vec![
                ("snapshot_revision", Value::UInt(body.snapshot_revision)),
                ("snapshot_digest", bytes(body.snapshot_digest)),
                ("accepted", Value::Bool(body.accepted)),
                ("enforcement_applied", Value::Bool(body.enforcement_applied)),
                ("dns_applied", Value::Bool(body.dns_applied)),
                ("error", option_text(&body.error)),
            ]),
            Self::ListenerReady(body) | Self::LeaseRefresh(body) => ready_value(body)?,
            Self::LeaseAcquire(body) => lease_request_value(
                vec![
                    ("consumer_seq".into(), Value::UInt(body.consumer_seq)),
                    (
                        "snapshot_revision".into(),
                        Value::UInt(body.snapshot_revision),
                    ),
                    ("snapshot_digest".into(), bytes(body.snapshot_digest)),
                    (
                        "services".into(),
                        Value::Array(body.services.iter().map(service_value).collect()),
                    ),
                ],
                body.max_lease_ms,
                body.stream_attestation,
            )?,
            Self::LeaseResult(body) => lease_result_value(body),
            Self::LeaseResults(items) => map(vec![(
                "results",
                Value::Array(items.iter().map(lease_result_value).collect()),
            )]),
            Self::PortResult(body) | Self::PortQueryResult(body) => {
                let mut fields = fields(proposal_value(&body.proposal));
                fields.push(("result".into(), Value::Text(body.result.clone())));
                fields.push(("terminal_floor".into(), option_uint(body.terminal_floor)));
                Value::Map(fields)
            }
            Self::PortCancel(body) | Self::PortQuery(body) => proposal_value(body),
            Self::ServiceRetryPort(reference) => map(vec![("service_ref", reference.value())]),
            Self::Error(code) => map(vec![("code", Value::Text(code.clone()))]),
            Self::PublisherNotReady(body) => map(vec![
                ("code", Value::Text(PUBLISHER_NOT_READY.into())),
                ("successor", snapshot_push_value(&body.successor.snapshot)?),
            ]),
        })
    }

    fn from_value(kind: MessageKind, value: &Value) -> Result<Self, ContractError> {
        let Value::Map(fields) = value else {
            return Err(ContractError::InvalidField);
        };
        Ok(match kind {
            MessageKind::RuntimeFloor => Self::RuntimeFloor,
            MessageKind::RuntimeFloorResult => Self::RuntimeFloorResult(RuntimeFloorResult {
                current_generation: optional_uint(field(fields, "current_generation")?)?,
                current_runtime_id: optional_fixed(field(fields, "current_runtime_id")?)?,
                active: boolean(field(fields, "active")?)?,
                authority_epoch: unsigned(field(fields, "authority_epoch")?)?,
            }),
            MessageKind::RuntimeBind | MessageKind::RuntimeBindV2 => {
                let bind = RuntimeBind {
                    recovery: boolean(field(fields, "recovery")?)?,
                    observed_generation: optional_uint(field(fields, "observed_generation")?)?,
                    observed_runtime_id: optional_fixed(field(fields, "observed_runtime_id")?)?,
                    owner_recovery: boolean(field(fields, "owner_recovery")?)?,
                };
                if kind == MessageKind::RuntimeBindV2 {
                    Self::RuntimeBindV2(bind)
                } else {
                    Self::RuntimeBind(bind)
                }
            }
            MessageKind::RuntimeBindResult => {
                Self::RuntimeBindResult(unsigned(field(fields, "authority_epoch")?)?)
            }
            MessageKind::RuntimeBindResultV2 => Self::RuntimeBindResultV2(RuntimeBindResultV2 {
                authority_epoch: unsigned(field(fields, "authority_epoch")?)?,
                bind_id: fixed(field(fields, "bind_id")?)?,
            }),
            MessageKind::SessionOpen => Self::SessionOpen,
            MessageKind::SessionOpenResult => {
                Self::SessionOpenResult(unsigned(field(fields, "session_seq")?)?)
            }
            MessageKind::ReportHead => Self::ReportHead,
            MessageKind::ReportHeadResult => Self::ReportHeadResult(report_accepted(fields)?),
            MessageKind::ReportReplace => {
                let Value::Bytes(content) = field(fields, "report_content")? else {
                    return Err(ContractError::InvalidField);
                };
                Self::ReportReplace(ReportReplace {
                    report_revision: unsigned(field(fields, "report_revision")?)?,
                    report: super::contract::ReportContent::decode(content)?,
                })
            }
            MessageKind::ReportAccepted => Self::ReportAccepted(report_accepted(fields)?),
            MessageKind::SnapshotPush => Self::SnapshotPush(snapshot_push(fields)?),
            MessageKind::SnapshotAck => Self::SnapshotAck(SnapshotAck {
                snapshot_revision: unsigned(field(fields, "snapshot_revision")?)?,
                snapshot_digest: fixed(field(fields, "snapshot_digest")?)?,
                accepted: boolean(field(fields, "accepted")?)?,
                enforcement_applied: boolean(field(fields, "enforcement_applied")?)?,
                dns_applied: boolean(field(fields, "dns_applied")?)?,
                error: optional_text(field(fields, "error")?)?,
            }),
            MessageKind::ListenerReady => Self::ListenerReady(ready_from_value(value)?),
            MessageKind::LeaseRefresh => Self::LeaseRefresh(ready_from_value(value)?),
            MessageKind::LeaseAcquire => {
                let Value::Array(services) = field(fields, "services")? else {
                    return Err(ContractError::InvalidField);
                };
                Self::LeaseAcquire(LeaseAcquire {
                    consumer_seq: unsigned(field(fields, "consumer_seq")?)?,
                    snapshot_revision: unsigned(field(fields, "snapshot_revision")?)?,
                    snapshot_digest: fixed(field(fields, "snapshot_digest")?)?,
                    services: services
                        .iter()
                        .map(service_from_value)
                        .collect::<Result<_, _>>()?,
                    max_lease_ms: lease_request_bound(fields)?,
                    stream_attestation: lease_request_attestation(fields)?,
                })
            }
            MessageKind::LeaseResult => Self::LeaseResult(lease_result_from_value(fields)?),
            MessageKind::LeaseResults => {
                let Value::Array(items) = field(fields, "results")? else {
                    return Err(ContractError::InvalidField);
                };
                Self::LeaseResults(
                    items
                        .iter()
                        .map(|item| {
                            let Value::Map(fields) = item else {
                                return Err(ContractError::InvalidField);
                            };
                            lease_result_from_value(fields)
                        })
                        .collect::<Result<_, _>>()?,
                )
            }
            MessageKind::PortResult => Self::PortResult(port_result_from_value(value)?),
            MessageKind::PortCancel => Self::PortCancel(proposal_from_value(value)?),
            MessageKind::PortQuery => Self::PortQuery(proposal_from_value(value)?),
            MessageKind::PortQueryResult => Self::PortQueryResult(port_result_from_value(value)?),
            MessageKind::ServiceRetryPort => Self::ServiceRetryPort(
                super::contract::ServiceRef::from_value(field(fields, "service_ref")?)?,
            ),
            MessageKind::Error => match fields.iter().find(|(name, _)| name == "successor") {
                Some((_, Value::Map(successor))) => Self::PublisherNotReady(PublisherNotReady {
                    successor: snapshot_push(successor)?,
                }),
                Some(_) => return Err(ContractError::InvalidField),
                None => Self::Error(text(field(fields, "code")?)?.to_owned()),
            },
        })
    }
}

fn snapshot_push(fields: &[(String, Value)]) -> Result<SnapshotPush, ContractError> {
    let Value::Bytes(content) = field(fields, "content")? else {
        return Err(ContractError::InvalidField);
    };
    Ok(SnapshotPush {
        snapshot: Snapshot::decode(content)?,
    })
}

fn snapshot_push_value(snapshot: &Snapshot) -> Result<Value, ContractError> {
    let (content, digest) = snapshot.canonical()?;
    Ok(map(vec![
        ("snapshot_revision", Value::UInt(snapshot.snapshot_revision)),
        ("snapshot_digest", bytes(digest)),
        ("content", Value::Bytes(content)),
    ]))
}

fn fields(value: Value) -> Vec<(String, Value)> {
    if let Value::Map(fields) = value {
        fields
    } else {
        Vec::new()
    }
}

fn boolean(value: &Value) -> Result<bool, ContractError> {
    super::contract::boolean(value)
}

fn service_value(service: &ServiceLeaseRef) -> Value {
    map(vec![
        ("service_ref", service.service_ref.value()),
        ("listener_revision", Value::UInt(service.listener_revision)),
        ("intent_digest", bytes(service.intent_digest)),
    ])
}

fn service_from_value(value: &Value) -> Result<ServiceLeaseRef, ContractError> {
    let fields = exact_map(
        value,
        &["service_ref", "listener_revision", "intent_digest"],
    )?;
    Ok(ServiceLeaseRef {
        service_ref: super::contract::ServiceRef::from_value(field(fields, "service_ref")?)?,
        listener_revision: unsigned(field(fields, "listener_revision")?)?,
        intent_digest: fixed(field(fields, "intent_digest")?)?,
    })
}

fn report_accepted_value(body: &ReportAccepted) -> Value {
    map(vec![
        ("accepted_revision", Value::UInt(body.accepted_revision)),
        ("report_digest", option_bytes(body.report_digest)),
        (
            "bindings",
            Value::Array(
                body.bindings
                    .iter()
                    .map(|binding| {
                        map(vec![
                            (
                                "declaration_key",
                                Value::Text(binding.declaration_key.clone()),
                            ),
                            ("service_ref", binding.service_ref.value()),
                            (
                                "port",
                                binding
                                    .port
                                    .map_or(Value::Null, |port| Value::UInt(u64::from(port))),
                            ),
                            (
                                "proposal_state",
                                Value::Text(binding.proposal_state.clone()),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn report_accepted(fields: &[(String, Value)]) -> Result<ReportAccepted, ContractError> {
    let Value::Array(bindings) = field(fields, "bindings")? else {
        return Err(ContractError::InvalidField);
    };
    Ok(ReportAccepted {
        accepted_revision: unsigned(field(fields, "accepted_revision")?)?,
        report_digest: optional_fixed(field(fields, "report_digest")?)?,
        bindings: bindings
            .iter()
            .map(|item| {
                let fields = exact_map(
                    item,
                    &["declaration_key", "service_ref", "port", "proposal_state"],
                )?;
                let port = if *field(fields, "port")? == Value::Null {
                    None
                } else {
                    Some(port(field(fields, "port")?)?)
                };
                Ok(ReportBinding {
                    declaration_key: text(field(fields, "declaration_key")?)?.to_owned(),
                    service_ref: super::contract::ServiceRef::from_value(field(
                        fields,
                        "service_ref",
                    )?)?,
                    port,
                    proposal_state: text(field(fields, "proposal_state")?)?.to_owned(),
                })
            })
            .collect::<Result<_, ContractError>>()?,
    })
}

fn ready_value(body: &ReadyProof) -> Result<Value, ContractError> {
    let mut fields = fields(proposal_value(&body.proposal));
    fields.push(("refresh_seq".into(), Value::UInt(body.refresh_seq)));
    fields.push((
        "snapshot_revision".into(),
        Value::UInt(body.snapshot_revision),
    ));
    fields.push(("snapshot_digest".into(), bytes(body.snapshot_digest)));
    fields.push((
        "enforcement_policy_digest".into(),
        bytes(body.enforcement_policy_digest),
    ));
    lease_request_value(fields, body.max_lease_ms, body.stream_attestation)
}

fn lease_request_value(
    mut fields: Vec<(String, Value)>,
    bound: u64,
    attestation: Option<StreamAttestationRef>,
) -> Result<Value, ContractError> {
    if bound != MAX_LEASE_MS {
        fields.push((LEASE_BOUND_FIELD.into(), Value::UInt(bound)));
    }
    if let Some(attestation) = attestation {
        fields.push((STREAM_ATTESTATION_FIELD.into(), attestation.value()?));
    }
    Ok(Value::Map(fields))
}

fn ready_from_value(value: &Value) -> Result<ReadyProof, ContractError> {
    let Value::Map(fields) = value else {
        return Err(ContractError::InvalidField);
    };
    let proposal = proposal_from_value(&Value::Map(
        fields
            .iter()
            .filter(|(name, _)| {
                !matches!(
                    name.as_str(),
                    "refresh_seq"
                        | "snapshot_revision"
                        | "snapshot_digest"
                        | "enforcement_policy_digest"
                        | LEASE_BOUND_FIELD
                        | STREAM_ATTESTATION_FIELD
                )
            })
            .cloned()
            .collect(),
    ))?;
    Ok(ReadyProof {
        proposal,
        refresh_seq: unsigned(field(fields, "refresh_seq")?)?,
        snapshot_revision: unsigned(field(fields, "snapshot_revision")?)?,
        snapshot_digest: fixed(field(fields, "snapshot_digest")?)?,
        enforcement_policy_digest: fixed(field(fields, "enforcement_policy_digest")?)?,
        max_lease_ms: lease_request_bound(fields)?,
        stream_attestation: lease_request_attestation(fields)?,
    })
}

fn lease_result_value(body: &LeaseResult) -> Value {
    let mut fields = fields(service_value(&body.service));
    fields.extend([
        ("grant_id".into(), option_bytes(body.grant_id)),
        ("refresh_seq".into(), option_uint(body.refresh_seq)),
        ("consumer_seq".into(), option_uint(body.consumer_seq)),
        ("remaining_ms".into(), Value::UInt(body.remaining_ms)),
        ("result".into(), Value::Text(body.result.clone())),
        (
            "snapshot_revision".into(),
            option_uint(body.snapshot_revision),
        ),
        ("snapshot_digest".into(), option_bytes(body.snapshot_digest)),
    ]);
    if let Some(incarnation) = body.publisher_incarnation {
        fields.push(("publisher_incarnation".into(), incarnation.value()));
    }
    Value::Map(fields)
}

fn lease_result_from_value(fields: &[(String, Value)]) -> Result<LeaseResult, ContractError> {
    let service = service_from_value(&Value::Map(
        fields
            .iter()
            .filter(|(name, _)| {
                matches!(
                    name.as_str(),
                    "service_ref" | "listener_revision" | "intent_digest"
                )
            })
            .cloned()
            .collect(),
    ))?;
    Ok(LeaseResult {
        service,
        grant_id: optional_fixed(field(fields, "grant_id")?)?,
        refresh_seq: optional_uint(field(fields, "refresh_seq")?)?,
        consumer_seq: optional_uint(field(fields, "consumer_seq")?)?,
        remaining_ms: unsigned(field(fields, "remaining_ms")?)?,
        result: text(field(fields, "result")?)?.to_owned(),
        snapshot_revision: optional_uint(field(fields, "snapshot_revision")?)?,
        snapshot_digest: optional_fixed(field(fields, "snapshot_digest")?)?,
        publisher_incarnation: fields
            .iter()
            .find(|(name, _)| name == "publisher_incarnation")
            .map(|(_, value)| PublisherIncarnation::from_value(value))
            .transpose()?,
    })
}

fn port_result_from_value(value: &Value) -> Result<PortResult, ContractError> {
    let Value::Map(fields) = value else {
        return Err(ContractError::InvalidField);
    };
    let proposal = proposal_from_value(&Value::Map(
        fields
            .iter()
            .filter(|(name, _)| !matches!(name.as_str(), "result" | "terminal_floor"))
            .cloned()
            .collect(),
    ))?;
    Ok(PortResult {
        proposal,
        result: text(field(fields, "result")?)?.to_owned(),
        terminal_floor: optional_uint(field(fields, "terminal_floor")?)?,
    })
}
