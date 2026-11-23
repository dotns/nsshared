//! Operation-bound historical registration lookup on the confidential control carrier.

use crate::{
    account::{
        AccountError, MAX_BYTES,
        codec::{bounded, data_text, reader, require},
        control::{
            BootstrapEnvelope, CONTROL_CLOCK_SKEW_SECONDS, CONTROL_REPLAY_WINDOW_SECONDS,
            EnvelopeDirection, EnvelopeExpectation, ExchangeError, MACHINE_REGISTRATION_RECEIPT_V2,
            RegistrationAcceptance, RegistrationCondition, RegistrationRecoveryAttachment,
            RegistrationRecoveryQuery, RegistrationRequest,
        },
        limits::MAX_TEXT_BYTES,
        node::{EnrollmentDecision, RebindAuthorization},
    },
    service::Id,
};
use nsshared_codec::cbor::{CborReader, CborWriter};
use nsshared_identity::{keys::IdentityKey, realm::RealmId};

/// Read-only lookup of the exact consumed operation using installation proof of possession.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationReceiptRequest {
    /// Approved operation, provisioned membership and original canonical request digest.
    pub query: RegistrationRecoveryQuery,
}

impl RegistrationReceiptRequest {
    /// Encode the unchanged shared recovery query as a versioned receipt request.
    /// # Errors
    /// Refuses zero identifiers and invalid query bytes.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        require(self.query.scope.nsd_id != [0; 16] && self.query.scope.network_id != [0; 16])?;
        let mut out = CborWriter::default();
        out.array(2).uint(1).bytes(&self.query.canonical()?);
        Ok(bounded(out.into_bytes())?)
    }

    /// Decode a complete canonical receipt request.
    /// # Errors
    /// Refuses unsupported versions, invalid context and trailing data.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        let mut input = reader(bytes, 2)?;
        let value = Self {
            query: RegistrationRecoveryQuery::decode(
                input.bytes_up_to(MAX_BYTES).map_err(AccountError::from)?,
            )?,
        };
        input.finish().map_err(AccountError::from)?;
        value.canonical()?;
        Ok(value)
    }

    /// Authenticate a read-only request addressed to this exact NSD.
    ///
    /// The producer must still bind the verified signer and query to the immutable consumed
    /// result and record the nonce under the normal replay policy before answering.
    /// # Errors
    /// Refuses invalid carrier authentication, absent recipient, zero nonce or foreign NSD.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        nsd_id: Id,
    ) -> Result<Self, ExchangeError> {
        envelope.verify(expected)?;
        let value = Self::from_request_envelope(envelope)?;
        require(
            envelope.recipient == Some(expected.recipient) && value.query.scope.nsd_id == nsd_id,
        )?;
        Ok(value)
    }

    fn from_request_envelope(envelope: &BootstrapEnvelope) -> Result<Self, ExchangeError> {
        require(
            envelope.direction == EnvelopeDirection::Request
                && envelope.kind == MACHINE_REGISTRATION_RECEIPT_V2
                && envelope.nonce != [0; 16],
        )?;
        Self::decode(&envelope.payload)
    }
}

/// The exact Account identity captured by the original registration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RegistrationReceiptAccountIdentity {
    /// Directory Account with its independent directory identity.
    Directory {
        /// Exact directory identity locator.
        identity: Id,
    },
    /// Local Account in its exact Network.
    Local {
        /// Target Network locator.
        network: Id,
        /// Network-local owner locator.
        user: Id,
    },
}

/// Normalized predecessor Account context for comparison with retained custody.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationReceiptAccount {
    /// Network-local owner locator, including for Directory Accounts.
    pub owner_user_id: Id,
    /// Exact accepted Account type and identity.
    pub identity: RegistrationReceiptAccountIdentity,
}

impl RegistrationReceiptAccount {
    fn write(&self, out: &mut CborWriter, network_id: Id) -> Result<(), AccountError> {
        require(self.owner_user_id != [0; 16])?;
        out.array(2).bytes(&self.owner_user_id);
        match self.identity {
            RegistrationReceiptAccountIdentity::Directory { identity } => {
                require(identity != [0; 16])?;
                out.array(2).uint(0).bytes(&identity);
            }
            RegistrationReceiptAccountIdentity::Local { network, user } => {
                require(network == network_id && user == self.owner_user_id)?;
                out.array(3).uint(1).bytes(&network).bytes(&user);
            }
        }
        Ok(())
    }

    fn read(input: &mut CborReader<'_>) -> Result<Self, AccountError> {
        input.array(2)?;
        let owner_user_id = input.fixed_bytes()?;
        let identity = match (input.array_up_to(3)?, input.uint()?) {
            (2, 0) => RegistrationReceiptAccountIdentity::Directory {
                identity: input.fixed_bytes()?,
            },
            (3, 1) => RegistrationReceiptAccountIdentity::Local {
                network: input.fixed_bytes()?,
                user: input.fixed_bytes()?,
            },
            _ => return Err(AccountError::Field),
        };
        Ok(Self {
            owner_user_id,
            identity,
        })
    }
}

/// Registered machine class captured independently of the source profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum RegistrationReceiptKind {
    /// Ordinary Connector.
    Connector = 0,
    /// Gateway.
    Gateway = 1,
}

/// Timing and result of the producer's separate current-authority read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationReceiptObservation {
    /// Whether this exact registration still had authority at `checked_at`.
    pub current_authority: bool,
    /// Original operation consumption time in Unix seconds.
    pub consumed_at: u64,
    /// Time of the authority observation in Unix seconds.
    pub checked_at: u64,
    /// Exclusive end of the unchanged historical recovery window in Unix seconds.
    pub recovery_expires_at: u64,
}

/// Independently retained registration facts for receipt verification.
#[derive(Debug)]
pub struct RegistrationReceiptExpectation<'a> {
    /// Approved operation ID retained before the registration call.
    pub operation: Id,
    /// Original staged registration request.
    pub original: &'a RegistrationRequest,
    /// Machine kind selected by the local approval flow.
    pub kind: RegistrationReceiptKind,
    /// Exact public ID when independently available. NSD allocates it at registration.
    pub machine_id: Option<&'a str>,
    /// Original acceptance or predecessor custody available to the consumer.
    pub acceptance: RegistrationReceiptAcceptance<'a>,
}

/// The durable evidence available to validate original registration.
#[derive(Debug)]
pub enum RegistrationReceiptAcceptance<'a> {
    /// Exact original acceptance retained from registration.
    Retained(&'a RegistrationAcceptance),
    /// Only the staged plan and any accepted predecessor survived.
    Recover {
        /// Committed predecessor of a capability update or replacement.
        /// Initial enrollment has no predecessor.
        predecessor: Option<&'a RegistrationAcceptance>,
    },
}

/// Wire result. Decoding exposes historical data without authenticating it.
///
/// Only [`AuthenticatedRegistrationReceipt`] exposes a current condition.
/// ```compile_fail,E0599
/// # use nsshared_control::account::control::RegistrationReceiptResponse;
/// fn current_from_wire(receipt: &RegistrationReceiptResponse, now_seconds: u64) {
///     let _ = receipt.current_condition(now_seconds);
/// }
/// ```
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationReceiptResponse {
    /// Exact original query and acceptance, including the installation and WireGuard keys.
    pub recovery: RegistrationRecoveryAttachment,
    condition: RegistrationCondition,
    /// Machine kind committed by NSD for this operation.
    pub kind: RegistrationReceiptKind,
    /// Original public machine locator assigned by NSD.
    pub machine_id: String,
    /// Original accepted Account and Network-local owner.
    pub account: RegistrationReceiptAccount,
    /// Separate point-in-time authority observation and recovery times.
    pub observation: RegistrationReceiptObservation,
}

/// A cryptographically authenticated and locally correlated receipt.
#[derive(Debug)]
pub struct AuthenticatedRegistrationReceipt {
    history: RegistrationReceiptResponse,
    signed_at: u64,
}

impl AuthenticatedRegistrationReceipt {
    /// The authenticated historical result, even after the carrier freshness window.
    #[must_use]
    pub const fn history(&self) -> &RegistrationReceiptResponse {
        &self.history
    }

    /// Return the condition only while the positive observation is still fresh at use.
    ///
    /// Supply the actual custody decision time. This condition is a comparison token
    /// for subsequent admission.
    #[must_use]
    pub fn current_condition(&self, now_seconds: u64) -> Option<&RegistrationCondition> {
        let observation = &self.history.observation;
        (observation.current_authority
            && now_seconds < observation.recovery_expires_at
            && self.signed_at.abs_diff(now_seconds) <= CONTROL_CLOCK_SKEW_SECONDS)
            .then_some(&self.history.condition)
    }
}

impl RegistrationReceiptResponse {
    /// Assemble the producer's wire result from the immutable outcome and observation.
    #[must_use]
    pub const fn new(
        recovery: RegistrationRecoveryAttachment,
        condition: RegistrationCondition,
        kind: RegistrationReceiptKind,
        machine_id: String,
        account: RegistrationReceiptAccount,
        observation: RegistrationReceiptObservation,
    ) -> Self {
        Self {
            recovery,
            condition,
            kind,
            machine_id,
            account,
            observation,
        }
    }

    /// Encode schema 1, including the original canonical recovery attachment.
    /// # Errors
    /// Refuses invalid nested fields and disagreement in membership, Account or time.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        let scope = &self.recovery.query.scope;
        let observation = &self.observation;
        data_text(&self.machine_id)?;
        require(
            scope.nsd_id != [0; 16]
                && scope.network_id != [0; 16]
                && self.recovery.acceptance.scope == *scope
                && !self.machine_id.trim().is_empty()
                && observation.consumed_at <= observation.checked_at
                && observation.checked_at < observation.recovery_expires_at,
        )?;
        let mut out = CborWriter::default();
        out.array(10).uint(1).bytes(&self.recovery.canonical()?);
        self.condition.write(&mut out)?;
        self.account.write(&mut out, scope.network_id)?;
        out.boolean(observation.current_authority)
            .uint(observation.consumed_at)
            .uint(observation.checked_at)
            .uint(observation.recovery_expires_at)
            .uint(self.kind as u64)
            .text(&self.machine_id);
        Ok(bounded(out.into_bytes())?)
    }

    /// Decode one complete canonical response without trusting its contents.
    /// # Errors
    /// Refuses unsupported versions, malformed nested fields and trailing data.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        let mut input = reader(bytes, 10)?;
        let value = Self {
            recovery: RegistrationRecoveryAttachment::decode(
                input.bytes_up_to(MAX_BYTES).map_err(AccountError::from)?,
            )?,
            condition: RegistrationCondition::read(&mut input)?,
            account: RegistrationReceiptAccount::read(&mut input)?,
            observation: RegistrationReceiptObservation {
                current_authority: input.boolean().map_err(AccountError::from)?,
                consumed_at: input.uint().map_err(AccountError::from)?,
                checked_at: input.uint().map_err(AccountError::from)?,
                recovery_expires_at: input.uint().map_err(AccountError::from)?,
            },
            kind: match input.uint().map_err(AccountError::from)? {
                0 => RegistrationReceiptKind::Connector,
                1 => RegistrationReceiptKind::Gateway,
                _ => return Err(AccountError::Field.into()),
            },
            machine_id: input
                .text_up_to(MAX_TEXT_BYTES)
                .map_err(AccountError::from)?
                .into(),
        };
        input.finish().map_err(AccountError::from)?;
        value.canonical()?;
        Ok(value)
    }

    /// Authenticate and correlate history against the sent lookup and retained registration.
    ///
    /// The expectation comes from the retained plan and any accepted custody. Callers compare
    /// Account and condition transitions and enforce the original approval deadline separately.
    /// # Errors
    /// Refuses unauthenticated, foreign, uncorrelated, altered or expired history.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        pending: &BootstrapEnvelope,
        registration: &RegistrationReceiptExpectation<'_>,
    ) -> Result<AuthenticatedRegistrationReceipt, ExchangeError> {
        envelope.verify(expected)?;
        let lookup = RegistrationReceiptRequest::from_request_envelope(pending)?;
        let original = registration.original;
        let installation = original.enrollment.binding.identity;
        require(
            envelope.direction == EnvelopeDirection::Response
                && envelope.kind == MACHINE_REGISTRATION_RECEIPT_V2
                && pending.recipient == Some(envelope.signer)
                && pending.signer == installation
                && envelope.recipient == Some(installation)
                && expected.recipient == installation
                && envelope.nonce == pending.nonce,
        )?;
        lookup
            .query
            .compare(&RegistrationRecoveryQuery::for_request(
                registration.operation,
                original,
            )?)?;
        let value = Self::decode(&envelope.payload)?;
        value.recovery.query.compare(&lookup.query)?;
        let acceptance = &value.recovery.acceptance;
        let source = &acceptance.source_binding.binding;
        require(
            expected.now_seconds < value.observation.recovery_expires_at
                && value.observation.checked_at.abs_diff(envelope.unix_seconds)
                    <= CONTROL_REPLAY_WINDOW_SECONDS
                && acceptance.enrollment == original.enrollment
                && acceptance.profile == original.profile
                && value.kind == registration.kind
                && registration
                    .machine_id
                    .is_none_or(|id| id == value.machine_id)
                && source.scope == "nodes"
                && source.served_realm == RealmId::from_bytes(original.scope.network_id)
                && source.recipient == installation
                && source.source_node == installation
                && source.profile.as_str() == original.profile,
        )?;
        acceptance.source_binding.verify(envelope.signer)?;
        match registration.acceptance {
            RegistrationReceiptAcceptance::Retained(retained) => require(retained == acceptance)?,
            RegistrationReceiptAcceptance::Recover { predecessor } => {
                validate_recovered(acceptance, original, predecessor, envelope.signer)?;
            }
        }
        Ok(AuthenticatedRegistrationReceipt {
            history: value,
            signed_at: envelope.unix_seconds,
        })
    }
}

fn validate_recovered(
    acceptance: &RegistrationAcceptance,
    original: &RegistrationRequest,
    predecessor: Option<&RegistrationAcceptance>,
    authority: IdentityKey,
) -> Result<(), ExchangeError> {
    let decision = super::exchange::compare_registration_payload(
        acceptance,
        original,
        predecessor.map(|prior| &prior.enrollment.binding),
        RebindAuthorization::Denied,
    )?;
    if let Some(prior) = predecessor {
        let floor = &prior.source_binding.binding;
        let source = &acceptance.source_binding.binding;
        require(
            prior.scope == original.scope
                && prior.profile == original.profile
                && floor.nsd == authority
                && source.source_epoch >= floor.source_epoch
                && source.source_generation >= floor.source_generation,
        )?;
        match decision {
            EnrollmentDecision::Equal => require(original.lifecycle.is_none())?,
            EnrollmentDecision::IdentityReplacement => {
                require(source.contribution != floor.contribution)?;
            }
            _ => return Err(ExchangeError::Lifecycle),
        }
    }
    Ok(())
}
