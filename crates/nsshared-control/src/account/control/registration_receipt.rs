//! Operation-bound historical registration lookup on the confidential control carrier.

use crate::{
    account::{
        AccountError, MAX_BYTES,
        codec::{bounded, reader, require},
        control::{
            BootstrapEnvelope, CONTROL_REPLAY_WINDOW_SECONDS, EnvelopeDirection,
            EnvelopeExpectation, ExchangeError, MACHINE_REGISTRATION_RECEIPT_V2,
            RegistrationAcceptance, RegistrationCondition, RegistrationRecoveryAttachment,
            RegistrationRecoveryQuery, RegistrationRequest,
        },
    },
    service::Id,
};
use nsshared_codec::cbor::{CborReader, CborWriter};
use nsshared_identity::realm::RealmId;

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

/// Immutable historical outcome plus the producer's separate current-authority observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistrationReceiptResponse {
    /// Exact original query and acceptance, including the installation and WireGuard keys.
    pub recovery: RegistrationRecoveryAttachment,
    /// Original Node, credential incarnation and activation identifiers.
    pub condition: RegistrationCondition,
    /// Original accepted Account and Network-local owner.
    pub account: RegistrationReceiptAccount,
    /// Whether this exact registration still had authority at `checked_at`.
    pub current_authority: bool,
    /// Original operation consumption time in Unix seconds.
    pub consumed_at: u64,
    /// Time of the authority observation in Unix seconds.
    pub checked_at: u64,
    /// Exclusive end of the unchanged historical recovery window in Unix seconds.
    pub recovery_expires_at: u64,
}

impl RegistrationReceiptResponse {
    /// Encode schema 1, including the original canonical recovery attachment.
    /// # Errors
    /// Refuses invalid nested fields and disagreement in membership, Account or time.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        let scope = &self.recovery.query.scope;
        require(
            scope.nsd_id != [0; 16]
                && scope.network_id != [0; 16]
                && self.recovery.acceptance.scope == *scope
                && self.consumed_at <= self.checked_at
                && self.checked_at < self.recovery_expires_at,
        )?;
        let mut out = CborWriter::default();
        out.array(8).uint(1).bytes(&self.recovery.canonical()?);
        self.condition.write(&mut out)?;
        self.account.write(&mut out, scope.network_id)?;
        out.boolean(self.current_authority)
            .uint(self.consumed_at)
            .uint(self.checked_at)
            .uint(self.recovery_expires_at);
        Ok(bounded(out.into_bytes())?)
    }

    /// Decode one complete canonical response without trusting its contents.
    /// # Errors
    /// Refuses unsupported versions, malformed nested fields and trailing data.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        let mut input = reader(bytes, 8)?;
        let value = Self {
            recovery: RegistrationRecoveryAttachment::decode(
                input.bytes_up_to(MAX_BYTES).map_err(AccountError::from)?,
            )?,
            condition: RegistrationCondition::read(&mut input)?,
            account: RegistrationReceiptAccount::read(&mut input)?,
            current_authority: input.boolean().map_err(AccountError::from)?,
            consumed_at: input.uint().map_err(AccountError::from)?,
            checked_at: input.uint().map_err(AccountError::from)?,
            recovery_expires_at: input.uint().map_err(AccountError::from)?,
        };
        input.finish().map_err(AccountError::from)?;
        value.canonical()?;
        Ok(value)
    }

    /// Authenticate and correlate history against the sent lookup and retained registration.
    ///
    /// Pass any independently retained acceptance for exact comparison. For lost responses,
    /// also validate the recovered acceptance against the original lifecycle, source and floors
    /// with [`RegistrationRecoveryAttachment::validate`]. Callers compare retained Account and
    /// custody facts independently before using a current condition.
    /// # Errors
    /// Refuses unauthenticated, foreign, uncorrelated, altered or expired history.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
        pending: &BootstrapEnvelope,
        original: &RegistrationRequest,
        retained_acceptance: Option<&RegistrationAcceptance>,
    ) -> Result<Self, ExchangeError> {
        envelope.verify(expected)?;
        let lookup = RegistrationReceiptRequest::from_request_envelope(pending)?;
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
                lookup.query.operation,
                original,
            )?)?;
        let value = Self::decode(&envelope.payload)?;
        value.recovery.query.compare(&lookup.query)?;
        let acceptance = &value.recovery.acceptance;
        let source = &acceptance.source_binding.binding;
        require(
            expected.now_seconds < value.recovery_expires_at
                && value.checked_at.abs_diff(envelope.unix_seconds)
                    <= CONTROL_REPLAY_WINDOW_SECONDS
                && acceptance.enrollment == original.enrollment
                && acceptance.profile == original.profile
                && retained_acceptance.is_none_or(|retained| retained == acceptance)
                && source.scope == "nodes"
                && source.served_realm == RealmId::from_bytes(original.scope.network_id)
                && source.recipient == installation
                && source.source_node == installation
                && source.profile.as_str() == original.profile,
        )?;
        acceptance.source_binding.verify(envelope.signer)?;
        Ok(value)
    }

    /// Return the condition from an authenticated, unexpired observation of current authority.
    ///
    /// The condition is a comparison token for subsequent admission, never a grant.
    #[must_use]
    pub fn current_condition(&self, now_seconds: u64) -> Option<&RegistrationCondition> {
        (self.current_authority && now_seconds < self.recovery_expires_at)
            .then_some(&self.condition)
    }
}
