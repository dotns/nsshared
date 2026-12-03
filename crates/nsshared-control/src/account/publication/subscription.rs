//! Pure authenticated publication requests; acceptance remains per publication key.

use crate::{
    account::AccountError, account::SCHEMA, account::codec::ascending, account::codec::identity,
    account::codec::realm, account::codec::require, account::codec::token,
    account::control::BootstrapEnvelope, account::control::BootstrapError,
    account::control::CONFIG_STREAM, account::control::EnvelopeDirection,
    account::control::EnvelopeExpectation, account::control::exchange::ExchangeError,
    account::control::service_control::ServiceControlBinding, account::limits::MAX_TEXT_BYTES,
    account::node::MAX_CAPABILITIES, account::node::MAX_CAPABILITY_BYTES,
    account::node::enrollment::validate_capabilities, account::publication::PublicationScope,
};
use nsshared_codec::{cbor::CborReader, cbor::CborWriter};
use nsshared_identity::keys::IdentityKey;
use nsshared_identity::realm::RealmId;
use nsshared_identity::record::{MAX_NETWORK_IDENTITY_PROOF_BYTES, NetworkIdentityProof};

/// Subscription capability opting into Service replay before the initial publication Snapshot.
pub const SERVICE_REPLAY_EARLY_CAPABILITY: &str = "service_replay_early_v1";

/// Maximum exact requested scopes and public ingress indices.
pub const MAX_SUBSCRIPTION_SCOPES: usize = 32;
/// Maximum canonical request payload, excluding the signed carrier.
pub const MAX_SUBSCRIPTION_BYTES: usize = 8192;

/// Exact requested authority; requesting it does not authorize its use.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct SubscriptionScope {
    /// Externally provisioned publication issuer.
    pub issuer: IdentityKey,
    /// Subscriber receiving publications.
    pub recipient: IdentityKey,
    /// Exact served realm.
    pub served_realm: RealmId,
    /// Exact opaque authority scope.
    pub scope: String,
}
impl SubscriptionScope {
    /// Borrows the existing publication realm/scope pair.
    #[must_use]
    pub fn publication_scope(&self) -> PublicationScope<'_> {
        PublicationScope {
            served_realm: self.served_realm,
            scope: &self.scope,
        }
    }
}

/// Canonical request facts, without transport, sessions or acceptance state.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicationSubscriptionRequest {
    /// Signing subscriber; every requested recipient must equal it.
    pub subscriber: IdentityKey,
    /// Strictly sorted unique exact authority entries.
    pub scopes: Vec<SubscriptionScope>,
    /// Sorted unique enrollment-syntax declarations, never grants.
    pub capabilities: Vec<String>,
    /// Sorted unique scope indices requesting family 7 public-edge content.
    /// With public_ingress_usage_v1 these also opt into its separate billing kind.
    pub public_ingress: Vec<u32>,
    /// Caller-supplied nonzero subscription boot identity. The caller ensures uniqueness.
    pub boot_nonce: [u8; 16],
    /// Positive checked logical attempt number; no publication version meaning.
    pub attempt_counter: u32,
    /// Optional exact admitted M6 session; no admission is inferred by decoding.
    pub service_control: Option<ServiceControlBinding>,
    /// Actual installation-owner lifetime; None is only for nonparticipants.
    pub exit_installation: Option<crate::account::subnet::ExitInstallationIncarnation>,
    /// Root-signed derived identities requested for exact `nodes` Network scopes.
    pub network_identities: Vec<NetworkIdentityProof>,
}

impl PublicationSubscriptionRequest {
    /// Tests explicit scope opt-in and behavioral public billing capability together.
    /// The producer must still independently authorize this gateway and source scope.
    #[must_use]
    pub fn requests_public_ingress_billing(&self, scope_index: u32) -> bool {
        usize::try_from(scope_index).is_ok_and(|i| i < self.scopes.len())
            && self.public_ingress.contains(&scope_index)
            && self
                .capabilities
                .iter()
                .any(|c| c == crate::account::usage::PUBLIC_INGRESS_USAGE_CAPABILITY)
    }

    fn validate(&self) -> Result<(), ExchangeError> {
        require(self.scopes.len() <= MAX_SUBSCRIPTION_SCOPES)?;
        require(ascending(&self.scopes))?;
        for scope in &self.scopes {
            require(scope.recipient == self.subscriber)?;
            token(&scope.scope)?;
        }
        validate_capabilities(&self.capabilities)?;
        require(self.public_ingress.len() <= MAX_SUBSCRIPTION_SCOPES)?;
        require(ascending(&self.public_ingress))?;
        for index in &self.public_ingress {
            require(usize::try_from(*index).is_ok_and(|i| i < self.scopes.len()))?;
        }
        require(self.boot_nonce != [0; 16] && self.attempt_counter > 0)?;
        if let Some(binding) = &self.service_control {
            binding.validate()?;
        }
        if let Some(incarnation) = self.exit_installation {
            incarnation.canonical()?;
        }
        require(self.network_identities.len() <= self.scopes.len())?;
        let mut previous = None;
        for proof in &self.network_identities {
            proof.verify().map_err(|_| AccountError::Field)?;
            require(proof.root() == self.subscriber)?;
            require(previous.is_none_or(|network| network < proof.network()))?;
            require(
                self.scopes
                    .iter()
                    .any(|scope| scope.served_realm == proof.network() && scope.scope == "nodes"),
            )?;
            previous = Some(proof.network());
        }
        Ok(())
    }

    /// Encodes exact canonical request bytes without normalizing any set.
    /// # Errors
    /// Refuses invalid fields, ordering, capabilities, indices and byte bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, ExchangeError> {
        self.validate()?;
        let mut out = CborWriter::default();
        out.array(if self.network_identities.is_empty() {
            9
        } else {
            10
        })
        .uint(if self.network_identities.is_empty() {
            SCHEMA
        } else {
            2
        })
        .bytes(self.subscriber.as_bytes())
        .array(self.scopes.len());
        for scope in &self.scopes {
            out.array(4)
                .bytes(scope.issuer.as_bytes())
                .bytes(scope.recipient.as_bytes())
                .text(&scope.served_realm.to_string())
                .text(&scope.scope);
        }
        out.array(self.capabilities.len());
        for capability in &self.capabilities {
            out.text(capability);
        }
        out.array(self.public_ingress.len());
        for index in &self.public_ingress {
            out.uint(u64::from(*index));
        }
        out.bytes(&self.boot_nonce)
            .uint(u64::from(self.attempt_counter));
        if let Some(binding) = &self.service_control {
            binding.write(&mut out);
        } else {
            out.null();
        }
        if let Some(incarnation) = self.exit_installation {
            out.bytes(&incarnation.0);
        } else {
            out.null();
        }
        if !self.network_identities.is_empty() {
            out.array(self.network_identities.len());
            for proof in &self.network_identities {
                out.bytes(proof.as_bytes());
            }
        }
        let bytes = out.into_bytes();
        if bytes.len() > MAX_SUBSCRIPTION_BYTES {
            return Err(AccountError::Bounds.into());
        }
        Ok(bytes)
    }

    /// Decodes canonical CBOR with byte and list bounds checked before allocation.
    /// # Errors
    /// Refuses unsupported schema, unknown fields, malformed and invalid input.
    pub fn decode(bytes: &[u8]) -> Result<Self, ExchangeError> {
        let value = Self::read(bytes)?;
        value.validate()?;
        Ok(value)
    }

    fn read(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = CborReader::new(bytes, MAX_SUBSCRIPTION_BYTES)?;
        let arity = input.array_up_to(10)?;
        let version = input.uint()?;
        require(matches!((version, arity), (1, 9) | (2, 10)))?;
        let subscriber = identity(&mut input)?;
        let count = input.array_up_to(MAX_SUBSCRIPTION_SCOPES)?;
        let mut scopes = Vec::new();
        for _ in 0..count {
            input.array(4)?;
            scopes.push(SubscriptionScope {
                issuer: identity(&mut input)?,
                recipient: identity(&mut input)?,
                served_realm: realm(&mut input)?,
                scope: input.text_up_to(MAX_TEXT_BYTES)?.into(),
            });
        }
        let count = input.array_up_to(MAX_CAPABILITIES)?;
        let mut capabilities = Vec::new();
        for _ in 0..count {
            capabilities.push(input.text_up_to(MAX_CAPABILITY_BYTES)?.into());
        }
        let count = input.array_up_to(MAX_SUBSCRIPTION_SCOPES)?;
        let mut public_ingress = Vec::new();
        for _ in 0..count {
            public_ingress.push(u32::try_from(input.uint()?).map_err(|_| AccountError::Field)?);
        }
        let boot_nonce = input.fixed_bytes()?;
        let attempt_counter = u32::try_from(input.uint()?).map_err(|_| AccountError::Field)?;
        let service_control = if input.take_null() {
            None
        } else {
            Some(ServiceControlBinding::read(&mut input)?)
        };
        let exit_installation = if input.take_null() {
            None
        } else {
            Some(crate::account::subnet::ExitInstallationIncarnation(
                input.fixed_bytes()?,
            ))
        };
        let mut network_identities = Vec::new();
        if version == 2 {
            let count = input.array_up_to(MAX_SUBSCRIPTION_SCOPES)?;
            require(count > 0)?;
            for _ in 0..count {
                network_identities.push(
                    NetworkIdentityProof::decode(
                        input.bytes_up_to(MAX_NETWORK_IDENTITY_PROOF_BYTES)?,
                    )
                    .map_err(|_| AccountError::Field)?,
                );
            }
        }
        input.finish()?;
        Ok(Self {
            subscriber,
            scopes,
            capabilities,
            public_ingress,
            boot_nonce,
            attempt_counter,
            service_control,
            exit_installation,
            network_identities,
        })
    }

    /// Verifies the existing carrier, subscriber self-binding and issuer address.
    /// The caller must separately authorize each requested exact scope.
    /// # Errors
    /// Refuses unauthenticated, replayed, misaddressed or wrongly signed requests.
    pub fn from_envelope(
        envelope: &BootstrapEnvelope,
        expected: &EnvelopeExpectation<'_>,
    ) -> Result<Self, ExchangeError> {
        envelope.verify(expected)?;
        if envelope.direction != EnvelopeDirection::Request || envelope.kind != CONFIG_STREAM {
            return Err(BootstrapError::Kind.into());
        }
        let value = Self::decode(&envelope.payload)?;
        if envelope.signer != value.subscriber {
            return Err(ExchangeError::Binding);
        }
        if envelope.recipient != Some(expected.recipient)
            || value.scopes.iter().any(|s| s.issuer != expected.recipient)
        {
            return Err(ExchangeError::Scope);
        }
        Ok(value)
    }
}
