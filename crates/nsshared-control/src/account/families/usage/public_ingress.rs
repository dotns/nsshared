//! Clientless completed public byte quantities with immutable historical ownership.

use crate::{
    account::{
        MAX_BYTES,
        codec::{bounded, identity, token},
        edge::{
            EdgeProtocol, PublicIngressBillingBinding, PublicIngressBillingIncarnation,
            PublicIngressPayer, billing::protocol,
        },
        limits::MAX_TEXT_BYTES,
        node::ReporterIncarnation,
        usage::{
            BatchLossWindow, ServiceBoundary, ServiceDirection, ServiceOperation, UsageError,
            report::field,
        },
    },
    service::ServiceRef,
};
use nsshared_codec::cbor::{CborReader, CborWriter};
use nsshared_identity::{keys::IdentityKey, realm::RealmId};

/// Behavioral machine capability, independent of build feature observations.
/// Both this producer declaration and authenticated NSD profile support are required.
pub const PUBLIC_INGRESS_USAGE_CAPABILITY: &str = "public_ingress_usage_v1";

/// Exact integer public bytes; no headers, framing, request fee or rounding.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicIngressQuantity {
    /// Must be PublicIngress: HTTP DATA release or successful L4 write/send.
    pub boundary: ServiceBoundary,
    /// Visitor-to-backend or backend-to-visitor; visitors have no identity field.
    pub direction: ServiceDirection,
    /// Original independent reporting lifecycle.
    pub reporter: ReporterIncarnation,
    /// Actual completed bytes; successful partial work counts, zero has no fee.
    pub completed_bytes: u64,
    /// Unset until independently measured; never interpreted as zero.
    pub batch_loss_window: BatchLossWindow,
}
impl PublicIngressQuantity {
    fn write(&self, out: &mut CborWriter) -> Result<(), UsageError> {
        field(self.boundary == ServiceBoundary::PublicIngress)?;
        out.array(6)
            .uint(1)
            .uint(self.boundary as u64)
            .uint(self.direction as u64)
            .bytes(&self.reporter.0)
            .uint(self.completed_bytes);
        match self.batch_loss_window {
            BatchLossWindow::Unset => {
                out.null();
            }
            BatchLossWindow::Measured { duration_ms } => {
                out.array(1).uint(duration_ms);
            }
        }
        Ok(())
    }
    fn read(input: &mut CborReader<'_>) -> Result<Self, UsageError> {
        input.array(6)?;
        field(input.uint()? == 1 && input.uint()? == 1)?;
        let direction = match input.uint()? {
            0 => ServiceDirection::ClientToProvider,
            1 => ServiceDirection::ProviderToClient,
            _ => return Err(UsageError::Field),
        };
        let reporter = ReporterIncarnation(input.fixed_bytes()?);
        let completed_bytes = input.uint()?;
        let batch_loss_window = if input.take_null() {
            BatchLossWindow::Unset
        } else {
            input.array(1)?;
            BatchLossWindow::Measured {
                duration_ms: input.uint()?,
            }
        };
        Ok(Self {
            boundary: ServiceBoundary::PublicIngress,
            direction,
            reporter,
            completed_bytes,
            batch_loss_window,
        })
    }
}

/// One clientless route-owned quantity; never a private ServiceGrant or visitor subject.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicIngressUsageRow {
    /// Original full M6 service reference.
    pub resource: ServiceRef,
    /// Original owning route Network.
    pub route_network: RealmId,
    /// Contribution-local route id.
    pub route_id: String,
    /// Public HTTP/TCP/UDP boundary selector.
    pub protocol: EdgeProtocol,
    /// Reporting gateway, distinct from the publisher.
    pub gateway: IdentityKey,
    /// Publishing Node.
    pub backend: IdentityKey,
    /// Must be ServiceOperation::PublicIngress (4).
    pub operation: ServiceOperation,
    /// Original immutable route billing lifetime.
    pub billing_incarnation: PublicIngressBillingIncarnation,
    /// Historically captured Network and Organization.
    pub payer: PublicIngressPayer,
    /// Completed bytes in one direction and reporter lifecycle.
    pub quantity: PublicIngressQuantity,
}
impl PublicIngressUsageRow {
    pub(in crate::account) fn write(&self, out: &mut CborWriter) -> Result<(), UsageError> {
        token(&self.route_id)?;
        field(
            self.operation == ServiceOperation::PublicIngress
                && self.billing_incarnation.0 != [0; 16]
                && self.resource.network_id == *self.route_network.as_bytes()
                && self.payer.network == self.route_network,
        )?;
        out.array(10)
            .bytes(&self.resource.canonical().map_err(|_| UsageError::Field)?)
            .bytes(self.route_network.as_bytes())
            .text(&self.route_id)
            .uint(self.protocol as u64)
            .bytes(self.gateway.as_bytes())
            .bytes(self.backend.as_bytes())
            .uint(4)
            .bytes(&self.billing_incarnation.0);
        self.payer.write(out)?;
        self.quantity.write(out)
    }
    pub(in crate::account) fn read(input: &mut CborReader<'_>) -> Result<Self, UsageError> {
        input.array(10)?;
        let resource =
            ServiceRef::decode(input.bytes_up_to(MAX_BYTES)?).map_err(|_| UsageError::Field)?;
        let route_network = RealmId::from_bytes(input.fixed_bytes()?);
        let route_id = input.text_up_to(MAX_TEXT_BYTES)?.to_owned();
        let protocol = protocol(input)?;
        let gateway = identity(input)?;
        let backend = identity(input)?;
        field(input.uint()? == 4)?;
        Ok(Self {
            resource,
            route_network,
            route_id,
            protocol,
            gateway,
            backend,
            operation: ServiceOperation::PublicIngress,
            billing_incarnation: PublicIngressBillingIncarnation(input.fixed_bytes()?),
            payer: PublicIngressPayer::read(input)?,
            quantity: PublicIngressQuantity::read(input)?,
        })
    }
    /// Encodes exact clientless ownership and a completed byte quantity.
    /// # Errors
    /// Refuses invalid operation, unit, lifetime, payer, resource Network or bounds.
    pub fn canonical(&self) -> Result<Vec<u8>, UsageError> {
        let mut out = CborWriter::default();
        self.write(&mut out)?;
        Ok(bounded(out.into_bytes())?)
    }
    /// Decodes one fixed ten-field row, without inferring historical authority.
    /// # Errors
    /// Refuses malformed/noncanonical input, extra fields or inconsistent ownership.
    pub fn decode(bytes: &[u8]) -> Result<Self, UsageError> {
        let mut input = CborReader::new(bytes, MAX_BYTES)?;
        let value = Self::read(&mut input)?;
        input.finish()?;
        value.canonical()?;
        Ok(value)
    }
    /// Compares every captured row field with independently retained immutable history.
    /// Current route withdrawal/expiry is deliberately not consulted for settlement.
    /// # Errors
    /// Refuses invalid rows/history or any original attribution disagreement.
    pub fn validate_binding(
        &self,
        historical: &PublicIngressBillingBinding,
    ) -> Result<(), UsageError> {
        self.canonical()?;
        historical.canonical()?;
        if self.resource != historical.resource
            || self.route_network != historical.route_network
            || self.route_id != historical.route_id
            || self.protocol != historical.protocol
            || self.gateway != historical.gateway
            || self.backend != historical.backend
            || self.billing_incarnation != historical.incarnation
            || self.payer != historical.payer
        {
            return Err(UsageError::HistoricalBinding);
        }
        Ok(())
    }
    /// Canonical aggregation key within an independent reporter/profile domain.
    /// Includes original source/resource/gateway/payer history, protocol, byte unit
    /// and direction. Excludes quantity, loss observation and publication refreshes.
    /// # Errors
    /// Refuses missing/mismatched or malformed historical binding; never guesses a payer.
    pub fn aggregation_key(
        &self,
        historical: &PublicIngressBillingBinding,
    ) -> Result<Vec<u8>, UsageError> {
        self.validate_binding(historical)?;
        let mut out = CborWriter::default();
        out.array(4)
            .uint(1)
            .bytes(&historical.canonical()?)
            .uint(self.quantity.boundary as u64)
            .uint(self.quantity.direction as u64);
        Ok(bounded(out.into_bytes())?)
    }
}
