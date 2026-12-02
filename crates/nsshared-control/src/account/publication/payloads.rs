//! Owning-family payload decoding of publication events; the generic envelope never
//! interprets payload bytes.

use crate::{
    account::publication::envelope::PublicationError,
    account::publication::envelope::PublicationEvent,
};
use nsshared_identity::keys::IdentityKey;
use nsshared_identity::realm::RealmId;

impl PublicationEvent<'_> {
    /// Maps nonempty profile kinds to their owning typed catalogue.
    /// Empty payloads and other kinds return None; decoding establishes no authority.
    /// Callers must compare independently accepted reporter or membership context.
    /// # Errors
    /// Refuses malformed profile payloads and reporter/recipient disagreement.
    pub fn decode_profile_payload(
        &self,
    ) -> Result<
        Option<crate::account::usage::ProfilePublicationPayload>,
        crate::account::AccountError,
    > {
        use crate::{
            account::usage::NodeControlProfilePublication,
            account::usage::ProfilePublicationPayload, account::usage::UsageProfilePublication,
        };
        let content = self.content();
        if content.payload.is_empty() {
            return Ok(None);
        }
        match (content.key.family, content.key.kind) {
            (9, "usage-profile") => {
                let value = UsageProfilePublication::decode(content.payload)?;
                value.validate_reporter(content.key.recipient)?;
                Ok(Some(ProfilePublicationPayload::Usage(value)))
            }
            (10, "node-control-profile") => Ok(Some(ProfilePublicationPayload::NodeControl(
                NodeControlProfilePublication::decode(content.payload)?,
            ))),
            _ => Ok(None),
        }
    }

    /// Decodes only provider grant kinds, comparing signed envelope facts.
    /// Empty withdrawal and unrelated kinds return None.
    /// # Errors
    /// Refuses wrong payload types, recipients, issuers, families or revisions.
    pub fn decode_grant_payload(
        &self,
    ) -> Result<Option<crate::account::grants::GrantPublication>, PublicationError> {
        let content = self.content();
        if !matches!(
            (content.key.family, content.key.kind),
            (3, "egress-grants") | (4, "exit-grants")
        ) || content.payload.is_empty()
        {
            return Ok(None);
        }
        let value = crate::account::grants::GrantPublication::decode(content.payload)
            .map_err(|_| PublicationError::Field)?;
        if value.family != content.key.family
            || value.issuer != content.key.issuer
            || value.recipient != content.key.recipient
            || value.revision != content.version
        {
            return Err(PublicationError::Field);
        }
        Ok(Some(value))
    }

    /// Legacy v1-only client decoder, never provider grants; v2 is refused.
    /// Use decode_consumer_subnet_payload to retain v2 admission.
    /// Empty withdrawal and unrelated kinds return None.
    /// # Errors
    /// Refuses malformed routes or disagreement with event recipient/revision.
    pub fn decode_subnet_payload(
        &self,
    ) -> Result<Option<crate::account::subnet::SubnetPublication>, PublicationError> {
        let content = self.content();
        if (content.key.family, content.key.kind) != (4, "subnet-routes")
            || content.payload.is_empty()
        {
            return Ok(None);
        }
        let value = crate::account::subnet::SubnetPublication::decode(content.payload)
            .map_err(|_| PublicationError::Field)?;
        if value.recipient != *content.key.recipient.as_bytes() || value.revision != content.version
        {
            return Err(PublicationError::Field);
        }
        Ok(Some(value))
    }

    /// Decodes v1/v2 consumer routes, preserving the version and admission.
    /// Unrelated kinds and authenticated empty carrier withdrawals return None.
    /// # Errors
    /// Refuses malformed payloads or wrong recipient/revision; v2 also checks nodes/Network.
    /// Independently accepted membership must still pass validate_routing_context.
    pub fn decode_consumer_subnet_payload(
        &self,
    ) -> Result<Option<crate::account::subnet::ConsumerSubnetPublication>, PublicationError> {
        let content = self.content();
        if (content.key.family, content.key.kind) != (4, "subnet-routes") {
            return Ok(None);
        }
        if content.payload.is_empty() {
            return Ok(None);
        }
        let value = crate::account::subnet::ConsumerSubnetPublication::decode(content.payload)
            .map_err(|_| PublicationError::Field)?;
        if value.recipient() != *content.key.recipient.as_bytes()
            || value.revision() != content.version
        {
            return Err(PublicationError::Field);
        }
        // Preserve the legacy v1 decoder contract; routing context validates its scope.
        if matches!(
            value,
            crate::account::subnet::ConsumerSubnetPublication::V2(_)
        ) && (content.channel != crate::account::publication::PublicationChannel::Snapshot
            || content.key.scope != "nodes"
            || value.network_id() != *content.key.served_realm.as_bytes())
        {
            return Err(PublicationError::Scope);
        }
        Ok(Some(value))
    }

    /// Decodes only the provider inventory kind; decoding conveys no authority.
    /// Empty carrier withdrawals and unrelated kinds return None.
    /// # Errors
    /// Refuses malformed or noncanonical mapping payloads.
    pub fn decode_provider_mapping_payload(
        &self,
    ) -> Result<Option<crate::account::subnet::ProviderMappings>, PublicationError> {
        let content = self.content();
        if (content.key.family, content.key.kind) != (4, "provider-mappings")
            || content.payload.is_empty()
        {
            return Ok(None);
        }
        crate::account::subnet::ProviderMappings::decode(content.payload)
            .map(Some)
            .map_err(|_| PublicationError::Field)
    }

    /// Decodes complete LAN DNS authority and checks its signed recipient and Network.
    /// A withdrawal has a canonical payload with two empty lists.
    ///
    /// # Errors
    /// Refuses partial, missing, invalid, or incorrectly scoped LAN DNS payloads.
    pub fn decode_subnet_lan_dns_payload(
        &self,
    ) -> Result<Option<crate::account::subnet::SubnetLanDnsPublication>, PublicationError> {
        let content = self.content();
        if (content.key.family, content.key.kind) != (4, "subnet-lan-dns") {
            return Ok(None);
        }
        if !content.complete
            || content.channel != crate::account::publication::PublicationChannel::Snapshot
            || content.key.scope != "nodes"
        {
            return Err(PublicationError::Scope);
        }
        let value = crate::account::subnet::SubnetLanDnsPublication::decode(content.payload)
            .map_err(|_| PublicationError::Field)?;
        if value.recipient != *content.key.recipient.as_bytes()
            || value.network_id != *content.key.served_realm.as_bytes()
        {
            return Err(PublicationError::Scope);
        }
        Ok(Some(value))
    }

    /// Compares routing collections against independently accepted identity and membership.
    /// Source signatures and pending delivery still require the source decision API.
    /// Empty withdrawals retain the same recipient, Network and source-scope fences.
    /// # Errors
    /// Refuses unrelated kinds, mismatched context, wrong scopes or invalid payloads.
    pub fn validate_routing_context(
        &self,
        recipient: IdentityKey,
        membership: &crate::account::control::exchange::MembershipScope,
    ) -> Result<(), PublicationError> {
        let content = self.content();
        let scope = match (content.key.family, content.key.kind) {
            (3, "egress-grants") => "egress",
            (4, "exit-grants" | "subnet-routes" | "subnet-lan-dns" | "provider-mappings") => {
                "nodes"
            }
            _ => return Err(PublicationError::Field),
        };
        if content.key.recipient != recipient {
            return Err(PublicationError::Recipient);
        }
        if content.key.scope != scope
            || content.key.served_realm != RealmId::from_bytes(membership.network_id)
        {
            return Err(PublicationError::Scope);
        }
        self.decode_provider_mapping_payload()?;
        if let Some(value) = self.decode_subnet_lan_dns_payload()?
            && value.nsd_id != membership.nsd_id
        {
            return Err(PublicationError::Scope);
        }
        if let Some(value) = self.decode_consumer_subnet_payload()?
            && (value.recipient() != *recipient.as_bytes()
                || value.nsd_id() != membership.nsd_id
                || value.network_id() != membership.network_id)
        {
            return Err(PublicationError::Scope);
        }
        if let Some(value) = self.decode_grant_payload()?
            && value.grants.iter().any(|grant| {
                grant.resource.nsd_id != membership.nsd_id
                    || grant.resource.network_id != membership.network_id
            })
        {
            return Err(PublicationError::Scope);
        }
        Ok(())
    }
}

impl PublicationEvent<'_> {
    /// Decodes only the separate observational Exit readiness kind.
    /// # Errors
    /// Refuses wrong channel, scope, issuer/recipient, revision or positive fetch failure.
    pub fn decode_exit_readiness_payload(
        &self,
    ) -> Result<Option<crate::account::subnet::ExitReadinessPublication>, PublicationError> {
        use crate::account::publication::{PublicationChannel, PublicationOutcome};
        let content = self.content();
        if (content.key.family, content.key.kind) != (4, "exit-readiness") {
            return Ok(None);
        }
        if content.channel != PublicationChannel::Snapshot || content.key.scope != "nodes" {
            return Err(PublicationError::Scope);
        }
        if content.payload.is_empty() {
            return Ok(None);
        }
        let value = crate::account::subnet::ExitReadinessPublication::decode(content.payload)
            .map_err(|_| PublicationError::Field)?;
        if value.recipient != content.key.recipient
            || value.revision != content.version
            || value.network_id != *content.key.served_realm.as_bytes()
            || (content.outcome == PublicationOutcome::FetchFailed
                && !value.confirmations.is_empty())
            || value
                .confirmations
                .iter()
                .any(|c| c.context.receipt.command.binding.binding.nsd != content.key.issuer)
        {
            return Err(PublicationError::Scope);
        }
        Ok(Some(value))
    }
    /// Checks readiness against independently accepted source and membership custody.
    /// Signature, current-source and delivery acceptance remain separate mandatory steps.
    /// # Errors
    /// Refuses foreign source/recipient/Network, channel, scope or proof collections.
    pub fn validate_exit_readiness_context(
        &self,
        source: &crate::account::publication::SourceBinding,
        membership: &crate::account::control::exchange::MembershipScope,
    ) -> Result<(), PublicationError> {
        use crate::account::publication::PublicationChannel;
        let content = self.content();
        source.canonical().map_err(|_| PublicationError::Field)?;
        if (content.key.family, content.key.kind) != (4, "exit-readiness")
            || content.channel != PublicationChannel::Snapshot
            || source.scope != "nodes"
            || content.key.scope != source.scope
            || content.key.issuer != source.nsd
            || content.key.recipient != source.recipient
            || content.key.served_realm != source.served_realm
            || source.source_node != source.recipient
            || membership.network_id != *source.served_realm.as_bytes()
        {
            return Err(PublicationError::Scope);
        }
        if let Some(value) = self.decode_exit_readiness_payload()?
            && (value.nsd_id != membership.nsd_id
                || value.network_id != membership.network_id
                || value
                    .confirmations
                    .iter()
                    .any(|c| c.context.receipt.command.binding.binding != *source))
        {
            return Err(PublicationError::Scope);
        }
        Ok(())
    }
}

impl PublicationEvent<'_> {
    /// Decodes the separate family-7 billing kind and joins all signed envelope facts.
    /// Other kinds and empty carrier withdrawals return None; this grants no traffic authority.
    /// # Errors
    /// Refuses malformed bindings, mismatched scope/version or failed positive fetches.
    pub fn decode_public_ingress_billing_payload(
        &self,
    ) -> Result<Option<crate::account::edge::PublicIngressBillingPublication>, PublicationError>
    {
        let content = self.content();
        if (content.key.family, content.key.kind) != (7, "public-ingress-billing")
            || content.payload.is_empty()
        {
            return Ok(None);
        }
        let value = crate::account::edge::PublicIngressBillingPublication::decode(content.payload)
            .map_err(|_| PublicationError::Field)?;
        value
            .validate_publication(content)
            .map_err(|_| PublicationError::Scope)?;
        Ok(Some(value))
    }
}
