use crate::{
    account::AccountError, account::SCHEMA, account::codec::reader, account::codec::require,
    account::limits::MAX_TEXT_BYTES, account::publication::envelope::PublicationChannel,
};
use nsshared_codec::cbor::CborWriter;

/// Stable family identifiers of the eleven account families.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub enum FamilyId {
    /// Enrollment and own Node binding.
    Enrollment = 1,
    /// Complete served realms and peer contributions.
    RealmsPeers,
    /// Ordinary Egress grants.
    Egress,
    /// Exit Subnet grants and selection.
    ExitSubnet,
    /// Explicit payer assignments.
    Payer,
    /// Withdrawal and fresh-incarnation regrant.
    Withdrawal,
    /// Public edge names, backends, authentication and material.
    PublicEdge,
    /// Relay directory and independent participant admission.
    /// Shared credentials and separate eligibility bindings preserve these registry bytes.
    Relay,
    /// Usage reports and versioned units.
    Usage,
    /// Ordinary Node-control vocabulary; codec in [`crate::node_control`].
    NodeControl,
    /// Mapping or retirement of the old surface.
    V1Replacement,
}

/// Existing M6 contract groups; these are references, never replacement types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum M6Reuse {
    /// Id, Identity, Digest and ServiceRef.
    Identities,
    /// Declaration, ReportContent and their exact canonical bytes.
    Declarations,
    /// ListenerIntent and its digest.
    Listeners,
    /// Snapshot, its component types, validated service labels and digest.
    Snapshots,
    /// All MessageBody variants, codec, constants, errors and revisions.
    Messages,
    /// Existing service-control-v1.json bytes and vector tests.
    Vectors,
}

impl M6Reuse {
    const fn name(self) -> &'static str {
        match self {
            Self::Identities => "identities",
            Self::Declarations => "declarations",
            Self::Listeners => "listeners",
            Self::Snapshots => "snapshots",
            Self::Messages => "messages",
            Self::Vectors => "vectors",
        }
    }
}

/// Only a validated complete publication clears these kinds in its named scope.
/// A complete empty set withdraws that scope; missing or malformed content fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplacementRule {
    /// Complete publication identifier.
    pub publication: &'static str,
    /// Replaced kinds, comma-separated; `|` distinguishes separately named scopes.
    pub clears: &'static str,
}

/// One immutable family registration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FamilyRegistration {
    /// Stable identifier.
    pub id: FamilyId,
    /// Family wire version.
    pub version: u64,
    /// Stable family name.
    pub name: &'static str,
    /// Complete replacement semantics.
    pub replacement: ReplacementRule,
    /// Owning specification of the family payloads.
    pub owner: &'static str,
    /// Existing M6 groups reused whenever this family carries service work.
    pub m6: &'static [M6Reuse],
}

use M6Reuse::{Declarations, Identities, Listeners, Messages, Snapshots, Vectors};

macro_rules! family {
    ($id:ident, $name:literal, $publication:literal, $clears:literal, [$($extra:ident),*]) => {
        FamilyRegistration {
            id: FamilyId::$id,
            version: 1,
            name: $name,
            replacement: ReplacementRule { publication: $publication, clears: $clears },
            owner: "account-payload-profile",
            m6: &[Identities, $($extra,)* Messages, Vectors],
        }
    };
}

/// Complete family registry in stable identifier order.
pub const FAMILIES: [FamilyRegistration; 11] = [
    family!(
        Enrollment,
        "enrollment",
        "own-node",
        "binding,capabilities,endpoints",
        [Declarations]
    ),
    family!(
        RealmsPeers,
        "realms-peers",
        "realm-peers",
        "realms,peer-contributions",
        [Snapshots]
    ),
    family!(
        Egress,
        "egress",
        "egress-grants",
        "resources,grants,payers",
        [Declarations, Listeners, Snapshots]
    ),
    family!(
        ExitSubnet,
        "exit-subnet",
        "exit-grants",
        "routes,grants,exclusions,bypasses,selection",
        [Listeners, Snapshots]
    ),
    family!(Payer, "payer", "payer-bindings", "payers", [Snapshots]),
    family!(
        Withdrawal,
        "withdrawal",
        "resource-authority",
        "authority,incarnations",
        [Snapshots]
    ),
    family!(
        PublicEdge,
        "public-edge",
        "public-edge",
        "backends,names,aliases,ports,domains,subjects,auth,materials",
        [Declarations, Listeners, Snapshots]
    ),
    family!(
        Relay,
        "relay",
        "relay-directory-roster",
        "directory|identity-classes",
        [Snapshots]
    ),
    family!(
        Usage,
        "usage",
        "usage-profile",
        "units,reporters,parameters",
        []
    ),
    family!(
        NodeControl,
        "node-control",
        "node-control-profile",
        "vocabulary,capabilities",
        []
    ),
    family!(
        V1Replacement,
        "v1-replacement",
        "surface-map",
        "mappings,retirements",
        [Declarations, Listeners, Snapshots]
    ),
];

/// The exact immutable family registry, including replacement and reuse rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FamilyRegistry;

impl FamilyRegistry {
    /// Exact per-kind replacement rule; additional kinds do not change family IDs.
    /// The canonical family registry retains each family's primary publication.
    #[must_use]
    pub fn replacement(self, family: u64, kind: &str) -> Option<ReplacementRule> {
        if (family, kind) == (7, "public-ingress-billing") {
            return Some(ReplacementRule {
                publication: "public-ingress-billing",
                clears: "billing-bindings",
            });
        }
        if (family, kind) == (4, "exit-readiness") {
            return Some(ReplacementRule {
                publication: "exit-readiness",
                clears: "confirmations",
            });
        }
        if (family, kind) == (4, "provider-mappings") {
            return Some(ReplacementRule {
                publication: "provider-mappings",
                clears: "mappings",
            });
        }
        if (family, kind) == (4, "subnet-lan-dns") {
            return Some(ReplacementRule {
                publication: "subnet-lan-dns",
                clears: "literal-suffixes,directed-pairs",
            });
        }
        // Replacement also replaces v2 admission/class; v1 inherits neither.
        if (family, kind) == (4, "subnet-routes") {
            return Some(ReplacementRule {
                publication: "subnet-routes",
                clears: "routes,exclusions,bypasses,selection",
            });
        }
        FAMILIES
            .iter()
            .find(|entry| entry.id as u64 == family && entry.replacement.publication == kind)
            .map(|entry| entry.replacement)
    }

    /// Encodes every registered family with canonical CBOR.
    #[must_use]
    pub fn canonical(self) -> Vec<u8> {
        let mut out = CborWriter::default();
        out.array(2).uint(SCHEMA).array(FAMILIES.len());
        for family in FAMILIES {
            out.array(7)
                .uint(family.id as u64)
                .uint(family.version)
                .text(family.name)
                .text(family.replacement.publication)
                .text(family.replacement.clears)
                .text(family.owner)
                .array(family.m6.len());
            for item in family.m6 {
                out.text(item.name());
            }
        }
        out.into_bytes()
    }

    /// Decodes the exact supported registry, refusing altered or missing entries.
    ///
    /// # Errors
    /// Rejects malformed CBOR or any unrecognized registry semantics.
    pub fn decode(bytes: &[u8]) -> Result<Self, AccountError> {
        let mut input = reader(bytes, 2)?;
        input.array(FAMILIES.len() as u64)?;
        for family in FAMILIES {
            input.array(7)?;
            require(input.uint()? == family.id as u64)?;
            require(input.uint()? == family.version)?;
            require(input.text_up_to(128)? == family.name)?;
            require(input.text_up_to(128)? == family.replacement.publication)?;
            require(input.text_up_to(MAX_TEXT_BYTES)? == family.replacement.clears)?;
            require(input.text_up_to(128)? == family.owner)?;
            input.array(family.m6.len() as u64)?;
            for item in family.m6 {
                require(input.text_up_to(32)? == item.name())?;
            }
        }
        input.finish()?;
        Ok(Self)
    }
}

/// The delivery channel that owns a family kind; unknown pairs confer no authority.
#[must_use]
pub fn publication_channel(family: u64, kind: &str) -> Option<PublicationChannel> {
    match (family, kind) {
        (1, "own-node")
        | (6, "resource-authority")
        | (7, "public-edge")
        | (7, "public-ingress-billing")
        | (8, "identity-classes")
        | (9, "usage-profile")
        | (10, "node-control-profile")
        | (11, "policy-version") => Some(PublicationChannel::Stream),
        (2, "realm-peers")
        | (3, "egress-grants")
        | (4, "exit-grants")
        | (4, "exit-readiness")
        | (4, "subnet-routes")
        | (4, "subnet-lan-dns")
        | (4, "provider-mappings")
        | (5, "payer-bindings")
        | (8, "directory")
        | (11, "node-l3") => Some(PublicationChannel::Snapshot),
        _ => None,
    }
}
