//! Relay component report: a bounded JSON build and deployment observation.
//!
//! Observation only: a receiver records and displays the values and never changes
//! behaviour based on them.
use super::{BuildCapabilities, MAX_BUILD_FEATURES, MAX_FEATURE_TOKEN_BYTES};
use crate::account::families::relay::roster::JsonObject;
use crate::account::{AccountError, codec::ascending, codec::require};
use nsshared_identity::relay_id::{MAX_RELAY_ID_BYTES, RelayId};
use serde::{Deserialize, Serialize};

/// Exact length of the full lowercase hexadecimal source commit.
pub const COMPONENT_GIT_SHA_BYTES: usize = 40;
/// Maximum bytes of the display version; each byte is visible ASCII.
pub const MAX_COMPONENT_VERSION_BYTES: usize = 128;
/// Longest compact JSON encoding of a valid report, derived from the field bounds.
pub const MAX_COMPONENT_REPORT_JSON_BYTES: usize = longest_json();
/// Receiver body limit: [`MAX_COMPONENT_REPORT_JSON_BYTES`] rounded up to a power of two.
pub const MAX_COMPONENT_REPORT_BYTES: usize = MAX_COMPONENT_REPORT_JSON_BYTES.next_power_of_two();

/// A capability the relay started and advertises, in canonical order.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayCapability {
    /// Relay v2 datagrams on the advertised UDP port.
    Udp,
    /// Relay v2 over WebSocket with TLS on the advertised TCP port.
    Wss,
    /// The rendezvous mailbox.
    Mailbox,
    /// The rendezvous registry.
    Registry,
}

/// The relay's configured admission provider.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayAdmissionMode {
    /// Every authenticated full identity.
    Open,
    /// Explicit evaluation fixture identities.
    Roster,
    /// Identities in an NSD-owned snapshot file.
    Snapshot,
    /// A verified signed participant roster.
    Participant,
}

/// The relay's configured deployment mode.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayDeploymentMode {
    /// Evaluation deployment.
    Qualification,
    /// Production deployment.
    Production,
}

impl RelayCapability {
    /// Every capability, in canonical order.
    pub const ALL: [Self; 4] = [Self::Udp, Self::Wss, Self::Mailbox, Self::Registry];

    /// The JSON text of the value, which is also its rendezvous capability token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Wss => "wss",
            Self::Mailbox => "mailbox",
            Self::Registry => "registry",
        }
    }
}

impl RelayAdmissionMode {
    /// The JSON text of the value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Roster => "roster",
            Self::Snapshot => "snapshot",
            Self::Participant => "participant",
        }
    }
}

impl RelayDeploymentMode {
    /// The JSON text of the value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Qualification => "qualification",
            Self::Production => "production",
        }
    }
}

/// One relay's build and deployment observation, sent as a JSON object.
///
/// Absent optional fields are omitted on encode; decode also accepts them as `null`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ComponentReport {
    /// Exact full lowercase source commit.
    pub git_sha: String,
    /// Sender's strictly increasing UTC Unix millisecond timestamp.
    pub sent_at_ms: u64,
    /// Display version: 1 to 128 visible ASCII bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Positive capability version; present exactly when `features` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_version: Option<u32>,
    /// Strictly ascending feature tokens, as in [`BuildCapabilities`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub features: Option<Vec<String>>,
    /// UTC Unix millisecond wall-clock time at which the process started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_ms: Option<u64>,
    /// The canonical `host:port` relay identifier the relay serves and advertises.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_name: Option<String>,
    /// Non-empty capabilities the relay started and advertises, in canonical order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<Vec<RelayCapability>>,
    /// Local member id within a relay region; absent for a standalone relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_member_id: Option<u8>,
    /// `notAfter` of the served WSS leaf certificate, in UTC Unix seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_not_after_s: Option<u64>,
    /// Configured admission provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission_mode: Option<RelayAdmissionMode>,
    /// Configured deployment mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_mode: Option<RelayDeploymentMode>,
}

impl ComponentReport {
    /// The build capabilities, when reported.
    ///
    /// # Errors
    /// Refuses one of `capability_version` and `features` without the other, and an
    /// invalid pair.
    pub fn build_capabilities(&self) -> Result<Option<BuildCapabilities>, AccountError> {
        match (self.capability_version, &self.features) {
            (None, None) => Ok(None),
            (Some(capability_version), Some(features)) => {
                let build = BuildCapabilities {
                    capability_version,
                    features: features.clone(),
                };
                build.validate()?;
                Ok(Some(build))
            }
            _ => Err(AccountError::Field),
        }
    }

    /// Checks every field bound.
    ///
    /// # Errors
    /// Refuses a commit that is not 40 lowercase hex digits, a version outside 1 to 128
    /// visible ASCII bytes, invalid build capabilities, a non-canonical relay identifier,
    /// and empty, unordered or repeated capabilities.
    pub fn validate(&self) -> Result<(), AccountError> {
        self.build_capabilities()?;
        require(
            self.git_sha.len() == COMPONENT_GIT_SHA_BYTES
                && self
                    .git_sha
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                && self.version.as_deref().is_none_or(|version| {
                    (1..=MAX_COMPONENT_VERSION_BYTES).contains(&version.len())
                        && version.bytes().all(|byte| byte.is_ascii_graphic())
                })
                && self
                    .advertised_name
                    .as_deref()
                    .is_none_or(|name| RelayId::parse(name).is_ok())
                && self
                    .enabled
                    .as_deref()
                    .is_none_or(|enabled| !enabled.is_empty() && ascending(enabled)),
        )
    }

    /// Validates and encodes compact JSON of at most [`MAX_COMPONENT_REPORT_JSON_BYTES`].
    ///
    /// # Errors
    /// Refuses an invalid report.
    pub fn to_json(&self) -> Result<Vec<u8>, AccountError> {
        self.validate()?;
        let json = serde_json::to_vec(self)?;
        require(json.len() <= MAX_COMPONENT_REPORT_JSON_BYTES)?;
        Ok(json)
    }

    /// Decodes and validates a report body.
    ///
    /// # Errors
    /// [`AccountError::Bounds`] above [`MAX_COMPONENT_REPORT_BYTES`]; [`AccountError::Json`]
    /// for anything but one object with known, unrepeated fields of the right types; and
    /// the [`Self::validate`] errors.
    pub fn from_json(bytes: &[u8]) -> Result<Self, AccountError> {
        if bytes.len() > MAX_COMPONENT_REPORT_BYTES {
            return Err(AccountError::Bounds);
        }
        let JsonObject(report): JsonObject<Self> = serde_json::from_slice(bytes)?;
        report.validate()?;
        Ok(report)
    }
}

const fn decimal_digits(mut value: u64) -> usize {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

const fn longest_text(texts: &[&str]) -> usize {
    let mut longest = 0;
    let mut index = 0;
    while index < texts.len() {
        if texts[index].len() > longest {
            longest = texts[index].len();
        }
        index += 1;
    }
    longest
}

/// All capabilities, quoted and comma-separated inside brackets.
const fn longest_capabilities() -> usize {
    let mut total = 2 + RelayCapability::ALL.len() - 1;
    let mut index = 0;
    while index < RelayCapability::ALL.len() {
        total += RelayCapability::ALL[index].as_str().len() + 2;
        index += 1;
    }
    total
}

/// `"key":` plus the longest value of each field, joined by commas inside braces.
/// Only the version can need escapes: visible ASCII escapes to at most two bytes.
const fn longest_json() -> usize {
    const fn field(key: &str, value: usize) -> usize {
        key.len() + 3 + value
    }
    let quoted = 2;
    let fields = [
        field("git_sha", COMPONENT_GIT_SHA_BYTES + quoted),
        field("sent_at_ms", decimal_digits(u64::MAX)),
        field("version", 2 * MAX_COMPONENT_VERSION_BYTES + quoted),
        field("capability_version", decimal_digits(u32::MAX as u64)),
        field(
            "features",
            2 + MAX_BUILD_FEATURES * (MAX_FEATURE_TOKEN_BYTES + quoted) + MAX_BUILD_FEATURES - 1,
        ),
        field("started_at_ms", decimal_digits(u64::MAX)),
        field("advertised_name", MAX_RELAY_ID_BYTES + quoted),
        field("enabled", longest_capabilities()),
        field("region_member_id", decimal_digits(u8::MAX as u64)),
        field("tls_not_after_s", decimal_digits(u64::MAX)),
        field(
            "admission_mode",
            longest_text(&[
                RelayAdmissionMode::Open.as_str(),
                RelayAdmissionMode::Roster.as_str(),
                RelayAdmissionMode::Snapshot.as_str(),
                RelayAdmissionMode::Participant.as_str(),
            ]) + quoted,
        ),
        field(
            "deployment_mode",
            longest_text(&[
                RelayDeploymentMode::Qualification.as_str(),
                RelayDeploymentMode::Production.as_str(),
            ]) + quoted,
        ),
    ];
    let mut total = 2 + fields.len() - 1;
    let mut index = 0;
    while index < fields.len() {
        total += fields[index];
        index += 1;
    }
    total
}
