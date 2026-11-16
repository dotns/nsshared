//! Application metadata for versioned complete service reports.

use std::collections::BTreeMap;

use nsshared_codec::cbor::value::{Value, decode_canonical, encode_canonical};

use super::contract::{exact_map, field, map, text};
use super::floor::{array, bounded, ordered, size, tuple};
use super::{ContractError, Digest, FloorContent, domain_digest};

/// Signed server feature for accepting and durably reading Floor v2 reports.
pub const APPLICATION_PROTOCOLS_CAPABILITY: &str = "service_control.application_protocols.v1";

/// An explicit application type attached to a declaration in the same report.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApplicationProtocol {
    /// Exact declaration key in this report.
    pub reference: String,
    /// Lowercase protocol identifier, including types unknown to this consumer.
    pub protocol: String,
}

/// Complete service report with optional application metadata.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VersionedReportContent {
    /// Existing report and any Gateway extensions.
    pub floor: FloorContent,
    /// Explicit application types sorted by declaration key.
    pub application_protocols: Vec<ApplicationProtocol>,
}

impl VersionedReportContent {
    /// Encodes the complete report and digest, preserving legacy encodings without types.
    ///
    /// # Errors
    /// Returns an error for invalid floor content or application metadata.
    pub fn canonical(&self) -> Result<(Vec<u8>, Digest), ContractError> {
        canonical_report(&self.floor, &self.application_protocols)
    }

    /// Decodes a legacy report, Floor v1, or Floor v2 with explicit application types.
    ///
    /// # Errors
    /// Returns an error for unsupported versions or malformed and noncanonical content.
    pub fn decode(input: &[u8]) -> Result<Self, ContractError> {
        let value = decode_canonical(input)?;
        let Value::Map(fields) = &value else {
            return Err(ContractError::InvalidField);
        };
        if !fields
            .iter()
            .any(|(key, value)| key == "floor_version" && *value == Value::UInt(2))
        {
            return Ok(Self {
                floor: FloorContent::decode(input)?,
                application_protocols: vec![],
            });
        }
        size(input)?;
        let fields = exact_map(&value, &["floor_version", "floor", "application_protocols"])?;
        let Value::Bytes(floor) = field(fields, "floor")? else {
            return Err(ContractError::InvalidField);
        };
        let floor = FloorContent::decode(floor)?;
        let application_protocols = array(field(fields, "application_protocols")?)?
            .iter()
            .map(|value| {
                let pair = tuple(value, 2)?;
                Ok(ApplicationProtocol {
                    reference: text(&pair[0])?.into(),
                    protocol: text(&pair[1])?.into(),
                })
            })
            .collect::<Result<_, ContractError>>()?;
        let report = Self {
            floor,
            application_protocols,
        };
        if report.canonical()?.0 != input {
            return Err(ContractError::InvalidEncoding);
        }
        Ok(report)
    }
}

pub(super) fn canonical_report(
    floor: &FloorContent,
    application_protocols: &[ApplicationProtocol],
) -> Result<(Vec<u8>, Digest), ContractError> {
    let (bytes, digest) = floor.canonical()?;
    if application_protocols.is_empty() {
        return Ok((bytes, digest));
    }

    bounded(floor.report.declarations.len())?;
    ordered(application_protocols, |item| &item.reference)?;
    let declarations = floor
        .report
        .declarations
        .iter()
        .map(|declaration| (&declaration.declaration_key, declaration.protocols))
        .collect::<BTreeMap<_, _>>();
    let entries = application_protocols
        .iter()
        .map(|item| {
            let protocol = item.protocol.as_str();
            if !valid_protocol(protocol) {
                return Err(ContractError::InvalidField);
            }
            let transport = declarations
                .get(&item.reference)
                .ok_or(ContractError::InvalidFloorBinding)?;
            if matches!(protocol, "http" | "https") && !transport.tcp {
                return Err(ContractError::InvalidField);
            }
            Ok(Value::Array(vec![
                Value::Text(item.reference.clone()),
                Value::Text(item.protocol.clone()),
            ]))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let encoded = encode_canonical(&map(vec![
        ("floor_version", Value::UInt(2)),
        ("floor", Value::Bytes(bytes)),
        ("application_protocols", Value::Array(entries)),
    ]))?;
    size(&encoded)?;
    let digest = domain_digest("ns.service.floor.v2", &encoded);
    Ok((encoded, digest))
}

fn valid_protocol(protocol: &str) -> bool {
    let bytes = protocol.as_bytes();
    (1..=63).contains(&bytes.len())
        && bytes.first().is_some_and(u8::is_ascii_lowercase)
        && !protocol.ends_with('-')
        && !protocol.contains("--")
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}
