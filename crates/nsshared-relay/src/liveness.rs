//! Bodies and wire values for the NSR2 relay liveness extension.

/// GOING_AWAY body `[incarnation, mac]` for a confirmed UDP attachment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GoingAway {
    /// The draining attachment's incarnation.
    pub incarnation: u64,
    /// The reply MAC under the attachment's session key.
    pub mac: [u8; 32],
}

/// The attachment state tested by DATA_PROBE.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum DataProbeMode {
    /// 0: confirmed attachment.
    Confirmed = 0,
    /// 1: tentative attachment.
    Tentative = 1,
}

/// DATA_PROBE body `[incarnation, probe_seq, mode, mac]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataProbe {
    /// The probed attachment's incarnation.
    pub incarnation: u64,
    /// The nonzero probe sequence, independent of other sequences.
    pub probe_seq: u64,
    /// The attachment state to test.
    pub mode: DataProbeMode,
    /// The control MAC under the attachment's session key.
    pub mac: [u8; 32],
}

/// The authenticated result of a DATA_PROBE.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum DataEchoResult {
    /// 0: confirmed DATA path traversal.
    Confirmed = 0,
    /// 1: tentative DATA path traversal.
    Tentative = 1,
    /// 2: a known probe-service admission failure, with no traversal proof.
    Indeterminate = 2,
}

/// DATA_ECHO body `[incarnation, probe_seq, result, mac]`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataEcho {
    /// The request's incarnation.
    pub incarnation: u64,
    /// The request's nonzero probe sequence.
    pub probe_seq: u64,
    /// The outcome for the matching request.
    pub result: DataEchoResult,
    /// The reply MAC under the attachment's session key.
    pub mac: [u8; 32],
}

impl DataEcho {
    /// Returns the result for a matching request body. An indeterminate result
    /// correlates with either mode and provides no positive proof.
    ///
    /// The caller must verify the MAC, slots and carrier binding and supply the
    /// current outstanding, unexpired probe for that attachment.
    #[must_use]
    pub fn result_for(&self, probe: &DataProbe) -> Option<DataEchoResult> {
        if self.incarnation != probe.incarnation
            || self.probe_seq != probe.probe_seq
            || self.probe_seq == 0
        {
            return None;
        }
        match (probe.mode, self.result) {
            (DataProbeMode::Confirmed, DataEchoResult::Confirmed)
            | (DataProbeMode::Tentative, DataEchoResult::Tentative)
            | (_, DataEchoResult::Indeterminate) => Some(self.result),
            _ => None,
        }
    }
}
