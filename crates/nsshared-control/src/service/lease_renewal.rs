//! Caller-side rules of long Service lease renewal in the Node heartbeat
//! (`service_lease_renewal.v1`).
//!
//! The wire forms are the nine-item `NodeHeartbeatRequest` and the five-item
//! `NodeHeartbeatResponse` in `nsshared_control::account::control`. This
//! module holds the capability, the bounds, the item codes and their
//! classification, the `Unrenew` rule and the timing rules.

use super::{
    ERROR_CODES, LONG_LEASE_CAPABILITY, LeaseRefusalAction, PUBLISHER_NOT_READY,
    RUNTIME_BIND_V2_CAPABILITY, classify_lease_refusal,
};

/// The authority renews held long Service leases from a renewal section of
/// `node.heartbeat`.
///
/// Advertised in the signed `info.get` capability list only while the
/// authority decodes and answers renewal sections. It requires
/// [`LONG_LEASE_CAPABILITY`], [`RUNTIME_BIND_V2_CAPABILITY`] and an accepted v2
/// declaration with long admission.
pub const LEASE_RENEWAL_CAPABILITY: &str = "service_lease_renewal.v1";
/// Largest number of consumer and publisher items in one renewal section.
pub const MAX_RENEWAL_ITEMS: usize = 1024;
/// Largest number of groups in one renewal section.
pub const MAX_RENEWAL_GROUPS: usize = 64;
/// Largest number of consumer items, and of publisher items, in one group.
pub const MAX_RENEWAL_GROUP_ITEMS: usize = 256;
/// A Service not renewed by any path is sent in a `lease.acquire` once less
/// than this lifetime remains on its permit, in milliseconds.
pub const RENEWAL_SAFETY_NET_MS: u64 = 60_000;
/// A caller may send the heartbeat early when its timer would be later than
/// this after a due renewal, in milliseconds.
pub const RENEWAL_HEARTBEAT_LATENESS_MS: u64 = 2_000;

/// Wire text of a renewed item.
const RENEWED: &str = "ok";
/// Wire text of an item that the caller must send in a `lease.acquire`.
const ACQUIRE: &str = "acquire";
/// Wire text of a publisher item that the caller must send in a `LeaseRefresh`.
const REPROOF: &str = "reproof";

/// Outcome code of one renewal item.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum RenewalCode {
    /// `ok`: renewed from the heartbeat's original request anchor.
    Renewed,
    /// `acquire`: the authority cannot renew the item in place.
    Acquire,
    /// `reproof`: publisher only; the listener needs a `LeaseRefresh`.
    Reproof,
    /// An M6 lease refusal code ([`renewal_refusal_code`]).
    Refused(&'static str),
}

impl RenewalCode {
    /// Returns the wire text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Renewed => RENEWED,
            Self::Acquire => ACQUIRE,
            Self::Reproof => REPROOF,
            Self::Refused(code) => code,
        }
    }

    /// Reads the wire text of an item in a consumer (`publisher = false`) or
    /// publisher list, or `None` when the code is not allowed there.
    #[must_use]
    pub fn parse(text: &str, publisher: bool) -> Option<Self> {
        match text {
            RENEWED => Some(Self::Renewed),
            ACQUIRE => Some(Self::Acquire),
            REPROOF => publisher.then_some(Self::Reproof),
            _ => renewal_refusal_code(text, publisher).map(Self::Refused),
        }
    }

    /// Whether this code is allowed for an item in a consumer
    /// (`publisher = false`) or publisher list.
    #[must_use]
    pub fn allowed(self, publisher: bool) -> bool {
        Self::parse(self.as_str(), publisher) == Some(self)
    }
}

/// Returns the refusal code an item of a consumer (`publisher = false`) or
/// publisher list may carry, as a static string, or `None`.
///
/// The codes are the M6 lease refusal codes of a typed `lease.result`.
/// `publisher-not-ready` is a consumer refusal. The stream attestation codes
/// are not item codes: a heartbeat answers them as the Node liveness refusal
/// `attestation_required`.
#[must_use]
pub fn renewal_refusal_code(code: &str, publisher: bool) -> Option<&'static str> {
    if !publisher && code == PUBLISHER_NOT_READY {
        return Some(PUBLISHER_NOT_READY);
    }
    ERROR_CODES.iter().copied().find(|known| *known == code)
}

/// Caller action for one item of a validated renewal result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RenewalAction {
    /// Set the deadline to the heartbeat's original anchor plus `remaining_ms`,
    /// keeping the later of the current and the new deadline.
    Renewed,
    /// Keep the permit at its current deadline and send the Service in the
    /// next `lease.acquire` now.
    Acquire,
    /// Keep the listener validity and send its `LeaseRefresh` now.
    Reproof,
    /// Apply this lease refusal action to this Service only.
    Refused(LeaseRefusalAction),
}

/// Classifies one item of a renewal result that passed
/// `NodeHeartbeatResponse::receipt_for`.
///
/// A refused item is classified with [`classify_lease_refusal`], exactly as
/// the same code in a `lease.results` item, and affects that Service only.
/// A request-level outcome of the heartbeat, such as a Node liveness
/// refusal, renews no item and is not classified here.
#[must_use]
pub fn classify_renewal_item(code: RenewalCode) -> RenewalAction {
    match code {
        RenewalCode::Renewed => RenewalAction::Renewed,
        RenewalCode::Acquire => RenewalAction::Acquire,
        RenewalCode::Reproof => RenewalAction::Reproof,
        RenewalCode::Refused(code) => RenewalAction::Refused(classify_lease_refusal(code)),
    }
}

/// The caller's verified renewal support, with the `Unrenew` rule.
///
/// `K` identifies the endpoint, authority and authority epoch of one signed
/// `info.get` capability list. Support holds only for the scope it was
/// verified for. After [`Self::unrenew`] it stays withdrawn for that scope,
/// even when the same scope advertises the capability again, until a
/// different scope is verified.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalSupport<K> {
    current: Option<(K, bool)>,
    withdrawn: Option<K>,
}

impl<K> Default for RenewalSupport<K> {
    fn default() -> Self {
        Self {
            current: None,
            withdrawn: None,
        }
    }
}

impl<K: Eq> RenewalSupport<K> {
    /// Starts without verified support.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            current: None,
            withdrawn: None,
        }
    }

    /// Records the authenticated `info.get` capability list of `scope`.
    ///
    /// Support needs [`LEASE_RENEWAL_CAPABILITY`], [`LONG_LEASE_CAPABILITY`]
    /// and [`RUNTIME_BIND_V2_CAPABILITY`] in the list. A scope withdrawn by
    /// [`Self::unrenew`] stays withdrawn. Any other scope replaces the
    /// current one and ends the earlier withdrawal.
    pub fn verified<I, S>(&mut self, scope: K, capabilities: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        if self.withdrawn.as_ref() == Some(&scope) {
            self.current = Some((scope, false));
            return;
        }
        let mut found = [false; 3];
        for capability in capabilities {
            let capability = capability.as_ref();
            for (index, required) in [
                LEASE_RENEWAL_CAPABILITY,
                LONG_LEASE_CAPABILITY,
                RUNTIME_BIND_V2_CAPABILITY,
            ]
            .iter()
            .enumerate()
            {
                if capability == *required {
                    found[index] = true;
                }
            }
        }
        self.withdrawn = None;
        self.current = Some((scope, found.iter().all(|found| *found)));
    }

    /// Whether the caller may attach a renewal section to a heartbeat sent to
    /// `scope`. The runtime also needs an accepted v2 declaration with long
    /// admission (`long_admitted`).
    #[must_use]
    pub fn enabled(&self, scope: &K, long_admitted: bool) -> bool {
        long_admitted
            && self
                .current
                .as_ref()
                .is_some_and(|(current, supported)| *supported && current == scope)
    }

    /// Applies `Unrenew` for `scope`: an unsigned HTTP 4xx answered a
    /// heartbeat with a renewal section, or `receipt_for` returned `Unrenew`.
    ///
    /// Withdraws support until a different scope is verified and returns
    /// `true`. An answer from a scope that is no longer current changes
    /// nothing and returns `false`. Every permit keeps its deadline; the
    /// caller renews by `lease.acquire` and `LeaseRefresh` again.
    pub fn unrenew(&mut self, scope: &K) -> bool
    where
        K: Clone,
    {
        match &mut self.current {
            Some((current, supported)) if current == scope => {
                *supported = false;
                self.withdrawn = Some(scope.clone());
                true
            }
            _ => false,
        }
    }
}

/// Whether the safety net sends a Service in a `lease.acquire` now.
///
/// `remaining_ms` is the lifetime left on the Service's permit or listener
/// validity at `now`. Less than [`RENEWAL_SAFETY_NET_MS`] left means no path
/// renewed it in time. The rule holds whatever the renewal state.
#[must_use]
pub const fn renewal_safety_net_due(remaining_ms: u64) -> bool {
    remaining_ms < RENEWAL_SAFETY_NET_MS
}

/// Returns when to send the next heartbeat of a runtime that holds long leases.
///
/// `next_heartbeat_ms` is the regular heartbeat timer and `earliest_due_ms`
/// the earliest renewal time of the runtime's held long leases under the
/// existing schedule, on one monotonic clock. When the timer is more than
/// [`RENEWAL_HEARTBEAT_LATENESS_MS`] after the due time, the heartbeat is
/// sent at the due time instead. Otherwise the timer stands. The caller
/// attaches the renewal section to the first heartbeat sent at or after
/// `earliest_due_ms`.
#[must_use]
pub const fn renewal_heartbeat_at(next_heartbeat_ms: u64, earliest_due_ms: u64) -> u64 {
    if next_heartbeat_ms > earliest_due_ms.saturating_add(RENEWAL_HEARTBEAT_LATENESS_MS) {
        earliest_due_ms
    } else {
        next_heartbeat_ms
    }
}
