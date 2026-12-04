//! M6 private service control: versioned wire types, digests and snapshot rules on the
//! M6 value profile of `nsshared_codec::cbor::value`. Authentication and durable state
//! transitions belong to the caller.

mod contract;
mod floor;
mod floor_message;
mod jitter;
mod lease_batch;
mod lease_renewal;
mod message;
mod message_codec;
mod private_service_protocol;
mod refusal;
mod snapshot;

pub use contract::*;
pub use jitter::{
    CONSUMER_REBIND_WINDOW_MS, DEADLINE_RETRY_FLOOR_MAX_MS, DEADLINE_RETRY_FLOOR_MIN_MS,
    GATEWAY_REBIND_WINDOW_MS, PUBLISHER_REBIND_WINDOW_MS, REBIND_PERMIT_MARGIN_MS,
    RETRY_BACKOFF_BASE_MS, RETRY_BACKOFF_DEFAULT_CAP_MS, RETRY_DEADLINE_MARGIN_MS, RebindRole,
    clamp_retry_wait, deadline_retry_wait, epoch_rebind_delay, full_jitter_backoff,
};
pub use lease_batch::select_lease_batch;
pub use lease_renewal::{
    LEASE_RENEWAL_CAPABILITY, MAX_RENEWAL_GROUP_ITEMS, MAX_RENEWAL_GROUPS, MAX_RENEWAL_ITEMS,
    RENEWAL_HEARTBEAT_LATENESS_MS, RENEWAL_REFUSAL_CODES, RENEWAL_SAFETY_NET_GRACE_MS,
    RENEWAL_SAFETY_NET_MS, RenewalAction, RenewalCode, RenewalSupport, classify_renewal_item,
    renewal_heartbeat_at, renewal_refusal_code, renewal_safety_net_bound, renewal_safety_net_due,
    renews_in_heartbeat,
};
pub use message::*;
pub use private_service_protocol::*;
pub use refusal::{
    LEASE_BATCH_REQUEST_CODES, LeaseBatchRefusalAction, LeaseRefusalAction,
    classify_lease_batch_refusal, classify_lease_refusal, is_lease_batch_request_code,
};
pub use snapshot::*;

pub use floor::*;
pub use floor_message::*;

#[cfg(test)]
#[path = "service/refusal_tests.rs"]
mod refusal_tests;
