//! M6 private service control: versioned wire types, digests and snapshot rules on the
//! M6 value profile of `nsshared_codec::cbor::value`. Authentication and durable state
//! transitions belong to the caller.

mod contract;
mod floor;
mod floor_message;
mod lease_batch;
mod message;
mod message_codec;
mod private_service_protocol;
mod refusal;
mod snapshot;

pub use contract::*;
pub use lease_batch::select_lease_batch;
pub use message::*;
pub use private_service_protocol::*;
pub use refusal::{
    LeaseBatchRefusalAction, LeaseRefusalAction, classify_lease_batch_refusal,
    classify_lease_refusal,
};
pub use snapshot::*;

pub use floor::*;
pub use floor_message::*;

#[cfg(test)]
#[path = "service/refusal_tests.rs"]
mod refusal_tests;
