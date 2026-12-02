//! Family 4: Subnet route views and selection, provider mappings and provider Subnet route reports.

pub mod gateway_exit;
mod lan_dns;
pub(in crate::account) mod mapping;
pub(in crate::account) mod report;
pub(in crate::account) mod views;

pub use lan_dns::{
    SUBNET_LAN_DNS_R3_CAPABILITY, SubnetLanDnsLiteral, SubnetLanDnsPair, SubnetLanDnsPublication,
    SubnetLanDnsRouteRef,
};
pub use mapping::{MAX_PROVIDER_MAPPINGS, ProviderMapping, ProviderMappings};
pub use report::{
    MAX_SUBNET_OFFERS, NodeSubnetRouteReport, NodeSubnetRouteReportResponse, RetainedSubnetReport,
    SubnetAllocationHistory, SubnetMappingAuthority, SubnetReportAuthority, SubnetReportDecision,
    SubnetReportError, SubnetRouteAllocation, SubnetRouteOffer, decide_subnet_report,
};
pub use views::{
    MAX_SELECTED_PREFIXES, MAX_SUBNET_PREFIXES, MAX_SUBNET_ROUTES, SelectedSubnetRoute,
    SubnetError, SubnetPrefix, SubnetProxyCoverage, SubnetPublication, SubnetRoute,
    SubnetSelection,
};

pub(in crate::account) mod readiness;
pub use readiness::*;

mod consumer;
pub use consumer::{
    CONSUMER_SUBNET_VERSION, ConsumerSubnetEntry, ConsumerSubnetPublication,
    ConsumerSubnetPublicationV2, SUBNET_ROUTES_V2_CAPABILITY, SubnetAdmission, SubnetProviderClass,
};
