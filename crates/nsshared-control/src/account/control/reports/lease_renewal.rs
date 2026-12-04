//! Renewal section and result of `node.heartbeat` (`service_lease_renewal.v1`).
use crate::{
    account::AccountError,
    account::codec::{ensure, read_reference, require, write_reference},
    service::{
        Digest, Id, LONG_MAX_LEASE_MS, MAX_RENEWAL_GROUP_ITEMS, MAX_RENEWAL_GROUPS,
        MAX_RENEWAL_ITEMS, PublisherIncarnation, RenewalCode, ServiceLeaseRef, ServiceRef,
    },
};
use nsshared_codec::cbor::{CborReader, CborWriter};

/// Longest item code text read from a renewal result.
const MAX_CODE_BYTES: usize = 64;

/// The renewal section of a nine-item `NodeHeartbeatRequest`.
///
/// The wire form is `[renewal_seq, max_lease_ms, groups]`. `max_lease_ms` is
/// always [`LONG_MAX_LEASE_MS`], so it has no field here.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LeaseRenewal {
    /// Positive per-runtime sequence, persisted and strictly increasing.
    pub renewal_seq: u64,
    /// 1 to [`MAX_RENEWAL_GROUPS`] groups, strictly ordered by `network_id`.
    pub groups: Vec<RenewalGroup>,
}

/// Held leases of one Network, Service session and applied snapshot.
///
/// The wire form is `[network_id, session_seq, snapshot_revision,
/// snapshot_digest, consumers, publishers]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalGroup {
    /// Network of the Service session; every item's Service is in it.
    pub network_id: Id,
    /// Positive sequence of the current Service session.
    pub session_seq: u64,
    /// Positive revision of the applied snapshot.
    pub snapshot_revision: u64,
    /// Digest of the applied snapshot.
    pub snapshot_digest: Digest,
    /// Held consumer leases, strictly ordered by `ServiceRef`.
    pub consumers: Vec<RenewalItem>,
    /// Confirmed publisher listeners, strictly ordered by `ServiceRef`.
    pub publishers: Vec<PublisherRenewalItem>,
}

/// One held consumer lease: `[service_lease_ref, grant_id]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalItem {
    /// Service and listener of the held grant, as in `lease.acquire`.
    pub service: ServiceLeaseRef,
    /// Nonzero ID of the held grant.
    pub grant_id: Id,
}

/// One confirmed publisher listener:
/// `[service_lease_ref, refresh_proof_digest, grant_id]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublisherRenewalItem {
    /// Service and listener of the confirmed grant.
    pub service: ServiceLeaseRef,
    /// `ReadyProof::refresh_proof_digest` of the confirming `LeaseRefresh`.
    pub refresh_proof_digest: Digest,
    /// Nonzero ID of the confirmed grant.
    pub grant_id: Id,
}

/// The renewal result of a five-item `NodeHeartbeatResponse`:
/// `[renewal_seq, groups]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalResult {
    /// Echo of the section's `renewal_seq`.
    pub renewal_seq: u64,
    /// One result group per section group, in order.
    pub groups: Vec<RenewalGroupResult>,
}

/// Results of one group: `[network_id, consumers, publishers]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalGroupResult {
    /// Echo of the group's Network.
    pub network_id: Id,
    /// One result per consumer item, in order.
    pub consumers: Vec<RenewalItemResult>,
    /// One result per publisher item, in order.
    pub publishers: Vec<RenewalItemResult>,
}

/// Result of one item: `[service_ref, code, remaining_ms, grant_id_or_null,
/// publisher_incarnation_or_null]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RenewalItemResult {
    /// Echo of the item's Service.
    pub service_ref: ServiceRef,
    /// Outcome of the item.
    pub code: RenewalCode,
    /// 1 to 120,000 on [`RenewalCode::Renewed`], otherwise 0.
    pub remaining_ms: u64,
    /// The held grant on [`RenewalCode::Renewed`], otherwise `None`.
    pub grant_id: Option<Id>,
    /// The confirmed publisher of a renewed consumer item, otherwise `None`.
    pub publisher_incarnation: Option<PublisherIncarnation>,
}

fn write_service(out: &mut CborWriter, service: &ServiceLeaseRef) -> Result<(), AccountError> {
    out.array(3);
    write_reference(out, &service.service_ref)?;
    out.uint(service.listener_revision)
        .bytes(&service.intent_digest);
    Ok(())
}

fn read_service(input: &mut CborReader<'_>) -> Result<ServiceLeaseRef, AccountError> {
    input.array(3)?;
    Ok(ServiceLeaseRef {
        service_ref: read_reference(input)?,
        listener_revision: input.uint()?,
        intent_digest: input.fixed_bytes()?,
    })
}

/// Reads a list header of at most [`MAX_RENEWAL_GROUP_ITEMS`] items within
/// the section's remaining `budget`, before any allocation.
fn read_count(input: &mut CborReader<'_>, budget: &mut usize) -> Result<usize, AccountError> {
    let count = input.array_up_to(MAX_RENEWAL_GROUP_ITEMS.min(*budget))?;
    *budget -= count;
    Ok(count)
}

impl RenewalGroup {
    fn items(&self) -> usize {
        self.consumers.len() + self.publishers.len()
    }

    fn validate(&self, nsd_id: &Id) -> Result<(), AccountError> {
        ensure(
            self.consumers.len() <= MAX_RENEWAL_GROUP_ITEMS
                && self.publishers.len() <= MAX_RENEWAL_GROUP_ITEMS,
            AccountError::Bounds,
        )?;
        let in_group = |service: &ServiceLeaseRef| {
            service.service_ref.nsd_id == *nsd_id
                && service.service_ref.network_id == self.network_id
                && service.listener_revision > 0
        };
        require(
            self.session_seq > 0
                && self.snapshot_revision > 0
                && self.items() > 0
                && self
                    .consumers
                    .windows(2)
                    .all(|pair| pair[0].service.service_ref < pair[1].service.service_ref)
                && self
                    .publishers
                    .windows(2)
                    .all(|pair| pair[0].service.service_ref < pair[1].service.service_ref)
                && self
                    .consumers
                    .iter()
                    .all(|item| in_group(&item.service) && item.grant_id != [0; 16])
                && self
                    .publishers
                    .iter()
                    .all(|item| in_group(&item.service) && item.grant_id != [0; 16]),
        )
    }
}

impl LeaseRenewal {
    /// Number of consumer and publisher items in every group.
    #[must_use]
    pub fn items(&self) -> usize {
        self.groups.iter().map(RenewalGroup::items).sum()
    }

    /// Checks bounds, order and the scope of every item. Every Service must be
    /// in its group's Network and under the heartbeat's NSD `nsd_id`.
    fn validate(&self, nsd_id: &Id) -> Result<(), AccountError> {
        ensure(
            self.groups.len() <= MAX_RENEWAL_GROUPS && self.items() <= MAX_RENEWAL_ITEMS,
            AccountError::Bounds,
        )?;
        require(
            self.renewal_seq > 0
                && !self.groups.is_empty()
                && self
                    .groups
                    .windows(2)
                    .all(|pair| pair[0].network_id < pair[1].network_id),
        )?;
        self.groups
            .iter()
            .try_for_each(|group| group.validate(nsd_id))
    }

    pub(super) fn write(&self, out: &mut CborWriter, nsd_id: &Id) -> Result<(), AccountError> {
        self.validate(nsd_id)?;
        out.array(3)
            .uint(self.renewal_seq)
            .uint(LONG_MAX_LEASE_MS)
            .array(self.groups.len());
        for group in &self.groups {
            out.array(6)
                .bytes(&group.network_id)
                .uint(group.session_seq)
                .uint(group.snapshot_revision)
                .bytes(&group.snapshot_digest)
                .array(group.consumers.len());
            for item in &group.consumers {
                out.array(2);
                write_service(out, &item.service)?;
                out.bytes(&item.grant_id);
            }
            out.array(group.publishers.len());
            for item in &group.publishers {
                out.array(3);
                write_service(out, &item.service)?;
                out.bytes(&item.refresh_proof_digest).bytes(&item.grant_id);
            }
        }
        Ok(())
    }

    pub(super) fn read(input: &mut CborReader<'_>, nsd_id: &Id) -> Result<Self, AccountError> {
        input.array(3)?;
        let renewal_seq = input.uint()?;
        require(input.uint()? == LONG_MAX_LEASE_MS)?;
        let count = input.array_up_to(MAX_RENEWAL_GROUPS)?;
        let mut budget = MAX_RENEWAL_ITEMS;
        let mut groups = Vec::with_capacity(count);
        for _ in 0..count {
            input.array(6)?;
            let network_id = input.fixed_bytes()?;
            let session_seq = input.uint()?;
            let snapshot_revision = input.uint()?;
            let snapshot_digest = input.fixed_bytes()?;
            let consumers = read_count(input, &mut budget)?;
            let consumers = (0..consumers)
                .map(|_| {
                    input.array(2)?;
                    Ok(RenewalItem {
                        service: read_service(input)?,
                        grant_id: input.fixed_bytes()?,
                    })
                })
                .collect::<Result<_, AccountError>>()?;
            let publishers = read_count(input, &mut budget)?;
            let publishers = (0..publishers)
                .map(|_| {
                    input.array(3)?;
                    Ok(PublisherRenewalItem {
                        service: read_service(input)?,
                        refresh_proof_digest: input.fixed_bytes()?,
                        grant_id: input.fixed_bytes()?,
                    })
                })
                .collect::<Result<_, AccountError>>()?;
            groups.push(RenewalGroup {
                network_id,
                session_seq,
                snapshot_revision,
                snapshot_digest,
                consumers,
                publishers,
            });
        }
        let value = Self {
            renewal_seq,
            groups,
        };
        value.validate(nsd_id)?;
        Ok(value)
    }
}

impl RenewalItemResult {
    /// Checks the code and its fields for an item of a consumer
    /// (`publisher = false`) or publisher list.
    fn validate(&self, publisher: bool) -> Result<(), AccountError> {
        require(self.code.allowed(publisher))?;
        if self.code == RenewalCode::Renewed {
            require(
                (1..=LONG_MAX_LEASE_MS).contains(&self.remaining_ms)
                    && self.grant_id.is_some_and(|grant| grant != [0; 16])
                    && match self.publisher_incarnation {
                        None => publisher,
                        Some(incarnation) => {
                            !publisher
                                && incarnation.runtime_id != [0; 16]
                                && incarnation.generation > 0
                        }
                    },
            )
        } else {
            require(
                self.remaining_ms == 0
                    && self.grant_id.is_none()
                    && self.publisher_incarnation.is_none(),
            )
        }
    }

    fn write(&self, out: &mut CborWriter, publisher: bool) -> Result<(), AccountError> {
        self.validate(publisher)?;
        out.array(5);
        write_reference(out, &self.service_ref)?;
        out.text(self.code.as_str()).uint(self.remaining_ms);
        match self.grant_id {
            Some(grant) => out.bytes(&grant),
            None => out.null(),
        };
        match self.publisher_incarnation {
            Some(incarnation) => out
                .array(2)
                .bytes(&incarnation.runtime_id)
                .uint(incarnation.generation),
            None => out.null(),
        };
        Ok(())
    }

    fn read(input: &mut CborReader<'_>, publisher: bool) -> Result<Self, AccountError> {
        input.array(5)?;
        let service_ref = read_reference(input)?;
        let code = RenewalCode::parse(input.text_up_to(MAX_CODE_BYTES)?, publisher)
            .ok_or(AccountError::Field)?;
        let remaining_ms = input.uint()?;
        let grant_id = if input.take_null() {
            None
        } else {
            Some(input.fixed_bytes()?)
        };
        let publisher_incarnation = if input.take_null() {
            None
        } else {
            input.array(2)?;
            Some(PublisherIncarnation {
                runtime_id: input.fixed_bytes()?,
                generation: input.uint()?,
            })
        };
        let value = Self {
            service_ref,
            code,
            remaining_ms,
            grant_id,
            publisher_incarnation,
        };
        value.validate(publisher)?;
        Ok(value)
    }
}

impl RenewalResult {
    fn items(&self) -> usize {
        self.groups
            .iter()
            .map(|group| group.consumers.len() + group.publishers.len())
            .sum()
    }

    fn validate(&self) -> Result<(), AccountError> {
        ensure(
            self.groups.len() <= MAX_RENEWAL_GROUPS
                && self.items() <= MAX_RENEWAL_ITEMS
                && self.groups.iter().all(|group| {
                    group.consumers.len() <= MAX_RENEWAL_GROUP_ITEMS
                        && group.publishers.len() <= MAX_RENEWAL_GROUP_ITEMS
                }),
            AccountError::Bounds,
        )?;
        require(self.renewal_seq > 0 && !self.groups.is_empty())
    }

    pub(super) fn write(&self, out: &mut CborWriter) -> Result<(), AccountError> {
        self.validate()?;
        out.array(2).uint(self.renewal_seq).array(self.groups.len());
        for group in &self.groups {
            out.array(3)
                .bytes(&group.network_id)
                .array(group.consumers.len());
            for item in &group.consumers {
                item.write(out, false)?;
            }
            out.array(group.publishers.len());
            for item in &group.publishers {
                item.write(out, true)?;
            }
        }
        Ok(())
    }

    pub(super) fn read(input: &mut CborReader<'_>) -> Result<Self, AccountError> {
        input.array(2)?;
        let renewal_seq = input.uint()?;
        let count = input.array_up_to(MAX_RENEWAL_GROUPS)?;
        let mut budget = MAX_RENEWAL_ITEMS;
        let mut groups = Vec::with_capacity(count);
        for _ in 0..count {
            input.array(3)?;
            let network_id = input.fixed_bytes()?;
            let consumers = read_count(input, &mut budget)?;
            let consumers = (0..consumers)
                .map(|_| RenewalItemResult::read(input, false))
                .collect::<Result<_, AccountError>>()?;
            let publishers = read_count(input, &mut budget)?;
            let publishers = (0..publishers)
                .map(|_| RenewalItemResult::read(input, true))
                .collect::<Result<_, AccountError>>()?;
            groups.push(RenewalGroupResult {
                network_id,
                consumers,
                publishers,
            });
        }
        let value = Self {
            renewal_seq,
            groups,
        };
        value.validate()?;
        Ok(value)
    }

    /// Correlates this result with the retained renewal section.
    ///
    /// Compares `renewal_seq`, the count, order and Network of every group,
    /// the count, order and Service of every item, and on
    /// [`RenewalCode::Renewed`] the held grant. Each `remaining_ms` is at most
    /// the section's ceiling of [`LONG_MAX_LEASE_MS`].
    ///
    /// # Errors
    /// Refuses any difference with [`AccountError::Field`].
    pub fn validate_for(&self, section: &LeaseRenewal) -> Result<(), AccountError> {
        self.validate()?;
        require(
            self.renewal_seq == section.renewal_seq && self.groups.len() == section.groups.len(),
        )?;
        for (result, group) in self.groups.iter().zip(&section.groups) {
            require(
                result.network_id == group.network_id
                    && result.consumers.len() == group.consumers.len()
                    && result.publishers.len() == group.publishers.len(),
            )?;
            for (result, item) in result.consumers.iter().zip(&group.consumers) {
                correlate(result, &item.service, item.grant_id, false)?;
            }
            for (result, item) in result.publishers.iter().zip(&group.publishers) {
                correlate(result, &item.service, item.grant_id, true)?;
            }
        }
        Ok(())
    }
}

fn correlate(
    result: &RenewalItemResult,
    service: &ServiceLeaseRef,
    grant_id: Id,
    publisher: bool,
) -> Result<(), AccountError> {
    result.validate(publisher)?;
    require(
        result.service_ref == service.service_ref
            && result.remaining_ms <= LONG_MAX_LEASE_MS
            && (result.code != RenewalCode::Renewed || result.grant_id == Some(grant_id)),
    )
}
