# M6 service control wire contract

`nsshared-service-control` is a deprecated facade: the contract is
`nsshared_control::service`, on the M6 value profile of `nsshared_codec::cbor::value`.
This crate re-exports every item at its existing `cbor`, `contract`, `message`,
`snapshot` and root paths.

The contract is the pure, versioned wire contract shared by `ns`,
`nsd`, and service-control consumers. It does not perform authentication, state
persistence, port allocation, lease timing, or traffic enforcement. Callers use
the existing signed control transport and verify its authenticated identity
before applying a decoded `Message`.

The capability is `service_control.v1`; the outer message schema is integer `1`. The
public entry points are `Message::encode` and `Message::decode`. `MessageBody`
determines its wire kind, and each body has exact fields. Unknown fields,
noncanonical CBOR, duplicate map keys, nonminimal item heads, invalid service
references, stale body/header echoes, and malformed typed snapshots are
rejected. The raw envelope is private to the crate.

Service sessions require both `service_control.v1` and `service_snapshot.v3`
(`SNAPSHOT_V3_CAPABILITY`). Node and enrolled gateway clients and NSD enforce
the capability during authenticated session admission. The snapshot content has
its own integer `schema: 3` and uses SHA-256 over the ASCII domain
`ns.service.snapshot.v3`, a zero byte and the canonical content. The live
snapshot and message codecs accept only schema 3 snapshot content.

Each consumer route carries `publisher_state` as the exact text `ready` or
`waiting-successor`, and `publisher_incarnation` as the exact map
`{runtime_id: bstr(16), generation: uint}`. Both incarnation components must
be nonzero. The route matches the resource's publisher identity, Node6 address
and port and requires a grant for the snapshot target and a valid protocol
subset. Consumer grants require their matching route. A publisher's own
listener may carry inbound grants addressed to other identities. A resource
can also serve as endpoint metadata without granting Service use. A withdrawal excludes all active entries for the same ServiceRef.

Waiting identifies the authenticated successor, retains the authorized endpoint,
and gives zero forwarding permission. Ready identifies a confirmed runtime.
A ready route still requires a successful consumer lease bound to its exact
incarnation. A consumer observes the state and tuple on authenticated control
and fences older leases and their forwarding permits.

The signed consumer grant's `policy_version` is the monotonic continuity floor
for its `(ServiceRef, consumer_identity)` binding. NSD must keep it stable
through a publisher runtime replacement under the same custody and effective
authorization. NSD must durably advance it on every break in custody or
authorization, including a denial, withdrawal, or binding change. A loss and
restoration between projections (A → B → A) must still produce a higher version
when the grant reappears, even if the route and `policy_digest` match their
previous values. NSD must check this floor against current authority at
projection and lease issuance, including before returning a replayed result.

The consumer must associate each held opening with the floor in its verified
grant and discard held openings when the authenticated floor advances or the
binding is omitted or withdrawn. A replacement can preserve held openings only
while the binding and floor remain unchanged. Release requires current
authorization and a usable lease for the confirmed publisher incarnation.

A successful consumer `lease.result` requires the same incarnation map and
the exact consumer sequence, snapshot revision and snapshot digest. The result
envelope continues to bind the consumer runtime. Publisher results and negative
lease results omit the incarnation field. `lease.acquire`, `listener.ready`
and `lease.refresh` optionally carry a signed `max_lease_ms` of 120,000.
Omission retains the legacy bytes and a 30,000 ms ceiling. See the
[long Service lease contract](../../docs/spec/account/control.md#long-service-leases).
With `service_lease_batch.v1` a `lease.acquire` may name 2 to 16 Services and
is answered by `lease.results`, one consumer `lease.result` per Service in
request order. See
[batched consumer acquires](../../docs/spec/account/control.md#batched-consumer-acquires).
With `service_lease_renewal.v1` a runtime renews its held long leases in the
nine-item `node.heartbeat` instead, and `lease.acquire` stays the issuance
path. See
[lease renewal in the heartbeat](../../docs/spec/account/control.md#lease-renewal-in-the-heartbeat).
The signed
`publisher-not-ready` error for a current acquire indicates an authorized
successor awaiting confirmation and calls for snapshot refresh. Only a
verified waiting snapshot authorizes holding an opening.

With the `service_successor_head.v1` capability (`SUCCESSOR_HEAD_CAPABILITY`)
the refusal may carry that waiting snapshot as `{code: "publisher-not-ready",
successor}` (`MessageBody::PublisherNotReady`). `successor` is the exact
`snapshot.push` body of a complete head of the refused subject that is
already committed when the refusal is decided, read by the transaction that
decides it; NSD first commits the waiting successor head in a separate
projection transaction and never carries a head that exists only in the
reply. Its revision is newer than the acquire's snapshot proof, and its
route for the requested Service is `waiting-successor`. The reply envelope
signature covers it. The consumer fences the refused lease and
admits the head through its stream snapshot gates in one transition, so it
holds the next opening rather than refusing it. The account carrier
specification defines the correlation and ordering rules.

The cutover requires coordinated deployment. NSD verifies historical digest and
scope using the stored schema, then regenerates live heads and outbox entries
from current authority at strictly higher revisions. Historical routes lack a
publisher incarnation. NSD retires prior sessions and ACKs, fences their lease
replay namespace and requires fresh snapshot application.

`ReportContent::canonical`, `ListenerIntent::canonical`, and
`Snapshot::canonical` return domain-separated SHA-256 digests. A report contains
the complete declaration set. A snapshot is per recipient and Network;
publisher-only `listeners` carry backend coordinates. Consumer-visible
`resources` carry the validated declaration `service_label` for local DNS, and
`grants` carry an allowed TCP/UDP subset. Collection order is by complete
`ServiceRef` and endpoint identity, rather than map or arrival order.

The independent producer `tools/vectors/nsvec/producers/control/service/canonical.py`
writes the checked CBOR and digest fixtures to
`crates/nsshared-control/tests/vectors/service/canonical.json`; `just vectors-check`
checks for drift. The `service::messages` tests of `nsshared-control` exercise every
message kind, negative field cases, scope echoes and a nonempty snapshot.

The companion M6 service-control plan in `ns/docs/plan` defines persistence,
port arbitration, runtime/session fencing, ready/lease timing, and the real R1
Relay v2 acceptance path. A caller must persist the required floors and apply
its data gate before reporting successful enforcement. A successful snapshot
ACK does not grant service use.
