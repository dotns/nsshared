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

Snapshot content has its own required `schema` field, currently integer `2`,
and uses the `ns.service.snapshot.v2` digest domain. Resources contain the
publisher's `node6` and published port. The former `vip` field is rejected,
including when its value is null. The default snapshot and message decoders
reject v1 snapshots, which have no `schema` field and use the
`ns.service.snapshot.v1` digest domain. An explicit unsupported schema returns
`unsupported-version`; an unknown field returns `unsupported-field`.
The outer `service_control.v1` capability alone does not establish support for
snapshot v2. Producers must choose a compatible snapshot representation before
sending it to a recipient.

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
