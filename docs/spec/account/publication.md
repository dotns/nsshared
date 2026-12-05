# Account publications

## Purpose and contracts covered

This specification defines the publication layer of the account contracts: how
NSD delivers signed, per-kind authority to a Node and how the Node requests it.
It covers:

- signed publication events (`PublicationEvent`), their keys, channels, decisions
  and the plain snapshot container;
- the producer API for signed publication content;
- source bindings (`SourceBinding`, `SignedSourceBinding`), subscriber delivery
  context (`DeliveryContext`) and source-bound publications (`SourcePublication`);
- the authenticated publication subscription (`config.stream`) and its stream framing;
- the opted-in signed Snapshot refresh hint (`config.snapshot.refresh`);
- the independent publication snapshot poll (`config.snapshot`).

Signed publication events are the snapshot and events vocabulary of family 11
(`v1-replacement`), version 1, in the family registry.

Related contracts are specified elsewhere:

- The family registry, publication names, cleared-kind strings and family
  ownership of each kind: [family registry](profile.md#family-registry-and-replacement).
- The signed control carrier (`control::BootstrapEnvelope`), discovery, confidential
  HTTPS/Noise/QUIC carriers and their byte limits, registration and authentication
  operations, explicit authentication source selection, Node route select and clear
  commands, receipts and responses, and the M6 service control carrier: [control](control.md).
- Ordinary provider Subnet route reports, exit grants and consumer Subnet route
  views, including which source binding each family 4 kind uses: [Subnet](subnet.md).
- Shared participant credentials, participant rosters and directory bindings:
  [relay](relay.md). This specification only cross-references them and defines no
  participant or directory-binding contract.
- Family payloads: the owning family specifications ([realm](realm.md),
  [grants](grants.md), [Subnet](subnet.md), [edge](edge.md), [relay](relay.md),
  [usage](usage.md), [node](node.md)).

### Common encoding rules

- All arrays are exact canonical CBOR with minimal integers, definite lengths,
  exact arity, no extra fields and no trailing bytes. Unknown fields, unknown
  discriminants and nonminimal encodings are refused. Integers are unsigned u64
  unless stated.
- Identity fields (written `_I`) are complete validated 32-byte Ed25519 public keys.
- Realm text is [canonical RealmId](../realm-id.md) text (26 characters).
- Scope text follows the [scope text rule](profile.md#scope-text) everywhere in
  this specification: publication keys, subscription and snapshot request scopes,
  and source bindings. A scope outside it is refused, never normalized.
- Opaque 16-byte identities (nonces, correlations, contributions) are nonzero.
- Every signature is Ed25519 over a domain from `nsshared_control::account::domains`
  followed by the canonical signed bytes; each domain ends with one zero byte (`\0`).
- The contracts are pure: they store nothing, read no clock, make no transport
  calls, perform no installation and hold no signing key. Callers supply clocks,
  retained versions, pending request state and independently accepted authority.

## Publication keys and channels

A full publication key (`PublicationKey`) is
`(issuer, recipient, served_realm, scope, family, kind)`. A publication version
orders events within one full key only; a version never orders different keys.
An authorized publication scope (`PublicationScope`) is the exact pair
`(served_realm, scope)`; neither component implies another scope.

Each kind is owned by exactly one channel. Channel 0 is the control stream; channel
1 is the independently polled snapshot. The family that owns each kind, the
publication name and the exact cleared-kind strings are fixed by the
[family registry](profile.md#family-registry-and-replacement);
`publication::publication_channel(family, kind)` returns the owning channel of a
registered pair.

| Family | Kind | Owning channel |
| --- | --- | --- |
| 1 enrollment | `own-node` | stream |
| 2 realms-peers | `realm-peers` | snapshot |
| 3 egress | `egress-grants` | snapshot |
| 4 exit-subnet | `exit-grants`, `subnet-routes`, `provider-mappings` | snapshot |
| 5 payer | `payer-bindings` | snapshot |
| 6 withdrawal | `resource-authority` | stream |
| 7 public-edge | `public-edge` | stream |
| 8 relay | `directory` | snapshot |
| 8 relay | `identity-classes` | stream |
| 9 usage | `usage-profile` | stream |
| 10 node-control | `node-control-profile` | stream |
| 11 v1-replacement | `node-l3` | snapshot |
| 11 v1-replacement | `policy-version` | stream |

These publication identifiers are not copies of v1 transport tags. Each named kind
replaces its complete owning-family publication within the exact full key only.
In particular `directory` and the participant roster remain separate. A
subscription never moves a snapshot-owned kind to the stream, and a snapshot poll
never requests a stream-owned kind.

## Publication content and signed events

### Wire form

A publication event is `[bstr(content_bytes), signature64]`, reusing the outer
shape of the signed control carrier. The content is the 14-element tuple:

`[1, issuer_I, recipient_I, served_realm, scope, family, kind, channel, complete,
publication_version, issued_seconds, expires_seconds, outcome, payload_bytes]`

Ed25519 signs `ns.account.publication.v1\0 || content_bytes`
(`domains::PUBLICATION_DOMAIN`), with one final zero byte in the domain. The
control carrier content and domains cannot be reused for publications: its
timestamp and nonce do not express complete per-kind versions or actual validity.

| Position | Field | Encoding and meaning |
| ---: | --- | --- |
| 1 | schema | Unsigned integer, fixed at 1 |
| 2 | issuer | NSD's full validated identity |
| 3 | recipient | Exact target Node identity; mandatory |
| 4 | served_realm | Canonical RealmId text of the authorized served realm |
| 5 | scope | Opaque scope text within the served realm |
| 6 | family | Owning family number |
| 7 | kind | Exact kind; nonempty UTF-8 text of at most 256 bytes |
| 8 | channel | 0 stream or 1 snapshot, according to the owning-channel table |
| 9 | complete | Boolean; explicitly marks complete replacement |
| 10 | publication_version | Positive u64 that NSD persists monotonically for each full key; never derived from time or arrival order |
| 11 | issued_seconds | Unix seconds |
| 12 | expires_seconds | Unix seconds; `issued_seconds < expires_seconds` |
| 13 | outcome | 0 complete data (`PublicationOutcome::Data`) or 1 authenticated ACL fetch failure (`PublicationOutcome::FetchFailed`) |
| 14 | payload_bytes | Exact opaque owning-family bytes |

NSD signs all content fields.

### Outcomes and payloads

Outcome 1 is legal only for family 11 `node-l3`, with a nonempty opaque failure
payload. It is an authenticated typed failure that denies immediately and advances
the accepted version. It is distinct from an outer poll or fetch failure, which
retains the last complete state and is never represented by this value.
`node-l3` carries the normalized Node L3 policy ([node](node.md)).

Payload bytes are opaque to this layer; the owning-family codec validates their
typed content before installation. No parallel M6 Snapshot, SnapshotPush or
SnapshotAck is defined: when carried, their canonical M6 bytes are opaque and
unmodified, and the owning-family validator checks their contents before
installation.

### Consumer inputs

The consumer supplies, independently of the event (`PublicationExpectation`,
`AcceptedPublication`):

- the trusted expected issuer and recipient;
- the authorized `(served_realm, scope)` pairs;
- the actual receiving channel;
- the clock (`now_seconds`), which may trail the signed issue time by at most
  `PUBLICATION_CLOCK_SKEW_SECONDS`;
- the last accepted version for each full key.

No signed field substitutes for these independent authority inputs.

### Decisions

`publication::decide_publication` returns one `PublicationDecision`. Only
replacement, withdrawal and typed failure advance state.

| Decision | Condition | Effect |
| --- | --- | --- |
| `Replace` | Valid, complete, owning-channel event of a known kind with a strictly newer version and outcome 0 with a nonempty payload | Atomically replace this exact key after owning-family validation |
| `Withdraw` | As for `Replace`, but outcome 0 with an empty payload | Explicit complete empty authority; advances the accepted version and retains it as a tombstone |
| `FetchFailed` | Valid outcome 1 `node-l3` event with a strictly newer version | Deny immediately; advances the accepted version |
| `Absent` | No input for the queried kind | Nothing changes, including an already absent kind |
| `UnknownKind` | Authenticated event of an unregistered `(family, kind)` | Nothing changes |
| `ChannelMismatch` | Known kind whose signed channel or actual receiving channel differs from its owning channel | Nothing changes |
| `Refused(PublicationError)` | Invalid event | Nothing changes |
| `TerminateStream` | Over-ceiling input on the stream channel | No replacement; the consumer terminates and reconnects |

Authentication, authorized scope and validity are checked even for kinds that are
ignored (`UnknownKind`, `ChannelMismatch`). A known owning-channel event must be
complete and strictly newer than the retained version; partial content and lower
or equal versions are refused. Validity is `issued_seconds <= now_seconds +
PUBLICATION_CLOCK_SKEW_SECONDS` and `now_seconds < expires_seconds`, with no local
renewal. `PUBLICATION_CLOCK_SKEW_SECONDS` is 60 seconds, inclusive, and the sum
saturates. NSD re-signs a subscriber's publications with its own current time on
each session, so a consumer clock that runs slightly behind NSD would otherwise
refuse every fresh event; the allowance matches the control envelope skew
(`CONTROL_CLOCK_SKEW_SECONDS`). Expiry has no allowance: an event is refused
once `now_seconds >= expires_seconds`. Wrong issuer, wrong recipient,
unauthorized scope, invalid signature, unsupported schema, malformed content, an
issue time more than 60 seconds ahead of `now_seconds` or an expired event are
refused. Arrival time is never a version.

Refusals are typed by `PublicationError`: `Contract` (invalid, truncated,
nonminimal or trailing CBOR), `Bounds` (measured byte ceiling exceeded), `Field`
(unsupported schema, discriminant or invalid required field), `Issuer`,
`Recipient`, `Scope`, `Validity`, `Signature`, `Incomplete` (known owned kind is
partial), `Stale` (equal or lower version within the exact key) and `Order`
(snapshot keys duplicated or not strictly increasing). An error never represents
empty authority.

Consumers atomically persist the accepted version for replacement, withdrawal and
typed failure, including withdrawal tombstones, and retain all other keys.

### Byte ceiling and decoding

The **1,048,576-byte inclusive ceiling** (`control::MAX_PUBLICATION_BYTES`) is
measured on the complete encoded signed event **as received**, including both CBOR
byte-string heads, content and signature, before decoding or allocation. It is not
a payload length or an SSE, Base64 or hex length. Over-ceiling stream input returns
`TerminateStream` with no replacement; the consumer must terminate and reconnect,
never drop the event and continue. An over-ceiling polled event rejects the whole
snapshot. SSE framing and encoded carrier assembly are consumer responsibilities
using the event and query names and the framing ceiling in
[stream framing](#stream-framing).

The event decoder borrows all variable data, checks each canonical length and the
available input slice before use, and allocates no variable data on success or
rejection. Truncated length heads and declared lengths beyond the input therefore
fail without allocating for their claimed size.

### Snapshot containers

A snapshot is a container `[1, [bstr(entry), ...]]` bounded by the complete
8,388,608-byte call-body ceiling (`control::MAX_CONTROL_BODY`). Each entry has its
own measured signed-event ceiling and signature. The following rules apply to every
snapshot container:

- Keys are strictly increasing in the full-key tuple order (numeric family order,
  UTF-8 byte order for strings); duplicates are refused.
- An empty list is valid and implies no withdrawals. Keys omitted from a snapshot
  retain their state; container omission cannot clear another authority scope.
  Absence never synthesizes a signed empty event; a signed empty payload withdraws
  only its exact key.
- Every entry's signature, scope, freshness and ordering is validated before any
  decision is exposed. One invalid known entry rejects the whole snapshot,
  including any preceding replacement or typed failure.

The low-level plain container of `PublicationEvent` entries
(`publication::PublicationSnapshot`, `publication::decide_publication_snapshot`)
validates these rules for snapshot-channel events. It is not a `config.snapshot`
response validator: the `config.snapshot` response carries source-bound entries
([source-bound snapshots](#source-bound-snapshots), [snapshot responses](#snapshot-responses)).

## Producer API

The producer API produces exactly the event bytes defined above:

- `PublicationContent::canonical()` returns the validated signed content bytes.
- `PublicationContent::signing_input()` returns `domains::PUBLICATION_DOMAIN || content_bytes`.
- `publication::encode_publication(content, signature64)` returns
  `[bstr(content_bytes), signature64]`.
- `PublicationEvent::signing_input()` and `PublicationEvent::signature()` expose the
  exact received signature inputs for independent producers.

The crate holds no signing key. The producer requires:

- a registered family and kind, and its owning signed channel;
- scope text per the scope text rule and a nonempty kind of at most 256 UTF-8 bytes;
- a positive version;
- `issued_seconds < expires_seconds`;
- outcome Data or FetchFailed, where FetchFailed requires family 11 `node-l3` and a
  nonempty payload;
- a complete encoded event within `MAX_PUBLICATION_BYTES`, including CBOR and
  signature overhead.

Structural and ownership refusals return `PublicationError::Field`; measured
overflow returns `PublicationError::Bounds`. Partial content of a known pair is
producer-valid (the consumer refuses it as `Incomplete`). Family payload bytes
remain opaque; family codecs validate their typed content. Decoder and decision
behavior are independent of the producer API, including unknown-kind forward
compatibility and refusal of incomplete known kinds.

## Source bindings and source-bound publications

Source bindings and the complete route command, receipt and response payloads that
carry them ([control](control.md)) are each bounded by 16,384 encoded bytes
(`publication::MAX_SOURCE_BYTES`).

### Source binding

`SourceBinding = [1, nsd, recipient, realm, scope, profile, source_node,
contribution, source_epoch, source_generation]`

| Field | Meaning |
| --- | --- |
| nsd | Issuing NSD identity |
| recipient | Node that receives the binding |
| realm, scope | Canonical RealmId text and scope text of the bound authority scope |
| profile | Assigned enrollment profile; the sole profile is the literal `explicit-gateway-profile` (`SourceProfile::ExplicitGateway`) |
| source_node | Full source Node identity |
| contribution | Nonzero 16-byte contribution identity allocated by NSD |
| source_epoch | Positive counter |
| source_generation | Positive counter |

NSD assigns the profile through authenticated enrollment; a caller cannot grant
itself a profile, and no other profile converts to it. NSD's durable committed
enrollment and contribution state allocates the contribution and advances the
generation on replacement or retirement, even when the Node's I, K and addresses
do not change. Neither `NodeBinding.generation` nor the M6 `authority_epoch`
supplies this fact; their bytes and meaning are unaffected. Comparing accepted
authority requires exact equality of every field: issuer, recipient, realm, scope,
profile, source, contribution, epoch and generation. A local attachment generation
is never encoded as the NSD source generation.

`SignedSourceBinding = [bstr(SourceBinding), signature64]`, signed over
`"ns.account.source-binding.v1\0" || SourceBinding bytes`
(`domains::SOURCE_BINDING_DOMAIN`). `SignedSourceBinding::verify` checks the
signature against a supplied NSD identity.

### Source authority in registration and authentication responses

Source authority is carried only in the successful responses of the confidential
`machine.register` and `machine.auth` operations (`control::MACHINE_REGISTER`,
`control::MACHINE_AUTH`; see [control](control.md)). These are their sole success
payloads:

- registration: `[1, scope, bstr(Enrollment), profile, decision, bstr(SignedSourceBinding)]`;
- authentication: `[1, token, bstr(SignedSourceBinding)]`.

Every accepted enrollment decision, including Equal, requires the binding. Refusal
payloads are defined by the operations themselves. There is no standalone source
acceptance message and no fallback to response shapes without a binding.

A consumer accepts source authority only after it has:

1. verified the response carrier against the expected enrolled NSD pin, response
   direction, explicit recipient, exact operation and freshness and replay rules,
   with the carrier nonce equal to the caller's pending request id (no duplicate
   request-id field is carried);
2. verified the nested binding signature against the independently enrolled NSD;
3. compared the binding's recipient, realm and scope, assigned profile and full
   source Node with independent expectations (`SourceEnrollmentExpectation`).

Registration also compares the staged scope, enrollment, capabilities, profile and
lifecycle with retained history. Authentication uses the selected accepted Node
binding; token signature, claims, verification and custody remain consumer duties,
and authentication never grants registration acceptance. Only a fully validated
response supplies source authority. The contribution and counters come from the
NSD binding, never from the token. Decoding alone never establishes authority.

The authentication request's required source selector, the nodes and egress
authority scopes and the meaning of the contribution for registration are defined
in [control](control.md) (explicit authentication source selection). Consumers
retain each accepted scope's binding independently.

### Delivery context

`DeliveryContext` identifies the subscriber context in which a publication is
received:

- stream: `[0, boot_nonce16, attempt_counter]`;
- snapshot: `[1, boot_nonce16, attempt_counter, correlation16]`.

The boot nonce and correlation are nonzero 16-byte values; `attempt_counter` is a
positive u32. They echo the subscriber's own subscription identity
([correlation fields](#correlation-fields)) and poll correlation
([snapshot poll requests](#snapshot-poll-requests)), never a producer-chosen
session or freshness counter. The delivery tag must match the actual receiving
channel (`DeliveryContext::channel`).

### Source-bound publication

`SourcePublicationContent = [1, bstr(SignedSourceBinding), bstr(DeliveryContext),
bstr(PublicationEvent)]`

`SourcePublication = [bstr(SourcePublicationContent), signature64]`, signed over
`"ns.account.source-publication.v1\0" || SourcePublicationContent bytes`
(`domains::SOURCE_PUBLICATION_DOMAIN`).

The nested `PublicationEvent` keeps its own independent signature and its complete
full key, channel, complete flag, version, issue and expiry, outcome and payload.
Its nested signature and every decision rule of [decisions](#decisions) are still
checked. The binding and delivery context are mandatory. A bare `PublicationEvent`
is never accepted by the source-bound decoder; there is no fallback or signature
reinterpretation.

RealmPeers, Node L3, grants, Subnet and public-edge publications use this form,
including complete-empty and authenticated-failure events. Participant rosters and
M6 messages keep their own carriers ([relay](relay.md), [control](control.md)).

### Source decisions

The caller supplies the pending delivery context and the currently accepted binding.
Before an inner event can yield a decision:

- the outer signature and the binding signature verify against that current NSD;
- every binding field and every delivery field equals the supplied values;
- the inner event's issuer, recipient, realm and scope match the binding.

This authorizes the collection; it does not require equality between the enclosing
realm and each contributing realm inside the payload. A higher per-key version
cannot rescue a replaced source or session: an event bound to a retired binding
or a different delivery context is refused even when its version is newer. Existing
full-key version and tombstone retention and deadlines survive source replacement.

The measured entire outer `SourcePublication` is bounded by `MAX_PUBLICATION_BYTES`.
Oversized stream input yields `TerminateStream`; invalid snapshot input rejects the
complete snapshot.

The consumer preserves the source and delivery context of each event through its
queues and compares the local attachment generation in the same serialized
source-owner operation as final installation. The decision APIs perform no
installation and read no clock or state themselves.

### Source-bound snapshots

A source-bound snapshot is `[1, [bstr(SourcePublication), ...]]`, bounded by
`MAX_CONTROL_BODY`, with strictly increasing full inner keys and the container
rules of [snapshot containers](#snapshot-containers). Entries have no SSE or Base64
framing limit. Every entry is validated before any decision is exposed; omitted
keys retain their state.

Channel rules for every entry:

- Every entry must declare the snapshot channel and use snapshot delivery.
- A known stream-owned pair is refused even if it declares the snapshot channel.
- An unknown registry pair that declares the stream channel is refused.
- An authenticated unknown pair that declares the snapshot channel yields
  `UnknownKind` without authority and preserves adjacent valid updates.
- One wrong-channel entry rejects the whole batch, whether valid replacements occur
  before or after it.

Multi-scope polls supply the accepted binding for each requested scope, bounded by
the 32-scope request ceiling. Each enclosing issuer, recipient, realm and scope may
have only one current binding; supplying both retired and replacement authority for
one scope is refused. Every returned event must match its scope's exact current
binding; a good event in another scope cannot hide one stale-source event.

The single-source and multi-scope snapshot APIs both enforce these rules without
changing the per-event decision contract.

### Source APIs

- `publication::source_publication_signing_input(binding, delivery, event)` returns
  the outer signing input after validating the binding, context, nested event and
  complete signed-event bound.
- `publication::encode_source_publication(binding, delivery, event, signature64)`
  encodes the outer form with a producer-supplied signature.
- `SourcePublication::decode` and its accessors (`event`, `binding`, `delivery`,
  `signing_input`, `signature`).
- `publication::decide_source_publication` checks source and pending context before
  the per-key decision.
- `publication::decide_source_snapshot` (one current binding) and
  `publication::decide_source_snapshot_scopes` (one current binding per scope)
  validate a complete source-bound snapshot before exposing decisions.

Refusals are typed by `publication::SourceError`; no error withdraws or renews
accepted authority.

### Related source-bound contracts

- Node route select and clear commands carry a `SignedSourceBinding` and use the
  same source and profile fences on the confidential signed control carrier; clear
  targets an exact selection and generation, and original immutable receipts
  survive replacement and restart with no current mutation authority. Gateway-ID
  and carrier-credential fields are refused. See [control](control.md).
- The provider Subnet report carries the signed nodes authority defined here. See
  [Subnet](subnet.md).
- Family 4 `exit-grants` and `subnet-routes` use the recipient's current nodes
  source, while family 3 `egress-grants` uses its egress contribution source. See
  [Subnet](subnet.md) and [grants](grants.md). Consumer subnet-routes supports
  v1/v2 through `decode_consumer_subnet_payload`; every replacement clears prior
  per-route admission and provider class as well as routes/exclusions/bypasses/selection.
  Classed v2 rejects Gateway + OrdinaryAutomatic before returning Replace; a
  malformed entry never becomes withdrawal or a version advance. V1 entries
  are always SelectionRequired with no provider class, including after a newer
  v1 replaces v2.

## Subscription requests and stream delivery

### Operation and endpoint

The operation is `config.stream` (`control::CONFIG_STREAM`) at the endpoint
`/api/v1/config/stream` (`control::CONFIG_STREAM_PATH`). The request is
`publication::PublicationSubscriptionRequest`.

### Request tuple

`[1, subscriber_I, scopes, capabilities, public_ingress, boot_nonce, attempt_counter, service_control, exit_installation]`

The request has exactly nine elements; the old eight-element form is retired and requests of any other arity are refused.

| Field | Rule |
| --- | --- |
| subscriber_I | Subscribing Node identity |
| scopes | At most 32 (`publication::MAX_SUBSCRIPTION_SCOPES`) `SubscriptionScope` entries |
| capabilities | At most 64 sorted unique tokens, each 1 to 64 ASCII bytes matching `[a-z0-9._-]+` |
| public_ingress | Strictly increasing array of at most 32 zero-based indices into scopes |
| boot_nonce | Nonzero 16-byte subscription boot identity |
| attempt_counter | Positive u32 logical stream attempt |
| service_control | Null, or the typed seven-element admitted-session tuple (`control::ServiceControlBinding`) defined in [control](control.md) |

`exit_installation` is null for nonparticipants, or the nonzero actual installation-owner
incarnation defined by [Exit readiness](exit-readiness.md). Readiness participation
requires Some plus independently admitted current source/Node/owner custody; the
slot itself grants no authority. It does not replace boot/attempt or M6 fences.

### Scopes

Each scope is `[issuer_I, recipient_I, served_realm, scope]`: full identities,
canonical RealmId text and scope text. Entries are strictly sorted by those four
values and unique, and every recipient equals `subscriber_I`. They are exact
requested publication scopes bound to their issuer and recipient, never wildcards
or grants. The producer must compare them against externally provisioned and
accepted authority before sending publications.

### Capabilities and public ingress

Capabilities are understanding-only and follow the enrollment capability rule
([node](node.md)). Each public ingress index requests family 7 `public-edge` for
that exact issuer, recipient, realm and scope; because it is an index, it cannot
lose realm or issuer qualification. It grants no exposure or material readiness.
Empty arrays request no corresponding scopes or capabilities.

### Correlation fields

`boot_nonce` and `attempt_counter` are required. The caller supplies a fresh nonce
on each restart and begins the attempt counter at one for each fresh nonce. It
reuses the pair across endpoint fallbacks and increments the counter without
wrapping for each outer reconnect within the same boot. Exhaustion fails closed.
The codec validates the parts but cannot prove nonce uniqueness. There is no
optional or unbound subscription. The pair does not establish a session runtime,
acceptance state, replay exemption or version reset, and does not replace per-key
versions or withdrawal and failure tombstones.

A subscriber that locally withdraws a source must use a fresh `boot_nonce` when
it re-subscribes with that source, even within the same process. For the new
boot, the authority advances every publication key on all channels, exclusively
for the subscriber's currently admitted sources. The new boot preserves all
floors, and the delivery context refuses events from the old boot. A snapshot
can restore state for the withdrawn source only at versions strictly above the
[retained per-key floors](#decisions), even if the same binding is re-admitted.

When renewing retained publications for a subscriber restart, the producer must
track the completed `boot_nonce` per `(recipient, producer, served_realm)` and
advance the affected versions on the first successful capture under the new boot
with an admitted source for that tuple, with no further boot-triggered advance
required for later attempts under the same boot.

### Service control field

`service_control` is null or the admitted-session tuple. Its `runtime_id` and
`session_request_id` are nonzero M6 IDs on construction, decoding and
authenticated ingress; NSD and Network zero-ID encoding semantics are unaffected.
The field does not change the meaning of scopes, capabilities, public ingress, boot
nonce or attempt counter. Stream events of `service.control.v1`
(`control::SERVICE_CONTROL`) and their validation are defined in [control](control.md).

### Bounds and carrier

The request payload is bounded to 8,192 bytes (`publication::MAX_SUBSCRIPTION_BYTES`)
before decoding. Fixed tuple arity, minimal CBOR, no trailing bytes and bounded
arrays reject unknown fields, noncanonical encodings and oversized declarations
before allocation.

The signed control carrier (`control::BootstrapEnvelope`) carries the exact payload
and operation in request direction; `BootstrapEnvelope::signing_input` supplies the
request domain plus canonical content bytes. The signer equals `subscriber_I`, and
the mandatory carrier recipient equals every requested issuer.
`PublicationSubscriptionRequest::from_envelope` verifies the carrier, subscriber
self-binding and issuer addressing. The authenticated ingress also checks the
configured subscriber and authority and the authorized exact scope set; decoding
alone confers no authority.

The confidential HTTPS, Noise and QUIC carriers and the encoded-subscription bound
of [control](control.md) apply. There is no plaintext, empty unsigned request or
JSON form. HTTP carries the complete signed subscription envelope as canonical
URL-safe unpadded Base64 in the `request` query parameter
(`control::CONFIG_STREAM_REQUEST_PARAM`); URL encoding and stream I/O are consumer
work.

### Stream framing

The stream is server-sent events. The publication event name is
`config-envelope.v1` (`control::CONFIG_PUBLICATION_EVENT`). Each event has one
`data: ` line containing canonical URL-safe unpadded Base64 of exactly one complete
`SourcePublication` with stream delivery, never a signed control carrier envelope.
Producers use LF line endings; consumers accept LF and CRLF.

| Bound | Constant | Value |
| --- | --- | ---: |
| Decoded event N | `control::MAX_PUBLICATION_BYTES` | 1,048,576 |
| Base64 length E(N) | `control::MAX_PUBLICATION_ENCODED_BYTES` | 1,398,102 |
| Framed event | `control::MAX_PUBLICATION_FRAMED_BYTES` | 1,398,139 |

E(N) = 4 * floor(N / 3) + (0 when N mod 3 = 0, otherwise N mod 3 + 1). The framed
bound is E(N) + len(`config-envelope.v1`) + 19, inclusive, accounting for `event: `,
`data: ` and three CRLF endings; with LF endings the same event is three bytes
shorter.

The consumer measures each complete event including framing, independently of
network reads, and retains bounded standalone keepalives. Exceeding the framed
bound or the independent decoded bound N terminates the stream without installing
that event; never drop and continue. Runtime parsing is consumer work. The separate
`service.control.v1` event keeps its own signed carrier and M6 encoding and limits
([control](control.md)).

### Snapshot refresh hints

A subscriber opts in by listing `snapshot_refresh_v1`
(`publication::SNAPSHOT_REFRESH_CAPABILITY`) in its signed subscription
capabilities. Without that declaration the producer sends no refresh event, and a
subscriber that declares it tolerates a producer that never sends one. The
capability, like every capability, grants nothing.

A refresh is the SSE event `config-snapshot-refresh.v1`
(`control::CONFIG_SNAPSHOT_REFRESH_EVENT`) whose single `data: ` line is canonical
URL-safe unpadded Base64 of one complete signed control carrier
(`control::BootstrapEnvelope`) in response direction with operation
`config.snapshot.refresh` (`control::CONFIG_SNAPSHOT_REFRESH`). The carrier signer is
the subscription issuer, its mandatory recipient is the subscriber and its nonce is
nonzero. The payload (`publication::SnapshotRefresh`) is:

`[1, boot_nonce, attempt_counter, served_realm, scope, source_binding_digest, sequence]`

| Field | Rule |
| --- | --- |
| boot_nonce | Nonzero 16 bytes, the active subscription's boot identity |
| attempt_counter | Positive u32, the active subscription attempt |
| served_realm | Canonical RealmId text of one requested scope |
| scope | Scope text of the same requested scope |
| source_binding_digest | SHA-256 of the canonical `SignedSourceBinding` bytes currently accepted for that scope |
| sequence | Positive u64, strictly increasing per admitted connection |

The payload is at most 512 bytes (`publication::MAX_SNAPSHOT_REFRESH_BYTES`) and the
event data at most 1,024 Base64 bytes (`publication::MAX_SNAPSHOT_REFRESH_EVENT_BYTES`);
fixed arity, minimal CBOR and no trailing input apply.

A refresh only instructs the subscriber to make the existing signed
`config.snapshot` poll for its active subscription. It carries no collection,
publication version, acceptance or application evidence, never replaces a
publication or withdrawal and never changes source custody. The ordinary
Snapshot response validation decides everything the poll returns.

`publication::validate_snapshot_refresh_event` checks, in order, the event name and
canonical Base64 data, the carrier (trust pins, direction, operation, recipient,
clock and replay through `EnvelopeExpectation`), the issuer, the payload, the active
boot nonce and attempt, membership of the realm and scope in the requested scopes of
that issuer, and equality of the digest with the single matching current source
binding. A sequence not above the last accepted one of the same boot and attempt is
refused as `Stale`; a consumer may drop it. A reconnect starts a new sequence under
its new boot or attempt only. `SnapshotRefresh::event_data` frames a producer-signed
carrier. Refusals are typed by `publication::SnapshotRefreshError`: `Contract`,
`Envelope`, `Source`, `Encoding`, `Signer`, `Recipient`, `Attempt`, `Scope`,
`Binding` and `Stale`.

**Late hints.** If a hint's signed timestamp is older than the allowed clock
window at receipt, the subscriber MAY use it only to trigger the existing signed
`config.snapshot` poll for the active subscription, regardless of the producer's
refresh-on-change declaration. The subscriber revalidates the hint at its signed
timestamp and may use it only if every other check passes, including signature,
replay, active subscription and current source binding. Replay uses the
subscriber's live replay history at receipt, and the sequence must still exceed
the last accepted sequence for that boot and attempt. If the subscriber uses the
hint, it counts its sequence as accepted and does not record the late carrier
in replay history. The hint itself cannot change publication state or source
custody. Ordinary Snapshot response validation governs any publication updates
from the poll.

**Refresh on change.** A producer may declare `snapshot_refresh_on_change_v1`
(`publication::SNAPSHOT_REFRESH_ON_CHANGE_CAPABILITY`) in its signed `info.get`
capability list ([control](control.md#information-exchange)). The declaration is
a producer guarantee and, like every capability, grants nothing. For every
subscription that declares `snapshot_refresh_v1`, a declaring producer sends a
refresh for a requested scope within 2 seconds after any of its instances
commits a change to any Snapshot-channel key that a `config.snapshot` poll of
that scope would return. Two cases are exempt:

- `node-l3`, whose changes the stream signals with `policy-version`;
- keys of a source whose first delivery for the attempt is still pending after
  the stream opened (a deferred capture). The baseline refresh, which the
  producer sends once that delivery settles, covers them.

A subscription that does not declare `snapshot_refresh_v1` receives no refresh,
whatever the producer declares.

The 2-second bound applies to a producer serving normally. Under overload a
refresh can arrive later, but the producer still sends it while the stream
lives, and the subscriber's safety-net poll bounds the delay.

The guarantee covers committed changes. Content that changes with time or
through writes outside the key, without a new committed version of the key,
is not covered. Examples are an Exit readiness confirmation reaching its
`valid_before`, a directory binding that stops being live, and an organization
status change that alters what a poll selects. Consumers enforce signed
deadlines such as `valid_before` locally, and such a change can take up to the
safety-net period to appear in a poll. When the producer commits a new version
for such a change, as it does when it re-projects Exit readiness, that commit
is covered like any other.

The declaration is a property of the deployment. A producer declares it only
while every instance that can answer `info.get`, serve the subscriber's stream
or commit Snapshot-channel keys for it honors the guarantee; during a rolling
deploy it withholds the declaration until all of them do. A subscriber that
reads an `info.get` response without the declaration returns to its existing
poll period.

A subscriber that has authenticated the declaration in the signed `info.get`
response of its current NSD endpoint may lengthen its periodic poll to a safety
net, recommended 120 seconds. It must still poll on every accepted refresh,
on every accepted `policy-version`, for readiness and for capture retries
([Early Service replay](#early-service-replay)). A subscriber that receives a
refresh before it accepts the first Snapshot of the attempt, and so ignores or
defers it, polls once more right after accepting that Snapshot; the first poll
may have read before the change the refresh announced. Refreshes travel in
order on the subscription stream, so apart from such an early refresh, which
that extra poll covers, a refresh is lost only with the stream, and a poll
never outlives its stream. A reconnect starts a new attempt, whose first
Snapshot is a full poll. The subscriber reads the declaration again after an
endpoint, authority or epoch change. Without the declaration the rules above
stand unchanged, and the subscriber keeps its existing poll period.

### Early Service replay

A subscriber opts in by listing `service_replay_early_v1`
(`publication::SERVICE_REPLAY_EARLY_CAPABILITY`) in its signed subscription
capabilities. The capability grants nothing. Service replay consists of the
`service.control.v1` events the producer sends for the bound session when the
stream opens.

An opted-in subscriber keeps reading the shared stream and applies valid
`service.control.v1` events as they arrive, including before accepting the
first publication Snapshot of that subscription attempt. Service event
validation and application follow the existing [Service control rules](control.md#stream-events).
A later capture refusal leaves already applied Service events in effect under
those rules.

Before accepting the first Snapshot of each attempt, the subscriber buffers
`config-envelope.v1` events as they arrive. The buffer may hold at most 8 MiB
of framed event bytes per attempt. Exceeding that bound terminates the stream
and discards the entire buffer without installing any of its events. After
accepting the Snapshot, the subscriber processes the held events in arrival
order under the ordinary per-key publication decisions before applying later
publication events. The subscriber ignores `config-snapshot-refresh.v1` hints
that arrive before that Snapshot.

On the early path, the producer holds `config.snapshot` polls of the attempt
until capture succeeds or fails. Before accepting the first Snapshot, if a poll
times out or returns HTTP 503 while the attempt's stream is still open, the
subscriber must repeat the poll on the same attempt with a fresh correlation
and bounded backoff.
Store and session-capture failures both return HTTP 503 with a text body and
are indistinguishable to the subscriber. When the stream ends, the subscriber
stops polling that attempt and reconnects with a new attempt, subject to the
ordinary handling of any genuine refusal it received. A subscriber should
allow at least 30 seconds per poll to reduce avoidable timeouts.

The session capture bound is one 20-second deadline. It starts once the
producer has prepared the subscription stream, before the authority lease
check and registration, so registration counts toward it. What it bounds
depends on the path:

- On the early path, the deadline bounds the whole startup: the lease check,
  registration, source renewal, session publication and, for a
  `snapshot_refresh_v1` subscriber, baseline refresh.
- In the base order, the lease check and registration must finish within the
  deadline. Source renewal then runs without being cancelled at the deadline,
  and session publication gets only the time that remains, so source renewal
  also counts toward the bound. Baseline refresh, which follows session
  publication for a `snapshot_refresh_v1` subscriber, is not bounded by the
  deadline.

A producer must not send the stream response or Service replay before
publication capture completes unless the signed subscription declares the
capability. If it declares the capability, the producer may send both early.
Subscription authentication, scope authorization, and comparison of the
`service_control` tuple with the persisted admitted session must all precede
the response and replay. Only publication capture may be deferred. If an
early-path capture fails, the producer must end the stream and answer every
poll for that attempt with the status the base order would have returned for
the stream request, including re-polls that race with stream closure. HTTP 503
means transient failure and HTTP 403 means genuine refusal, as in the base
order. Removal of the failed attempt's registration does not justify a 403.

In the base order, publication capture precedes the stream response and Service
replay. A producer that ignores the capability keeps the base order. An
opted-in subscriber must tolerate both orders.

## Snapshot poll requests

### Operation and endpoint

The operation is `config.snapshot` (`control::CONFIG_SNAPSHOT`). Its endpoint
aliases the confidential control endpoint `/api/v1/control`
(`control::CONFIG_SNAPSHOT_PATH`). HTTPS, Noise and QUIC keep their confidentiality
and trust requirements. The request is `publication::PublicationSnapshotRequest`.

### Request tuple

`[1, subscriber_I, scopes, boot_nonce, attempt_counter, correlation]`

- `scopes` has the subscription scope shape, ordering and uniqueness rules, at most
  32 entries (`publication::MAX_SNAPSHOT_SCOPES`); every recipient is the subscriber.
- `boot_nonce` and `correlation` are nonzero 16-byte strings; `attempt_counter` is a
  positive u32 with no wrapping.
- The canonical request ceiling is 8,192 bytes (`publication::MAX_SNAPSHOT_REQUEST_BYTES`).

A poll requests every snapshot-owned kind within each exact scope entry; stream-owned
kinds are never requested. There is no kind selector, scope wildcard, capability
grant or optional unbound session. Unknown fields (including a stream-kind
selector), unsorted or duplicate scopes, nonminimal CBOR and trailing input are
refused.

### Correlation

Callers retain the active subscription's `boot_nonce` and `attempt_counter` pair and
supply a distinct correlation for each poll. The pair identifies the active
subscription only; it cannot establish relay or publication authority, and relay
participant authority is the separate signed roster ([relay](relay.md)).

The signed control carrier signs the request through `signing_input`. Its signer is
the subscriber, its mandatory recipient is every requested issuer and its nonce
equals the correlation. `PublicationSnapshotRequest::from_envelope` authenticates
the subscriber, requested issuer and correlation. Ingress callers can pass the
verified carrier witness to `PublicationSnapshotRequest::from_verified_envelope`
for the same request checks. The authority checks the exact scopes and the active
subscription facts against its own state.
Gateway-only machine lookup and gateway-wide wildcard selection do not exist;
selection is by ordinary membership and externally authorized exact scopes.

### Pending boundaries

Response validation enforces the complete 8,192-byte pending-request ceiling even
for publicly constructed requests and for authenticated empty responses; individual
scope bounds do not replace it. Pending-scope checks add no version domain or
acceptance runtime, and pending requests never reset versions or tombstones.

### Snapshot responses

The response uses the same operation, response direction, the subscriber as
mandatory recipient and a nonce equal to the pending correlation. Its only payload
form is the source-bound snapshot `[1, [bstr(SourcePublication), ...]]`, not the M6
Snapshot type; plain `PublicationEvent` entries and mixed containers are refused,
with no fallback or second poll mode.

Every entry, including family 8 `directory` and authenticated unknown snapshot
kinds, uses snapshot delivery `[1, boot_nonce, attempt_counter, correlation]`
derived from the pending request. `PublicationSnapshotRequest::response`:

1. verifies carrier trust, operation, addressing and correlation;
2. checks the exact pending scope set against independently accepted current
   source bindings, requiring exactly one current binding per requested scope;
3. validates every entry with the request-derived delivery context, including each
   event's recipient, exact requested scope and declared snapshot channel, before
   exposing any decision;
4. returns the decisions, borrowing the signed event bytes, only after validating
   the complete ordered container.

One invalid entry rejects the complete poll. Each complete outer entry is bounded by
1,048,576 bytes; the container and signed carrier are bounded by `MAX_CONTROL_BODY`.
Snapshot entries have no SSE or Base64 framing limit. A known stream-owned pair is
refused even when it declares the snapshot channel. An unknown family and kind pair
is an extension, not known stream ownership: after the snapshot validator
authenticates its issuer, signature, recipient, scope and validity, it yields
`UnknownKind` without authority or state changes, and known valid updates in the
same ordered snapshot remain available. An unknown event with a bad signature, wrong
scope or recipient, or a declared stream channel still refuses the entire poll;
correlation checks apply to its carrier. Complete replacement and per-key version
decisions are those of [decisions](#decisions).

An empty snapshot retains state; signed empty event payloads withdraw only their
exact key. Complete `realm-peers` content within its authenticated scope
([realm](realm.md)) and per-key publications determine served realms; container
omission cannot remove a realm. The signed carrier supplies outer completeness and
poll authentication; absence never synthesizes a signed empty event. Directory
payloads, numeric registrations and the separate discovery binding and eligibility
are not affected by this contract ([relay](relay.md)).

Refusals are typed by `publication::SnapshotRequestError`: `Contract`, `Envelope`,
`Publication`, `Source`, `Correlation`, `Signer`, `Recipient`, `Scope` and `Channel`.

## Code and vectors

### Code

Public items are at `nsshared_control::account::publication`, with signature domains
at `nsshared_control::account::domains` and operation names and limits at
`nsshared_control::account::control`.

| Contract | Source file |
| --- | --- |
| Events, decisions, plain snapshots, producer API | `crates/nsshared-control/src/account/publication/envelope.rs` |
| Family registry and owning channels | `crates/nsshared-control/src/account/publication/registry.rs` |
| Source bindings and delivery context | `crates/nsshared-control/src/account/publication/source_binding.rs` |
| Source-bound publications and snapshots | `crates/nsshared-control/src/account/publication/source_publication.rs` |
| Subscription requests | `crates/nsshared-control/src/account/publication/subscription.rs` |
| Snapshot poll requests and responses | `crates/nsshared-control/src/account/publication/snapshot_request.rs` |
| Snapshot refresh hints | `crates/nsshared-control/src/account/publication/snapshot_refresh.rs` |
| Operation names, paths, stream bounds | `crates/nsshared-control/src/account/control/methods.rs` |
| Signature domains | `crates/nsshared-control/src/account/domains.rs` |

### Tests

| Test module | Coverage |
| --- | --- |
| `account::publication::envelope` | Event decoding, decisions and plain snapshots |
| `account::publication::envelope_producer` | Producer API round trips and refusals |
| `account::publication::delivery` | Stream framing and decoded bounds |
| `account::publication::subscription` | Subscription requests |
| `account::publication::subscription_identifiers` | Nonzero M6 identifiers in the service control field |
| `account::publication::snapshot_request` | Snapshot poll requests and responses |
| `account::publication::snapshot_request_bounds` | Pending request encoded bound |
| `account::publication::snapshot_request_plain` | Refusal of plain snapshot responses |
| `account::publication::snapshot_request_unknown` | Unknown snapshot kinds preserving known updates |
| `account::publication::snapshot_pending_boundaries` | Pending request byte boundaries |
| `account::publication::snapshot_refresh` | Snapshot refresh payloads, signed events, producer framing and the capability strings |
| `account::publication::source_selection` | Source authority, source-bound publications and route receipts |
| `account::publication::source_snapshot` | Refusal of stream-owned snapshot entries |

### Vectors

All vectors are under `crates/nsshared-control/tests/vectors/account/publication/`
and are produced by an independent Python fixture producer; Rust consumes these
bytes without using Rust output as producer input. Fixture assertions are contract
evidence of the bytes defined here.

| Vector file | Content |
| --- | --- |
| `crates/nsshared-control/tests/vectors/account/publication/envelope.vec` | Canonical event and snapshot bytes, signed fields, prior scoped versions, supplied clocks and explicit expected decisions; issue times 2 and 60 seconds ahead of the clock accepted and 61 seconds ahead refused, alone and in a snapshot; events exactly at and over the 1 MiB ceiling; malformed outer and nested lengths; producer-valid content round trips and producer refusal of decodable invalid content |
| `crates/nsshared-control/tests/vectors/account/publication/delivery.vec` | LF and CRLF stream events at and over the decoded and framed ceilings |
| `crates/nsshared-control/tests/vectors/account/publication/subscription.vec` | Accepted empty and populated sets, exact bytes, capability and attempt boundaries, wrong recipient, duplicate and unsorted sets, oversized declarations, unknown fields and nonminimal bytes |
| `crates/nsshared-control/tests/vectors/account/publication/snapshot-request.vec` | Snapshot poll requests, signing inputs and responses, including unknown snapshot extensions |
| `crates/nsshared-control/tests/vectors/account/publication/snapshot-pending-boundaries.vec` | Pending requests at and over the encoded ceiling |
| `crates/nsshared-control/tests/vectors/account/publication/snapshot-refresh.vec` | Refresh payload bounds and malformed fields; signed events with stale, duplicate and newer sequences, wrong event name, noncanonical Base64, oversized, unsigned, untrusted, wrongly signed, misaddressed, wrong-direction, wrong-operation, clock-skewed and zero-nonce carriers, wrong boot, old attempt, wrong realm or scope and wrong source binding |
| `crates/nsshared-control/tests/vectors/account/publication/source-selection.vec` | Source authority, source-bound publications, explicit authentication source selection and immutable Node route receipts |

Fixture field conventions in `envelope.vec`: the fixture signs labelled issuer and
recipient identities; uses canonical realm A with scope `scope-a` and explicit
alternate scopes; supplies signed channel ownership and mismatch cases, complete and
refused partial cases, explicit versions never derived from time or arrival order,
both issue and expiry times with an independent consumer clock, and labelled data
and failure payload bytes.

`source-selection.vec` covers pending registration, Equal and nodes and egress
authentication in one Network, including swapped-scope and swapped-realm refusal.
Its `source_selection_fence` sequence uses a labelled authority with the same full
source I, K and derived addresses across sources A and B:

1. Register a pending gateway with no contribution and accept A as nodes authority
   in its enrollment Network; Equal retains that scope.
2. Authorize a contribution in that same Network, then authenticate independently
   for nodes and egress with the exact pending selector and nonce. Retain both
   bindings. Refuse swapped scope or realm and requests missing the selector.
   Refuse missing or mismatched bindings and wrong correlation for both operations.
3. Select and clear A's route; replace only contribution and generation with B and
   select B's route.
4. Deliver A's delayed signed success at a higher per-key version: refuse it.
5. Replay A's clear before and after restoring immutable receipts and the current
   selection from canonical bytes: the receipt stays A's and B remains intact.
6. Accept the current B publication.

Variants refuse a wrong request, wrong boot nonce or attempt, wrong poll context,
wrong profile, missing binding, gateway-ID fields and carrier-credential
fields.

## Exit readiness observation Snapshot

Family 4 `exit-readiness` is Snapshot-owned and replaces only `confirmations`.
It remains separate from route/grant authority and capture inputs. The normative
payload, complete-empty replacement, source validation, cold-capture and
FetchFailed rules are in [Exit readiness](exit-readiness.md). Authenticated
FetchFailed uses a nonempty complete-empty readiness payload, never positive
confirmations. The existing generic signature, source/delivery, version and
membership acceptance checks remain mandatory.
