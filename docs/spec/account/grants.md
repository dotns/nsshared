# Service grants, payers and resource authority

## Purpose

This specification defines the provider-recipient service authority payloads
of the account payload profile (see [profile.md](profile.md) for the family
registry):

| Family | Kind | Channel | Payload |
| --- | --- | --- | --- |
| 3 | `egress-grants` | snapshot | `GrantPublication` with Egress grants |
| 4 | `exit-grants` | snapshot | `GrantPublication` with Exit grants |
| 5 | `payer-bindings` | snapshot | `PayerBindings` |
| 6 | `resource-authority` | stream | `ResourceAuthority` |

Family 4 also has the `subnet-routes` kind, the consumer route view, which is
specified with the Exit route views in [subnet.md](subnet.md). Complete Node L3
authority is family 11 `node-l3` on the snapshot channel and is specified in
[node.md](node.md); its complete bindings, scopes and rules are supplied
atomically.

The existing authenticated signed publication carries these payloads (see
[publication.md](publication.md)). Transport, signature verification, outer
realm and scope, and version ownership are those of that carrier.

### Common encoding

All payloads are schema 1, except that `ResourceAuthority` (family 6) also has
schema 2 (see [Layout](#layout)). All use strict shortest-form, definite-length
CBOR with no trailing bytes. Each payload is at most 1 MiB and each collection has at
most 8,192 entries.

- Resources are existing M6 `ServiceRef` values embedded as canonical byte
  strings using the M6 codec (`resource_bytes`).
- Identity fields (issuer, recipient, client, provider) are full validated
  Ed25519 keys.
- Realm identities are the [canonical RealmId](../realm-id.md) in its 16-byte
  binary form.

Authentication, current time, installed peers, the local floor and persistence
remain consumer responsibilities.

## Payers

A `Payer` is `[payer_realm, payer_subject]`. Both components are exactly 16
bytes: `payer_realm` is the paying realm's binary RealmId and `payer_subject` is
that realm's local UserId ULID in unsigned big-endian byte order. Text, tags,
IdentityKey bytes, hashes and padding are refused; there is no conversion,
fallback or tagged union.

Grant payers and service usage payers are the same binary realm/UserId pair
(see [usage.md](usage.md)). Service usage keeps that pair for historical
attribution; grant payloads define no usage bytes.

Every grant and payer binding carries a `payers` array that must contain exactly
one payer, including when several supplied values are equal. Zero entries and
multiple entries are distinct typed refusals (`MissingPayer` and
`AmbiguousPayer`).

No payer is inferred from client identity, resource realm or packet addresses.
NSD authenticates the resource proposal and the paying administrator's
acceptance before emitting authority; no additional acceptance proof is part of
these payloads.

## Service grants

### Grant tuple

`ServiceGrant` is the seven-field tuple `[resource_bytes, client, provider,
payers, incarnation, expires_at_unix_ms, details]`:

- `resource_bytes` is the canonical M6 `ServiceRef`.
- `client` and `provider` are full identities.
- `payers` contains exactly one `Payer`.
- `incarnation` is an opaque 16-byte lifetime token.
- `expires_at_unix_ms` is a positive, absolute Unix-millisecond hard deadline.
  Consumers deny at actual expiry.
- `details` are the family-specific grant details.

### Details

Egress details (family 3) are `[0, floor, name, protocol, virtual_port,
alias_generation]`:

- `floor` is the exact local declaration reference string, 1 to 256 UTF-8 bytes.
- `name` is the exact projected listener name, 1 to 256 bytes.
- `protocol` is 6 (TCP) or 17 (UDP). Node-only Echo values 1 and 58 are
  refused; `TransportProtocol` supplies no ICMP authorization.
- `virtual_port` is 1 to 65535.
- `alias_generation` is null for a non-alias or `[positive_u64]`. Consumer
  admission compares it with local alias ownership without guessing.

Exit details (family 4) are `[1, subnet_publication_bytes]`. The embedded
existing Subnet publication must contain exactly one route matching the grant's
resource, client and provider. Its real and mapped prefixes, exclusions,
bypasses and default or explicit selection follow the existing Subnet selection
contract and its independently computed CIDR output. NSD sends no local source
address, interface or route binding, and Exit grants carry no floor; see
[subnet.md](subnet.md) for the embedded route rules and provider-local
enablement.

### Discriminators

Every grant has a discriminator derived from its details:

| Grant | Discriminator |
| --- | --- |
| Egress TCP | `[0, 6]` |
| Egress UDP | `[0, 17]` |
| Exit | `[1]` |

Discriminators compare by numeric components, so Egress TCP orders before
Egress UDP, which orders before Exit.

### Protocol-qualified identity

The full grant key is `(resource, client, discriminator)`. Ordering, uniqueness
and admission joins use the full key, the exact token and the payer pair,
without fallback. Duplicate full keys refuse.

Each enabled protocol of a resource has its own grant, with a distinct token and
discriminator. Within a resource, independent grant keys must have distinct
lifetime tokens: reusing a token across keys refuses, including across
successor publications.

Every admission joins the exact full key, the incarnation and the payer pair.
No field is inferred from arrival order or from an unqualified resource/client
lookup.

## Grant publications

### Layout

`GrantPublication` is `[1, family, issuer, recipient, revision, grants]`:

- `family` is 3 for Egress or 4 for Exit, and every grant's details must match
  it.
- `recipient` is the provider, and every grant's `provider` must equal it.
- `revision` is positive.
- `grants` are strictly ordered by `(resource, client, discriminator)`.

The authenticated publication scope must match every resource's NSD and network
and the exact issuer and recipient.

### Replacement and withdrawal

Each publication is a complete replacement of its named scope. A complete empty
grant set withdraws only that named publication. Missing or malformed input
never means empty.

### Renewal

A successor publication must have the same family, issuer and recipient and a
strictly greater revision. In a successor:

- A token retired for the grant's resource refuses (`RetiredIncarnation`).
  Retired means the [retirement predicate](#retirement) of the current
  `ResourceAuthority`, including its floor. That authority must be canonical
  and have the publication's issuer and recipient (`Scope`).
- A token present in the previous publication for the same resource may be kept
  only when every grant field except the deadline is unchanged, including the
  embedded Subnet bytes, and the deadline is equal or later.
- An earlier deadline and every other change under a kept token refuse
  (`ReusedIncarnation`).

The grant publication supplies the deadline. Renewal never revives retired
tokens and remains subject to actual expiry and to the validity of the
enclosing authority. Usage attribution across a renewal keeps the same tokens
and payer pairs. Signed source binding remains mandatory (see
[publication.md](publication.md)).

## Payer bindings

`PayerBindings` (family 5) is `[1, 5, issuer, recipient, revision, bindings]`,
with a positive revision. Each binding is the five-field tuple
`[resource_bytes, client, incarnation, payers, discriminator]`, with exactly one
payer as in [Payers](#payers). Bindings are strictly ordered by
`(resource, client, discriminator)`. Any other binding arity refuses, with no
fallback.

A service admission joins the entire resource, client, discriminator and
incarnation context and both payer components. The payer publication alone
grants no service permission.

## Resource authority

### Layout

`ResourceAuthority` (family 6) has two schemas:

- Schema 1 is `[1, 6, issuer, recipient, revision, active, retired]`. It
  decodes with a zero floor.
- Schema 2 is `[2, 6, issuer, recipient, revision, floor, active, retired]`,
  where `floor` is a 16-byte string.

In both schemas:

- Active claims are the four-field tuples `[resource_bytes, client,
  incarnation, discriminator]`, strictly ordered by resource, client and
  discriminator. Any other claim arity refuses, with no fallback.
- Retired entries are `[resource_bytes, incarnation]`, strictly ordered by both
  fields. A retired entry covered by the floor is redundant and refuses
  (`Ordering`).

Tokens and the floor compare bytewise, as unsigned 16-byte strings. A nonzero
floor covers every token at or below it, including a token equal to the floor.
A zero floor covers no token, not even the all-zero token: in schema 1 and in
schema 2 with a zero floor, the all-zero token may be active or explicitly
retired like any other token, and any nonzero floor covers it.

The decoder reads the outer array head (at most 8 elements), then the schema,
then checks the arity. An unknown schema refuses (`Field`) whatever the arity,
unless the array has more than 8 elements, which refuses first as an encoding
error. A known schema with the other schema's arity, or any other arity, refuses
as an encoding error before the family is checked.

Any active token that is explicitly retired for its full resource is refused,
across all clients. An active claim covered by the floor is valid and keeps its
token. Tokens cannot be shared across independent keys within a resource.

An encoder writes schema 2 when the floor is nonzero or schema 2 is requested,
otherwise schema 1 (`ResourceAuthority::schema_version`). A producer sends
schema 2 only to a recipient known to decode it.

### Admission join

`ResourceAuthority::validate_grants` joins the exact issuer, the exact recipient
and every grant's resource, client, discriminator and incarnation against the
current active claims. Decoding either payload alone does not perform that
admission join. Consumers also compare the exact payer assignment and the local
floor, and deny at actual expiry.

### Retirement

Retirement is keyed by resource and incarnation. `(R, T)` is retired in a
snapshot when `(R, T)` is in its `retired` list, or when the floor covers `T`
and the snapshot has no active claim on `(R, T)`
(`ResourceAuthority::is_retired`). In schema 1 only the explicit list retires.

Successor validation (`ResourceAuthority::validate_successor`) requires:

- matching issuer and recipient;
- a strictly increasing revision;
- a floor equal to or above the previous floor, and no return from schema 2 to
  schema 1, even with a zero floor (`History`); schema 1 may be followed by
  schema 2;
- every previous explicit retirement retired in the successor, explicitly or
  by its floor (`History`);
- every removed or replaced claim retired in the successor, explicitly or by
  its floor (`History`);
- no new active claim whose token the previous floor covers
  (`RetiredIncarnation`); kept claims are exempt.

By induction over the chain, no token retired at any earlier point becomes
active again. Retirements at or below a floor need no explicit entries, so the
explicit list holds only tokens retired above the current floor.

A floor equal to an active token keeps that claim; removing the claim later
retires the token through the floor, and a new claim on another resource with
a token equal to the previous floor is refused (`RetiredIncarnation`).

The first schema 2 successor of a schema 1 chain may collapse the explicit
history: every previous explicit entry at or below its floor is dropped, and
only entries above it are kept. A floor at or above the newest retired token
replaces up to 8,192 entries with none. A floor below some entries refuses
(`History`) unless those entries stay explicit.

This is validation of caller-owned snapshots, not a runtime state machine. The
caller retains the last accepted snapshot durably. Floors only rise, so a chain
cannot continue after a producer or consumer returns to schema 1; continuing
requires a new chain, for example after an explicit withdrawal.

### Refusal precedence

When several rules fail, the first failing check in this order decides the
error. Decoding a snapshot:

1. strict CBOR, outer array head, schema, arity and family, then field by field
   in wire order (encoding errors, `Field`);
2. trailing bytes (encoding error);
3. a zero revision (`Field`);
4. more than 8,192 active or retired entries (`Bounds`; on decode the
   collection head already refuses as an encoding error);
5. active claim order, retired entry order, then a retired entry covered by the
   floor (`Ordering`);
6. a token shared by two active claims of one resource (`ReusedIncarnation`);
7. an active claim that is explicitly retired (`RetiredIncarnation`), in active
   order;
8. the encoded size (`Bounds`).

`ResourceAuthority::validate_successor`:

1. an invalid `schema_version` (`Field`), then the successor's and the
   previous snapshot's canonical rules as above;
2. issuer, recipient and revision (`Scope`);
3. a return to schema 1, a lower floor, then a previous explicit retirement
   that is not retired in the successor (`History`);
4. for each previous active claim in active order: its token kept by a
   different claim (`ReusedIncarnation`), then its removal without retirement
   (`History`);
5. a new active claim covered by the previous floor (`RetiredIncarnation`).

`GrantPublication::validate_successor`: the successor's, the previous
publication's and the authority's canonical rules; then family, issuer,
recipient, revision and the authority's issuer and recipient (`Scope`); then,
for each grant in order, a retired token (`RetiredIncarnation`) before a changed
grant under a kept token (`ReusedIncarnation`).

### Producer obligations

- Tokens are totally ordered bytewise as 16-byte strings.
- A fresh token is above every floor already published to the recipient. A
  producer must not activate a token at or below that floor that was not active
  in the previous snapshot; it issues a fresh token instead.
- The floor never decreases for a recipient, including across a clock step.

### Withdrawal and regrant

Removing a claim retires its token, through an explicit entry or the floor.
Unchanged claims, including claims below the floor, and independently
authorized resources survive a selective removal unchanged. An
identical-content regrant after removal needs a fresh token; retired lifetimes
cannot renew.

### Related admission contracts

Exit route views carry route selection information only, never grant, payer or
incarnation authority; see [subnet.md](subnet.md). Provider admission of
mapped Subnet routes joins this authority with the selected route and local
enablement; see [node.md](node.md).

## Code and vectors

Code lives in `crates/nsshared-control/src/account/families/grants/`, with public
items at `nsshared_control::account::grants`:

| File | Public items |
| --- | --- |
| `grant.rs` | `ServiceGrant`, `GrantDetails`, `GrantDiscriminator`, `GrantPublication` (including `validate_successor`), `GrantError` |
| `payer.rs` | `Payer`, `PayerBinding`, `PayerBindings` (including `validate_grants`) |
| `authority.rs` | `GrantClaim`, `RetiredGrant`, `ResourceAuthority` (including `is_retired`, `validate_grants` and `validate_successor`) |

The grant lifetime token type is `nsshared_control::account::node::GrantIncarnation`.

The test module `account::grants::grant_authority`
(`crates/nsshared-control/tests/account/grants/grant_authority.rs`) with the
independent vectors `crates/nsshared-control/tests/vectors/account/grants/grant-authority.vec`
exercises accepted and typed refused contracts, selective withdrawal and fresh
regrant. Its `protocol_grant_renewal` sequence covers dual protocols,
deadline-only renewal, content refusal, selective withdrawal, fresh regrant and
Exit renewal. The `floor-*` vectors cover schema 2: each vector with a
`previous` field names its predecessor and gives the expected `successor`
outcome; the others are decode decisions. The `n1-*` vectors migrate a schema 1
recipient at the 8,192-entry bound to a schema 2 floor, `n2-*` place the floor
on active tokens, `n3-*` cover the all-zero token, and `n4-*` fix the refusal
precedence. The `floor_*` tests cover the retirement predicate, schema
selection, successor refusals, history collapse and grant renewal against a
floor.
