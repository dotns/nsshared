# Public ingress billing

This additive contract defines clientless family-9 public usage and the separate
family-7 `public-ingress-billing` publication. It grants no forwarding authority,
sets no tariff and changes no existing encoding. Public items are in
`account::usage` and `account::edge`. Standard [account encoding](profile.md#encoding)
and the 1 MiB encoded bound apply. Identifiers are binary, not display strings.

## Immutable ownership

The route/resource Network is debited and its historically captured owning
Organization pays. A gateway, backend Node, administrative Account and external
visitor are different roles. No visitor identity, personal payer or private
ServiceGrant is manufactured. Route Network, resource Network and payer Network
must agree. Missing or ambiguous ownership withholds the billed route.

`PublicIngressPayer` is `[organization_ulid_bytes16, network_bytes16]`; both are
nonzero. `PublicIngressBillingIncarnation` is a nonzero 16-byte NSD-issued
lifetime, independent of service, publication, reporter and connection lifetimes.

`PublicIngressBillingBinding` is this fixed ten-field array:

```text
[source_bytes, resource_bytes, route_network, route_id, protocol,
 gateway, backend, route_commitment, billing_incarnation, payer]
```

`source_bytes` is the complete canonical existing `SourceBinding`, including
issuer, recipient, served scope, profile, source Node, contribution, source epoch
and generation. Its recipient equals the gateway. The source Node is provenance;
it is not inferred from the backend or gateway. `resource_bytes` is the exact M6
`ServiceRef` codec. Network IDs are 16 bytes, identities are validated 32-byte
Ed25519 identities, route id is existing bounded token text and protocol reuses
`EdgeProtocol`: 0 HTTP, 6 TCP, 17 UDP. The route commitment is 32 bytes.

NSD retains this exact history before exposing a binding. New exposure after
withdrawal, changed source lifetime, payer/Organization, backend, M6 resource
incarnation or committed route facts requires a fresh billing incarnation.
`validate_lifetime` compares a known incarnation against its exact immutable
history. Consumers must allocate fresh IDs and retain retired-ID tombstones;
this stateless codec cannot establish freshness or undo retirement.

Pure envelope version/expiry renewal preserves the binding and incarnation.
M6 Snapshot representation negotiation alone changes neither. The M6 ServiceRef
is reused without depending on VIP fields, Snapshot schemas or Snapshot digests.
Retained original history remains available after route/source/identity retirement.

## Complete signed publication

The payload is:

```text
[1, 7, issuer, recipient, revision, bindings]
```

Bindings are embedded arrays, strictly ordered by `(route_network bytes,
route_id UTF-8 bytes, protocol integer)`, with unique billing incarnations.
The set contains at most `MAX_IDENTITIES` entries and all entries name one exact
source. Revision is positive. Issuer/recipient equal each source issuer/gateway.
An empty complete set withdraws the exact signed scope without deleting history.

The existing publication and source-publication signatures authenticate kind
`public-ingress-billing`, family 7, Stream channel, complete=true, Data outcome,
revision and exact issuer/recipient/served realm/scope. Existing signature domains,
source codecs, delivery fencing and envelope validity remain unchanged. The typed
payload decoder and `decide_source_publication` enforce these joins before a
replacement can be returned. Snapshot delivery refuses this Stream-owned kind.
Source, subscription and scope checks apply to empty withdrawals too. Missing,
malformed, failed, stale or unknown input never means free traffic.

`FamilyRegistry::replacement(7, "public-ingress-billing")` clears only
`billing-bindings`. The primary family registry and `public-edge` bytes remain
unchanged. Existing subscription scope indices `public_ingress` opt into the
billing kind only with the new behavioral capability;
`requests_public_ingress_billing` tests both declarations without authorizing them.

`public_ingress_route_commitment` computes:

```text
SHA256("ns.usage.public-ingress-route.v1" || 00 ||
       CBOR([1, canonical_source_bytes, route_network_bytes, canonical_route_bytes]))
```

The canonical route is the complete existing 13-field `EdgeRoute`, including
backend, ports, policy, headers, material dependencies and every option. The
validated enclosing `PublicEdge` supplies its exact Network and source scope.
Publication version, delivery context and expiry are outside the digest.
`validate_route` independently compares source, resource, route, protocol,
backend and commitment; consumers additionally require live public route
permission, dependencies and validity. Either arrival order must hold activation
closed until the two inputs match. A renewal cannot reopen terminal captures.

## Public report and aggregation key

`UsageProfile::PublicIngress` is `l8-public-ingress-v1`. `UsageRows::PublicIngress`
contains `PublicIngressUsageRow` values. The existing twelve-field UsageReport
and eleven-field digest preimage are unchanged; report kind 2 must agree with
this profile. Kinds 0/1 and all private/relay encodings keep their meanings.

The fixed row is:

```text
[resource_bytes, route_network, route_id, protocol, gateway, backend,
 4, billing_incarnation, payer, quantity]
```

There is no client, payer subject, grant, visitor, request or refresh version.
Operation must be `ServiceOperation::PublicIngress` (4). Gateway must equal
report reporter. The quantity (`PublicIngressQuantity`) is:

```text
[1, 1, direction, reporter_incarnation, completed_bytes, batch_loss_window]
```

Boundary 1 is `ServiceBoundary::PublicIngress`, direction is the existing
`ServiceDirection` (0 visitor-to-backend, 1 backend-to-visitor), reporter incarnation
must equal the report incarnation, and completed bytes is exact u64. The loss
window is existing `null` (unset) or `[duration_ms]`; unset never means zero.
`validate_binding` compares every attribution field against independently
retained original history. Current withdrawal/expiry alone does not invalidate
late historical quantities. Current reporter settlement authority remains required.

Within the independent `(reporter, reporter_incarnation, profile)` domain,
`aggregation_key(history)` is canonical:

```text
[1, canonical_immutable_binding_bytes, 1, direction]
```

This includes billing incarnation, original source, full resource, route,
gateway/backend, payer, protocol and byte boundary/unit. It excludes completed
quantity, loss observations, visitors, requests, connections and publication
refresh versions. Repeated operations fold by the complete key; bounds, checked
addition, reservation lifetimes and durable custody are producer responsibilities.
It is never permissible to collapse distinct source, resource or payer lifetimes.

Existing report digest, sequence, partitions, immutable replay, windows and
UsageAnswer correlation rules apply. The answer accepts the new profile with
its unchanged shape/outcomes. Public usage cannot use relay-only UnknownMapping.
RetentionPart also accepts the new profile without changing existing seal bytes.

## Exact byte boundary

HTTP counts successful release of DATA body frames to the authorized request
consumer and final response consumer. Headers, trailers, status/framing, TLS,
transport overhead and unpolled bodies add nothing. Consumed request frames before
a later body-limit/upstream error and consumed authorized final error bodies still
count. Pre-route/authentication failures and meter-admission refusal bodies do not.
The final response adapter is the sole egress boundary; buffering is not a second
completion. Retain the original owner through response-body polling.

TCP counts actual successful partial writes in either direction. UDP counts each
successful send independently, including an upstream request send followed by
response timeout. Reads/receives, offered lengths and failed sends are not
completions. Zero bytes add zero, with no request/connection/message fee. No
rounding, saturation or interpolation of partially intersecting windows is allowed.

The enabled cohort stops affected delivery when metering admission/custody is
unavailable: bounded stream backpressure under the existing deadline or explicit
UDP refusal before send. Temporary NSD outage permits delivery only while bounded
local custody remains. Existing periodic-seal crash-loss policy is retained and
measured/disclosed; this contract makes no zero-loss claim.

## Capability and mixed versions

`PUBLIC_INGRESS_USAGE_CAPABILITY` is behavioral token `public_ingress_usage_v1` in
the existing machine/subscription capability mechanism. An authenticated NSD
catalogue containing the public profile asserts receiver support. An independently
authenticated authorized gateway's capability asserts producer support.
`supports_public_ingress` tests these two declarations for the exact reporter;
it establishes no authorization. Build feature/version observations are not
negotiation. Advertise only each recipient's supported catalogue subset.

Deploy the receiving NSD first. Emit the new kind/profile only to explicitly
qualified peers. An old decoder rejects the new report/answer/catalogue; a signed
unknown billing kind confers no replacement action. There is no optimistic
send-and-fallback or unbilled fallback after activation. Record a prospective
cohort start, drain/withdraw old public routes before claiming complete coverage,
and retain capable settlement until all new-profile backlog is accepted. No
retrospective billing of the unmeasured interval is authorized.

Independent fixtures are `account/usage/public-ingress.vec`, generated solely
from Python specification producers. They cover canonical reports/answers,
complete signed bindings and refreshes, malformed forms, historical joins,
immutable source/payer reuse and capability catalogues. Run
`scripts/check_public_ingress_old_peer.sh` to compile the rejection probe against
unchanged main 053476c; the optional argument selects another historical revision.
All pre-existing fixtures must remain byte-identical.
