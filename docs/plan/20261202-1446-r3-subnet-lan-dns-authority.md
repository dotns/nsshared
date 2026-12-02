# 20261202-1446-r3-subnet-lan-dns-authority Define recipient-scoped R3 Subnet LAN DNS authority

- **status**: implementing
- **createdAt**: 2026-12-02 14:46 UTC
- **approvedAt**: 2026-12-02 14:54 UTC
- **relatedTask**: 20261202-1446-r3-subnet-lan-dns-authority

## Context

NS enters the R3 signed publication session before starting the legacy
machine-event loop. NSD publishes the legacy subnet_lan_dns_config.v1 only
through that loop. The existing R3 ConsumerSubnetPublicationV2 supplies
routes and provider class. It carries neither Subnet DNS suffixes nor
directed DNS authorization. PublicationContent::canonical requires an exact
family and kind registration for its actual channel on shared main
70271707c551ee57d760e4a0c80f9c10b82ff964.

The native Debian bilateral fixture had both Subnets bound and ready,
exact policies and a healthy WSS path. Direct UDP DNS and signed mapped
TCP reached the independent LAN listener. The consumer's literal and
semantic names returned SERVFAIL and only the direct control reached the
LAN DNS listener. NS task 20261117-1305-r3-subnet-provider-dataplane
records witness 24dfd154b03b8eaf66ebdcd4ef09179108a8b3b34395f432f47e78d6932a7aaa.

## Proposal

Register a distinct versioned complete publication in the existing signed
Subnet authority. Use the exact authenticated issuer, Network, source scope,
recipient, validity window and ordered publication version. Advertise support
through opt-in capability negotiation. Deployment declarations identify
support and provide no access grant. Preserve the current Subnet route
encoding and independent legacy lifecycle.

Each literal namespace entry references the full admitted route identity
and exact mapped prefix. Each forwarded DNS entry adds the directed
source and target route identities, publisher and binding generations,
and the corresponding current policy evidence. Both publishers and exact
direction must be validated before forwarding. The target publisher retains
its selected local DNS endpoint and private upstream zone.

Use the intersection of verified DNS authority and the current usable
signed route or directed DNS grant. Either arrival order may converge.
Withdraw the namespace and invalidate its cache when either authority
withdraws, expires or loses its matching generation. An authenticated
complete empty value withdraws only its own scope. Preserve existing
resolver behavior for other sources.

## Risks

Cross-Network or same-CIDR route substitution can direct a query to the
wrong LAN. Caching can outlive a policy or publisher binding. Keep the
full scope, resource identity and generation in the admission and cache
keys. Bound the canonical payload and verify per-kind replacement and
legacy coexistence.

## Scope

The shared owner selects the registry, canonical representation and
vectors. NSD projects recipient-specific DNS policy and signs its versioned
replacement. NS joins accepted authority with the installed route and
provider custody, expires cached results and preserves failure diagnostics.

Verify compatible negotiation and malformed or wrong-recipient input,
both arrival orders, literal AAAA and real forwarded LAN answers, stale
versions, out-of-range answers, same-CIDR peer separation, ACL revocation,
expiry, source and provider replacement, and namespace cleanup. Repeat
the source-pinned bilateral live test with the resulting producer and
consumer. Record exact Node and Subnet DNS outcomes separately.

## Annotations

The maintainer requested prompt R3 DNS remediation on 2026-12-02.
Shared production changes remain under repository owner custody.

### Selected wire format

Use family 4, kind `subnet-lan-dns`, on the signed Snapshot channel with
capability `subnet_lan_dns_r3_v1`. The complete canonical CBOR payload is
`[1, nsd_id, network_id, recipient, routes_version, literals, directed]`.
Identifiers use the existing Subnet payload fixed-width types. The recipient
and Network must equal the authenticated outer envelope. The outer version
orders replacements. An accepted empty pair of arrays retires this scope.
Partial or invalid Snapshots never create authority.

A route reference is `[service_ref, publisher, binding_generation, route_digest]`,
where `service_ref` uses the existing canonical encoding, `publisher` is the
exact derived Network identity, and `route_digest` is SHA-256 of the unchanged
canonical SubnetRoute item. A literal entry is
`[target, canonical_suffix, short_suffix_or_null]`. A directed entry is
`[source, target, node_acl_version, subnet_policy_generation, pair_generation]`.
Versions and generations are nonzero. DNS suffixes are canonical lowercase
DNS names. Arrays are bounded by existing Subnet publication limits, strictly
sorted by canonical identity and suffix or ordered pair, and reject duplicates.
The literal name joins only its current installed mapped route. A directed
entry applies to the corresponding source or target publisher role, authenticates
the peer by the signed identity and matches current policy and binding generations.

NSD signs and publishes. NS Core accepts, joins and retires DNS authority.
Each side checks local publisher custody and the exact admitted counterpart
route applicable to its role. A publisher-owned reference is verified against
its signed provider mapping and binding, not treated as a local consumer route.

The current managed UDP client uses a legacy Node IPv4 address in its
request fingerprint. R3 must select the endpoint from the authenticated
Network peer and bind the request and reply to the ordered route references
and the pair generation. A remote legacy address cannot supply R3 peer
identity. Existing WireGuard and relay carriers carry this exchange. NSGW has
no deployment delta for this path. The repository owners retain production
implementation custody. The maintainer delegated the format decision to the
acceptance agent.
