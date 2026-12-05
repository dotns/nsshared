# Account control layer

The account control layer is the set of pure contracts a Node and its NSD use to
discover each other, exchange signed confidential requests and responses, enroll
and authenticate a Node, report observations, issue Node route commands, report
Node L3 application, and carry M6 service control. The contracts define exact
bytes, bounds, signature domains, correlation and comparison predicates. They add
no transport execution, session runtime, credential custody, key acquisition,
pin-store or other I/O, and no signing keys: clocks, replay observations,
authentication results and accepted state are supplied by the caller.

Membership realm text throughout this document is the exact canonical
26-character spelling of [canonical RealmId](../realm-id.md); binary realm
positions are its exact 16 bytes.

Contracts covered:

- Bootstrap discovery (`BootstrapDiscovery`, `ConfidentialCarrier`, `EnvelopePins`).
- Signed confidential carrier (`BootstrapEnvelope`, `EnvelopeExpectation`) and
  its boundaries (`ControlBoundary`, `validate_control_input`).
- Operation names and endpoint paths (`nsshared_control::account::control::*`
  constants).
- Registration, authentication and information exchanges, including source
  authority in responses and explicit authentication source selection.
- Machine tokens and key sets (`MachineClaims`, `RsaJwk`, `JwkSet`).
- Control reports: heartbeat, gateway observations, service and Exit floors,
  usage and material status.
- Signed account requests and signed URL request inputs (`SignedAccountRequest`,
  `SignedUrlScope`).
- Node route commands and immutable receipts (`RouteCommand`, `RouteReceipt`,
  `RouteResponse`).
- Node L3 applied status (`node.l3.status`).
- M6 service control carrier (`service.control.v1`).

The publication subscription, publication stream framing and independent
publication snapshot poll are specified in [publication](publication.md); source
authority (`SourceBinding`, `SignedSourceBinding`) and source-bound publications
are also specified there. Local Node naming and the retirement of legacy
registration naming values are specified in [Node](node.md#local-node-naming).

## Bootstrap discovery

Bootstrap discovery is the payload contract of family 11 `v1-replacement`; it
changes neither the family registry nor its bytes. Enrollment remains a distinct
membership binding publication (see [Node](node.md#enrollment)). The caller obtains
discovery through HTTPS WebPKI, supplies the authenticated HTTPS origin, clock
and replay observations, and performs transport execution. No legacy key field,
JSON fallback, discovery age denial or plaintext is defined.

The client requests `GET DISCOVERY_PATH` (`/api/v1/info`) with exactly
`Accept: application/cbor`, using `DISCOVERY_MEDIA_TYPE`. This selector chooses
the canonical family-11 `BootstrapDiscovery` CBOR tuple. The response carries
`Content-Type: application/cbor` (the same `DISCOVERY_MEDIA_TYPE`) and
`Vary: Accept` to keep cached representations separate. An absent Accept, a
wildcard-only Accept or any other request gets the producer's other
representation, which is outside this contract. The client decodes only the
CBOR tuple and has no fallback to that other representation.

Discovery CBOR is `[1, 1, https_origin, [1], endpoints, noise_key_or_null,
quic_spki_pins, envelope_pins]`: schema, trust version, authenticated discovery
origin, supported envelope versions, ordered endpoints and trust material.

- An endpoint is `[kind, origin]`, with kinds 0 HTTPS, 1 Noise, 2 QUIC only.
- Origins are exact ASCII `scheme://host[:port]/`, without userinfo, path beyond
  `/`, query or fragment.
- Hosts are lowercase DNS labels (1..63 alphanumeric or interior hyphen, total at
  most 253 bytes, no terminal dot), canonical dotted IPv4, or bracketed canonical
  compressed hexadecimal IPv6. DNS hosts whose final label is an IPv4 number are
  refused unless already canonical dotted IPv4.
- HTTPS omits default port 443; Noise and QUIC require an explicit nonzero
  decimal u16 port without leading zeroes.
- Unicode hosts must already be canonical ASCII IDNA labels. DNS hosts must pass
  UTS #46 ToASCII with URL forbidden-domain-code-point checking, and its ASCII
  result must equal the supplied hostname exactly. Malformed Punycode, forbidden
  decoded characters and noncanonical A-labels fail; validation never rewrites a
  hostname. The same predicate applies to the HTTPS source and every endpoint
  kind.
- Discovery itself requires HTTPS.
- Endpoints are nonempty and duplicate-free and retain advertised preference
  order; validation never sorts, normalizes or attempts a fallback. A caller
  selects the first supported endpoint in this validated order
  (`BootstrapDiscovery::first_supported`); all three kinds are confidential.
- Noise needs the optional raw 32-byte static X25519 key; QUIC needs nonempty
  SPKI pins.
- Pins are canonical unpadded base64url SHA-256 values (43 ASCII bytes),
  duplicate-free in advertised order. QUIC pins hash the full DER
  SubjectPublicKeyInfo. Envelope pins are RFC 7638 Ed25519 JWK thumbprints:
  SHA-256 of exact UTF-8 `{"crv":"Ed25519","kty":"OKP","x":"<base64url public key>"}`.
- Envelope pins are nonempty. Local pins are validated identically; when
  configured, the effective set is their intersection with discovered pins, in
  discovery order (`EnvelopePins::intersect`,
  `BootstrapDiscovery::effective_envelope_pins`). An empty intersection is
  refused. Legacy fields cannot supply missing trust.

Envelope signer pins are a trust purpose separate from machine token key pins
and are never used as token key pins.

The consumer transport parameters are Noise `Noise_IK_25519_ChaChaPoly_BLAKE2s`
with a two-byte frame length prefix, and the `nsd-http1` ALPN for QUIC; transport
execution is consumer-owned.

## Signed confidential carrier

### Envelope and signature domains

The authenticated carrier is `[content_bytes, signature_64_bytes]`. Content CBOR
is `[1, direction, signer_I, recipient_I_or_null, kind, unix_seconds, nonce_16,
payload_bytes]`; direction 0 is request and 1 is response. The signature is
Ed25519 over `ns.account.call.request.v1\0 || content_bytes` or
`ns.account.call.response.v1\0 || content_bytes`, where `\0` is one zero byte
(`domains::ACCOUNT_REQUEST_DOMAIN`, `domains::ACCOUNT_RESPONSE_DOMAIN`). These
domains are specific to this carrier.

- The signer is the issuer, validated as an identity key and against
  caller-established effective pins in both directions; request verification uses
  pins for its authorized request issuers.
- Every signature is verified; absence of a pin never bypasses verification.
- Verification (`BootstrapEnvelope::verify` with an `EnvelopeExpectation`)
  requires the expected direction and exact nonempty kind (operation); an optional
  recipient must equal the caller's expected identity. A response without a
  recipient is permitted for bootstrap, but is still pinned and signed.
- `BootstrapEnvelope::verify_with_witness` applies the same checks and returns
  a `VerifiedEnvelope` borrowing the exact authenticated carrier.
  `VerifiedEnvelope::check_freshness` applies the clock window to a fresh
  time sample after routing. The caller retains replay and authorization duties.
- The payload is opaque. M6 `Message::encode` bytes remain unchanged inside it;
  no M6 message or raw M6 envelope is duplicated.
- `BootstrapEnvelope::signing_input()` is the sole public pure
  domain-plus-canonical-content encoder, for both request and response; signing
  and private keys stay outside the contract.

### Boundaries

Limits count encoded bytes, including CBOR overhead.

| Boundary | Maximum | Meaning |
| --- | ---: | --- |
| Discovery (`MAX_BOOTSTRAP_BYTES`) | 262,144 bytes | Complete discovery document |
| Call body (`MAX_CONTROL_BODY`) | 8,388,608 bytes | Complete unary response body / signed carrier |
| Headers (`MAX_CONTROL_HEADERS`) | 16,384 bytes | Complete HTTP response headers |
| Encoded subscription (`MAX_ENCODED_SUBSCRIPTION`) | 16,384 bytes | Subscription envelope before hex/base64 decoding |
| Noise payload (`MAX_CONTROL_NOISE_PAYLOAD`) | 65,519 bytes | Plaintext excluding authentication tag |
| Noise frame (`MAX_CONTROL_NOISE_FRAME`) | 65,535 bytes | Ciphertext including 16-byte authentication tag, excluding two-byte length prefix |
| Clock skew (`CONTROL_CLOCK_SKEW_SECONDS`) | 60 seconds | Absolute difference between signed timestamp and supplied time, inclusive |
| Replay retention (`CONTROL_REPLAY_WINDOW_SECONDS`) | 120 seconds | Previously accepted issuer/direction/nonce retained for this inclusive window |

`validate_control_input` checks the exact supplied boundary bytes before decoding
or handing them to a transport. Discovery and carrier decoders also enforce their
own total limits and nested declared lengths before allocation. Kind length is
1..256 UTF-8 bytes. Endpoint and pin counts are limited by the discovery byte
bound, not by a separate small rotation limit. Typed errors (`BootstrapError`)
distinguish version, origin, endpoint kind, duplicate endpoints, missing
Noise/QUIC trust, invalid pins, empty pins/intersection, signer, recipient, kind,
direction, skew, replay, signature, bounds and canonical encoding errors. Unknown
fields, nonminimal CBOR and trailing data fail. Constructed values obey the same
checks as decoded values.

### Clock and replay

Replay state is external: the caller supplies the previous acceptance time for
this exact `(signer_I, direction, nonce)` after authentication. A previous
observation at most 120 seconds old (or in the future) refuses replay. The caller
must retain observations through that window and atomically record success;
`None` asserts no retained observation. This contract neither stores nonces nor
claims state-free replay prevention. Timestamp skew remains 60 seconds even when a
nonce observation has aged beyond replay retention. There is no JSON path.

## Operations and endpoint paths

Operation names and endpoint paths are defined once, as constants at
`nsshared_control::account::control`. All signed operations use the confidential
control endpoint. Discovery uses the WebPKI information endpoint and machine
signing keys use the key-set endpoint. No JSON fallback or plaintext carrier is
supported. Unknown operations are refused.

| Constant | Value | Specified in |
| --- | --- | --- |
| `CONTROL_ENVELOPE_PATH` | `/api/v1/control` | this document |
| `DISCOVERY_PATH` | `/api/v1/info` | this document |
| `DISCOVERY_MEDIA_TYPE` | `application/cbor` | this document |
| `JWKS_PATH` | `/.well-known/jwks.json` | this document |
| `MACHINE_REGISTER` | `machine.register` | this document |
| `MACHINE_REGISTRATION_RECEIPT_V2` | `machine.registration_receipt.v2` | [Shared registration receipt exchange](#shared-registration-receipt-exchange) |
| `MACHINE_AUTH` | `machine.auth` | this document |
| `MACHINE_AUTH_PURPOSE` | `control` | this document |
| `INFO_GET` | `info.get` | this document |
| `MACHINE_HEARTBEAT` | `machine.heartbeat` | this document |
| `GATEWAY_REPORT` | `gateway.report` | this document |
| `GATEWAY_SERVICES_REPORT` | `gateway.services_report` | this document |
| `GATEWAY_USAGE_REPORT` | `gateway.usage_report` | this document |
| `GATEWAY_MATERIAL_STATUS` | `gateway.material_status` | this document |
| `NODE_ROUTE_SELECT` | `node.route.select` | this document |
| `NODE_ROUTE_CLEAR` | `node.route.clear` | this document |
| `NODE_ROUTE_CLEAR_EXCEPT` | `node.route.clear-except.v1` | this document |
| `NODE_L3_STATUS` | `node.l3.status` | this document |
| `SERVICE_CONTROL` | `service.control.v1` | this document |
| `CONFIG_STREAM`, `CONFIG_STREAM_PATH` | `config.stream`, `/api/v1/config/stream` | [publication](publication.md#subscription-requests-and-stream-delivery) |
| `CONFIG_SNAPSHOT`, `CONFIG_SNAPSHOT_PATH` | `config.snapshot`, alias of `/api/v1/control` | [publication](publication.md#snapshot-poll-requests) |
| `CONFIG_SNAPSHOT_REFRESH`, `CONFIG_SNAPSHOT_REFRESH_EVENT` | `config.snapshot.refresh` signed hint in SSE event `config-snapshot-refresh.v1` | [publication](publication.md#snapshot-refresh-hints) |
| `EDGE_AUTH_CONFIG_GET` | `edge.auth.config.get` | [edge](edge.md#confidential-authentication-configuration-exchange) |
| `EDGE_MATERIAL_GET` | `edge.material.get` | [edge](edge.md#confidential-certificate-and-client-ca-material-exchange) |
| `NODE_SUBNET_REPORT` | `node.subnet.report` | [subnet](subnet.md#provider-subnet-route-reports) |

Requests and answers are payload bytes of `BootstrapEnvelope`. A caller uses a
confidential authenticated `BootstrapDiscovery` carrier and verifies the envelope
with `EnvelopeExpectation` before interpreting payloads. Nonces, skew, replay
observations and signing domains are exactly those of the signed carrier above.

The exchanges reuse the enrollment binding, lifecycle and capabilities of
[Node](node.md) and the bootstrap carriers and signing input above; they define no
publication kind and change no family registry bytes.

## Registration and authentication exchanges

### Common tuple rules

All exchange tuples use shortest definite CBOR, schema 1, no trailing bytes, and
the account size limit. Nested contracts are exact canonical byte strings.
Membership realm text is the canonical RealmId spelling. Other text fields are
nonempty control-free UTF-8 of at most 256 bytes. Capabilities reuse Enrollment's
sorted unique bounded identifier set. No normalization occurs.

Membership scope (`MembershipScope`) is `[nsd_id_16, network_id_16]`.

### Registration

Registration (`machine.register`) requests must be signed by the presented
enrollment binding's I. Answers must be signed by the trusted authority, response
directed, with the matching operation and recipient.

`RegistrationRequest` is `[1, scope, enrollment_bytes, profile, credential_bytes,
lifecycle_bytes_or_null]`.

- Credential is opaque, nonempty and at most 16 KiB; it is interpreted only by the
  provisioned authority. Provisioning selects the credential; no auth-key or OAuth
  inference or fallback occurs.
- Lifecycle is absent for initial enrollment and otherwise reuses `Lifecycle`
  (see [Node](node.md#registration-only-placeholders)). Its last two mandatory 16-byte slots are
  registration-only placeholders: the requesting Node supplies sixteen zero bytes
  in each, including without grants or a reporter. Receivers decode them
  structurally and ignore their values, including nonzero values; nonzero values
  are structural receiver coverage, not a registration producer form. No response
  or token acquisition produces them. They are neither authority nor transition
  inputs or custody.

`RegistrationAcceptance` is `[1, scope, enrollment_bytes, profile, decision,
source_binding_bytes]`.

- Decision is 0 initial, 1 equal, 2 identity replacement, 3 record rotation.
- `source_binding_bytes` is the canonical byte string of `SignedSourceBinding`
  (see [Source authority in responses](#source-authority-in-responses)).
- Matching compares scope, the entire binding (I/K/version/generation), exact
  capabilities and profile, then recomputes `decide_enrollment` against the prior
  committed binding, supplied lifecycle and explicit rebind authorization. A typed
  mismatch never commits a new binding; a receipt or token is insufficient.

The pure registration acceptance comparison (`compare_registration_acceptance`)
takes the response envelope and its `EnvelopeExpectation` as well as the staged
request and prior binding. It verifies all envelope expectations and exact
payload equality before deciding enrollment. Request validation likewise verifies
the request envelope and checks its signer against the presented I. Pure helpers
never store authority.

Authority obligations for a differing registration binding:

- NSD compares provisioned membership authority and authenticated presented I
  with the accepted membership binding. `Lifecycle.before` must equal that
  complete accepted binding and `Lifecycle.after` must equal the presented
  enrollment binding.
- IdentityReplacement increases membership version and changes both I and K,
  allowing generation to restart under the new I.
- RecordRotation keeps I and membership version, changes K and increases
  generation, with an explicit producer-profile `RebindAuthorization`.
- Initial enrollment has no lifecycle, Equal compares the complete binding, and
  rollback, authentication and scope refusals apply. Zero placeholders grant no
  rebind authorization; ordinary self-initiated stable-I rebind is disabled.
- Provisioned enrollment is distinct from signature ownership: approval
  credentials authorize ordinary Node membership, while the request signer proves
  I ownership. Registered metadata refresh cannot silently change a peer key; a
  new binding acceptance uses the explicit lifecycle contract. The authority must
  check provisioned membership and credential before returning acceptance; no
  shared helper substitutes for that external authority lookup.
- Registration identity is the ordinary Node binding. There is no platform
  gateway registration, assigned tunnel address or server peer stub. Neither
  assigned gateway addresses nor server peer keys create a second Node identity;
  machine identity derives from I. Hostname, OS, software and system telemetry
  are not registration authority. Domain names belong to the public-edge
  publication ([edge](edge.md)).

Consumer obligations: the Node consumer compares its retained binding for the
exact membership and signing authority. Authenticated acceptance must match the
staged membership, complete binding, profile, capabilities and locally computed
`EnrollmentDecision`, with response correlation, recipient and nodes-source
checks. Rejection or mismatch preserves committed identity. Accepted history and
selected-acceptance custody remain authoritative; placeholders are not persisted,
compared with grant or usage tokens, or stored as lifecycle/retirement state.

Grant and reporter token production and custody follow the lifecycle contracts in
[Node](node.md#identity-lifecycle). Identity replacement fences old resources and never transfers
grants; NSD produces fresh incarnations for new grants and publishes K-only
binding changes through Node L3. A K rotation alone does not change
identity-keyed grants. The reporter owns its durable reporter token; pending usage
keeps original attribution and settlement custody. Neither registration
transition assigns or retires those tokens.

`RegistrationAcceptance`, `AuthenticationResponse` and `InformationResponse`
carry no legacy Node naming values; see [Node](node.md#local-node-naming) for local Node naming.

### Authentication

`AuthenticationRequest` (`machine.auth`) is exactly `[1, membership_scope,
NodeBinding, "control", [served_realm, publication_scope], registration_condition]`.

- The purpose is `control` (`MACHINE_AUTH_PURPOSE`). No WebSocket leg, companion
  token or gateway role is carried, and there is no second authentication path.
- The signer must equal the binding I.
- The source selector `[served_realm, publication_scope]`
  (`AuthenticationSourceScope`) is required, with no default and no fallback to a
  selector-free shape. Realm text is canonical RealmId; scope uses the nonempty,
  control-free UTF-8 encoding bounded to 256 bytes.
- `registration_condition` is either `[node_id, credential_incarnation,
  activation_generation]`, each a nonzero 16-byte server identifier, or explicit
  CBOR null. The immutable server Node record identifier is distinct from the
  identity-derived Node ID. Account-owned clients, including the rootless Account
  Gateway, must supply all three facts captured from their verified original
  enrollment receipt; an independently established
  gateway without an Account may send null. The server decides this from stored
  ownership and kind, never from an untrusted client role or a missing field.
- The server compares the condition atomically with current Account standing,
  the exact shared binding (including I/K), and source selection before issuing
  any token or source. An earlier receipt lookup or a second check after signing
  is insufficient. A stale condition must not fall back to unconditional auth.
- Account activation, credential incarnation, Node binding generation and source
  generation are independent. Same-I/K Account A to B to A requires a fresh
  receipt condition; a legitimate source refresh within the same registration
  may return a newer source without changing this condition.
- The six-element request preserves the established bytes at
  `9969abd8507ea3de057b0b870492755908206e89`, introduced by
  `3b5c4878e71b4b77d21cf86c442272a088e0ba65`. It is incompatible in both
  directions with five-element clients at
  `cc8d22b8be4d284ccfd7c9cd64216b743b8e58a8`: this decoder rejects their
  requests, and their decoder rejects six-element requests. Null must be explicit;
  no dual-arity decoder, implicit null, downgrade or alternate authority path is
  provided. Producers, consumers and copied vectors adopt compatible immutable
  revisions together.
- Decoding null establishes no server-side authority. Historical Account-Gateway
  omission exceptions are not broadened and do not provide old-registration
  fencing. Never synthesize a condition from the current server row, substitute
  a current receipt for the captured operation, or infer historical acceptance
  from current observations.


- `registration_condition` is either `[node_id, credential_incarnation,
  activation_generation]`, each a nonzero 16-byte server identifier, or explicit
  CBOR null. The immutable server Node record identifier is distinct from the
  identity-derived Node ID. Account-owned Connectors must supply all three facts
  from their authenticated enrollment receipt; an independently established
  gateway without an Account may send null. The server decides this from stored
  ownership and kind, never from an untrusted client role or a missing field.
- The server compares the condition atomically with current Account standing,
  the exact shared binding (including I/K), and source selection before issuing
  any token or source. An earlier receipt lookup or a second check after signing
  is insufficient. A stale condition must not fall back to unconditional auth.
- Account activation, credential incarnation, Node binding generation and source
  generation are independent. Same-I/K Account A to B to A requires a fresh
  receipt condition; a legitimate source refresh within the same registration
  may return a newer source without changing this condition.
- The six-field request was an incompatible change to the pre-v0.8.0 candidate contract.
  Old five-field requests are rejected, including for gateways; null must be
  explicitly encoded. Producers, consumers and copied vectors adopt together.
  Decoding a null condition does not establish gateway authority.

`AuthenticationResponse` is `[1, compact_token, source_binding_bytes]`. The token
is opaque bounded ASCII; decoding is not signature verification, trust or
acceptance. Authentication never grants registration acceptance. Authentication
request signature and subject matching, key qualification and external RSA
verification are mandatory even when a consumer explicitly permits unbound
machine claims.

Machine-control token minting binds the registered machine key, actual membership
and current authority.

### Source authority in responses

Every successful registration decision, including Equal, and every successful
authentication carries the canonical byte string of `SignedSourceBinding`
([publication](publication.md#source-binding)). A standalone source acceptance payload does not
exist, and response arities without the binding are refused. Refusals keep their
encodings. These are the sole payloads of successful `machine.register` and
`machine.auth` responses on the confidential carrier.

The response must verify the expected enrolled NSD pin, response direction,
explicit recipient, exact operation, freshness and replay rules, and the
enclosing nonce must equal the caller's pending request id; no payload request-id
field is carried. The consumer verifies the nested binding signature against the
independently enrolled NSD and compares its recipient, realm/scope, assigned
profile and full source Node with independent expectations, as specified in
[publication](publication.md#source-authority-in-registration-and-authentication-responses). Registration also retains all staged scope,
enrollment, capability, profile and lifecycle comparisons with retained history.
Authentication uses the selected accepted Node binding and retains consumer token
signature, claims and custody checks. Only a fully validated response supplies
source authority; contribution and counters come from the NSD binding, never the
token. Decoding alone never establishes authority.

### Explicit authentication source selection

- Registration, including pending gateway enrollment and Equal, returns nodes
  authority in the accepted registration Network. Recipient and `source_node`
  equal the enrolled identity. The contribution field is the NSD-allocated Node
  source record in this scope; it grants no gateway contribution, service resource
  or M6 admission.
- Nodes authentication selects the enrollment Network; egress authentication
  selects an independently accepted contribution Network, including home.
- Consumers retain the exact pending realm/scope and nonce, compare returned
  authority against that pair and independently accepted NSD, recipient, profile
  and source Node facts, and verify both signatures and the normal token.
- Unknown or unauthorized selectors are refused, never replaced with another
  binding. Each accepted scope is retained independently.

## Information exchange

`InformationRequest` (`info.get`) is `[1]`.

`InformationResponse` is `[1, discovery_bytes, instance_realm_hint, provider,
version, auth_methods, capabilities]`.

- Auth methods are sorted unique values from `auth_key`, `device_flow`, `oauth2`.
- Capabilities use the enrollment capability rules. Feature understanding maps to
  declared capability identifiers without creating grants. An NSD serving the
  shared receipt route includes `machine.registration_receipt.v2` in this
  list. An NSD that sends a Snapshot refresh on every change includes
  `snapshot_refresh_on_change_v1`
  ([publication](publication.md#snapshot-refresh-hints)).
- The instance realm hint is instance-level display metadata, not tenant
  authority. Provider and version are informational metadata.
- `discovery_bytes` retains the exact ordered endpoints and separate envelope and
  transport pins; signed information reuses the same discovery trust as
  authenticated HTTPS discovery.
- Update-distribution metadata, optional attestation and deployment display type
  are not enrollment authority and are not carried.

### Service capability discovery

`service_authority_not_current.v1` (`SERVICE_AUTHORITY_NOT_CURRENT_CAPABILITY`)
in the signed `info.get` capability list means that the M6 Service authority
that would decide this client's bind and leases is temporarily not current.
That authority may be local or reached by forwarding.

A producer implementing the signal MUST use the bind route's authority
selection and currentness rules. It MUST choose the signal and the two
positive advertisements from one authority observation for each reply.

- **No current serving authority.** The producer MUST include the signal and
  MUST withhold both `service_lease_long.v1` and `service_runtime_bind.v2`.
  This covers an acquisition gap after the preceding authority lease expires.
- **Current serving authority.** The producer MUST omit the signal. It MAY
  advertise the features subject to their existing wire-support requirements.
  A standby that can forward to a current authority MUST omit the signal even
  if it withholds both features, for example when the destination uses a
  legacy decoder or the standby cannot verify its feature support. That reply
  is definitive.
- **Currentness undetermined.** If route resolution or the authority lookup
  fails to establish currentness, the producer MUST use the existing discovery
  failure path instead of issuing a successful signed capability decision.
  A missing forwarding origin can prevent route resolution. Its absence alone
  does not establish a gap.

Currentness follows the route's authority lease and fencing rules. A
selected forwarding authority whose lease still meets those rules remains
current for discovery if a forwarding attempt fails, including when a
crashed owner has an unexpired lease. Such failures follow the normal
transport and bind retry rules.

Encoders and decoders MUST reject the signal alongside either positive
advertisement. The signal can coexist with other discovery metadata,
including private Service protocol support. It is a presence-only token
in the existing sorted capability list. Consumers that do not recognize
it ignore it. A verified response without it is definitive for that
discovery decision, including a reply from a producer that predates the
signal.

## Machine tokens and key sets

### Machine claims

Machine JWTs are compact RS256. Public `MachineClaims` JSON has `iss` (default
empty), required `sub`, `realm`, `iat`, `exp`, `jti`, optional `aud` (string or
string array, `TokenAudience`), and `mid_kty` and `mid_pub` (default empty). Role,
gateway-id and gateway peer-key claims are inert unknown JSON members; they create
no authority. Subject is the exact registered machine identifier; ordinary Node
consumers supply their accepted identity-derived identifier. No string-to-binary
payer conversion occurs. Admin claims and `PolicySubject` reuse the types in
[realm](realm.md#admin-token-claims-and-jwt-subject-bindings); machine claims do not duplicate admin scopes.

Gateway predicate (`MachineClaims::validate_gateway`):

- The JWT header algorithm must be RS256 before a verification key is selected
  (`MachineTokenHeader::select_key`). External RS256 signature and qualified-key
  verification precede the claim comparison.
- `sub` is always compared exactly.
- Unless explicitly allowed by consumer policy, `mid_kty` must equal `ed25519`
  and `mid_pub` the lowercase hex of the accepted I.
- Expiry is refused only when the supplied now > `exp` + 30
  (`MACHINE_EXPIRY_LEEWAY_SECONDS`); arithmetic uses i128.
- Refresh is needed for a missing expiry or `exp` - now <= 300 seconds
  (`MACHINE_REFRESH_WINDOW_SECONDS`, `machine_refresh_needed`).
- Failed authentication or refresh preserves the previously verified bearer in
  consumer custody.
- The gateway predicate does not compare `aud`: absent, unrelated single and
  array values have the same outcome.

The distinct NSD machine-audience predicate (`MachineClaims::validate_nsd_audience`)
requires the single string `nsd-machine-control` (`MACHINE_AUDIENCE`); it rejects
array-shaped `aud` even when an element matches. Wrong-audience vectors are
labelled `nsd-audience`; they are not gateway refusals. NSD's machine `aud` is
string-shaped and its separate RS256 verifier requires the machine audience. NSD's
JWT library expiry leeway is separately 60 seconds; the gateway's 30-second
predicate must not be replaced by it. The contract exposes only the NSD audience
comparison, not an imitation of NSD's complete verifier or external OIDC.

### Key sets

`RsaJwk` JSON has `kty`, optional `kid`/`alg`/`use`, and `n`/`e`; `JwkSet` has
`keys` in source order.

- Unsupported object descriptions are discarded in source order; scalar members,
  duplicate key lists and malformed or trailing JSON are refused.
- Usable keys require RSA, RS256, nonempty `kid`/`n`/`e`, `use` absent or `sig`,
  and strict base64url `n`/`e`. No leading-zero predicate applies to component
  bytes; cryptographic RSA verification is external. Explicit non-`sig` use
  (including `enc`) is refused without learning pins.
- RFC 7638 thumbprints (`RsaJwk::thumbprint`) hash exact JSON
  `{"e":"E","kty":"RSA","n":"N"}`.
- The pure qualifier (`qualify_key_set`) discards unsupported members, filters by
  effective pins and refuses when there are no usable or no trusted keys.
- Selection (`QualifiedKeySet::select`): duplicate `kid` selection retains the
  first source-order match. A missing `kid` selects exactly one qualified key; no
  keys refuses a missing `kid` and multiple keys refuse as ambiguous. An unknown
  `kid` is a typed miss; the consumer performs at most one paced refresh, then
  repeats selection.

Pin ownership (`KeySetOwner`) is the exact realm plus key-set address after
trimming outer whitespace and trailing slashes.

- Static pins bypass persisted first-use pins and stored ownership.
- Without static pins, matching-owner stored pins (`StoredKeyPins`,
  `qualify_owned_key_set`) are authoritative; absent stored pins learn all usable
  fetched keys once.
- Existing pins never append advertised rotations. Rotation may add or remove
  keys only inside the effective pin set; substitution without a matching pin is
  refused.
- Qualified keys and newly learned pins are returned as values; consumers durably
  persist first-use pins before publishing them.

Consumer runtime obligations (not shared timers): a 300-second successful receipt
cache (strictly younger), an 8-second forced-refresh quiet period,
replaced-observation sharing, and a 31-second acquisition deadline. Failed
acquisition preserves the last complete keys and their original receipt,
publishes a diagnostic failure and never extends freshness.

## Control reports

### Carrier

The report operations `machine.heartbeat`, `node.heartbeat`, `machine.disconnect`, `gateway.report`,
`gateway.services_report`, `gateway.usage_report` and `gateway.material_status`
(`ControlReportOperation`) use the confidential `BootstrapDiscovery` carrier,
`BootstrapEnvelope` request/response domains and `CONTROL_ENVELOPE_PATH`. The
report decoder verifies `EnvelopeExpectation` before decoding and checks direction
and operation. Signers and recipients are the accepted Node and the pinned
authority; no payload supplies registration authority. Signing uses
`BootstrapEnvelope::signing_input`. Machine authentication and key-set
verification are those of this document; reports define no separate credential
model. No auth configuration acquisition is defined by the report contract.

### Tuple rules

All report tuples use schema 1, shortest definite CBOR, no trailing bytes and the
1 MiB account ceiling. Every list has at most 256 entries, checked before
allocation. Text is nonempty control-free UTF-8 of at most 256 bytes, except that
policy-label values may be empty. Floor references and policy-label keys are data
text: internal, leading and trailing spaces and Unicode whitespace are preserved
exactly. They are nonempty, at most 256 UTF-8 bytes and control-free; M6
declaration keys keep their 255-byte bound. No trimming, case folding or Unicode
normalization is performed. Capability fields keep enrollment token syntax,
including its stricter byte/count bounds, independently of data text. Sets are
strictly ordered; decoding never sorts or deduplicates them.

### Heartbeat

`HeartbeatRequest` is `[1, request_id_16, uptime_seconds, local_ips,
policy_version_or_null]`.

- Addresses are IP literal strings, in supplied order. An empty list explicitly
  reports no addresses; an absent counter is preserved as absent.
- Uptime is process uptime, not wall time.
- Policy version is the last observed authenticated diagnostic counter, not
  applied policy or authority.

`HeartbeatResponse` is `[1, request_id_16, features]`. Features are ordered unique
tokens, preserved including unknown tokens; they grant no authority.

### Ordinary Node heartbeat and disconnect

`node.heartbeat` (`ControlReportOperation::NodeHeartbeat`) is distinct from the
existing gateway `machine.heartbeat` operation. `NodeHeartbeatRequest` is
`[1, membership_scope, runtime_fence, heartbeat_request_bytes]` when all transport
observations are absent. With any transport observation it is
`[1, membership_scope, runtime_fence, heartbeat_request_bytes, udp_reachable,
pair_transport, gateway_rtt]`. The three extension positions use CBOR null for
omission; an all-null extension is refused because the four-item form is its
unique canonical encoding. Existing four-item vectors remain byte-identical.
A heartbeat that names a stream attestation uses the eight-item form defined in
[Once-per-stream runtime attestation](#once-per-stream-runtime-attestation).
A heartbeat that renews long Service leases uses the nine-item form, and its
receipt the five-item form, defined in
[Lease renewal in the heartbeat](#lease-renewal-in-the-heartbeat).
`NodeHeartbeatResponse` is
`[1, membership_scope, runtime_fence, heartbeat_response_bytes]`.
The nested bytes are the canonical `HeartbeatRequest` and `HeartbeatResponse`
forms defined above, including request ID, uptime, local IPs, policy counter and
inert response features. Node and gateway outer tuples have different arities:
neither decoder accepts the other form. Nested lists retain the 256-item bound,
checked before allocation, and the whole payload retains the 1 MiB ceiling.

The Node-only extension fields are:

| Field | Canonical value | Meaning |
| --- | --- | --- |
| `udp_reachable` | boolean or null | Node transport verdict; null preserves the stored verdict, including a previous false value. |
| `pair_transport` | `[runtime_id_16, revision, unhealthy]` or null | Full unhealthy set for the reporter/runtime. Null leaves it unchanged; a present empty `unhealthy` explicitly clears it. |
| `gateway_rtt` | array of `[gateway_identity_32, tier, samples, timeouts]` or null | Probe measurements; null supplies no observation. An empty array reports no entries and is distinct from omission. |

Each unhealthy entry is `[peer_identity_32, gateway_identity_32]`. Both keys must
be valid full shared `IdentityKey` values, as used by GatewayNode roster entries;
legacy machine IDs and derived NodeIds are refused. Entries are strictly sorted
lexicographically by full peer bytes, then full gateway bytes, with no duplicate
pair. RTT entries are strictly sorted and unique by full gateway bytes. Each
list is bounded to `MAX_NODE_OBSERVATIONS` (256) before allocation. Invalid
fields, including a pair runtime ID different from the enclosing fence, return
`AccountError::Field`; malformed CBOR, invalid byte lengths and oversized decoded
lists return `AccountError::Cbor`. Oversized in-memory lists return
`AccountError::Bounds`. The complete payload remains bounded to 1 MiB.

`revision`, `samples` and `timeouts` are u64, including zero. Consumers compare
pair revisions with stored state for that exact reporter/runtime before replacing
the set; shared decoding does not claim freshness. RTT tier strings are exactly
`lt30`, `lt100`, `ge100`, and `unreachable`; other strings are refused. Identities
come from authenticated peer/gateway publications used by the actual reporters.
The consumer resolves them against authoritative records within the membership
scope. It must not silently drop unresolved identities from a full pair snapshot
or acknowledge that snapshot as consumed. Observations grant no authority.

`NodeHeartbeatResponse.heartbeat.features` advertises the features consumed by
that endpoint, including `gateway_rtt.v1` and `pair_transport_fallback.v1`.
Pair and RTT reporting require both discovery and current endpoint support; pair
reporting also retains the enrolled capability requirement. An empty feature list
withdraws optional reporting. Feature tokens are ordered and unique; unknown
ones remain inert. The response wire form is unchanged.

A successful authenticated, correlated receipt acknowledges only observations
included in that exact retained request. Consumers compare request ID, both
membership IDs and every runtime fence field before marking those observations
delivered. The receipt follows heartbeat persistence and pair-snapshot acceptance,
with RTT passed to its existing best-effort measurement consumer; it does not
prove durable RTT storage. Omitted, unmapped or failed observations remain
undelivered. A liveness-only receipt cannot acknowledge a richer source report.

`machine.disconnect` (`ControlReportOperation::NodeDisconnect`) uses
`NodeDisconnectRequest`:
`[1, membership_scope, runtime_fence, request_id_16]`.
`NodeDisconnectResponse` is `[1, canonical_request_bytes]`, an exact receipt of
the committed disconnect intent. A receipt introduces no new runtime authority.
Both response types provide `validate_for` to compare the retained request's
membership, runtime fence and request identifier. Consumers authenticate the
response carrier and correlate it before accepting the receipt.

`membership_scope` is `[nsd_id_16, network_id_16]` (`MembershipScope`). These are
provisioned identifiers, never signing keys or an internal machine row ID.
`runtime_fence` is `[runtime_id_16, runtime_generation, authority_epoch]`
(`NodeRuntimeFence`), using the same field types as `ServiceControlBinding`.
The runtime ID must be nonzero and both u64 counters must be positive. The
Node supplies scope from its accepted registration and source custody, and
supplies the fence from its accepted service runtime. The Node creates a pending
request ID; uptime and IPs are process observations, and the optional policy
counter retains its diagnostic meaning.

`NodeReportContext` is trusted input from the consumer's persisted accepted
state, never copied from the incoming payload. It contains the accepted
`MembershipScope`, the enrolled Node signing identity (`subject`) and the NSD
signing identity (`authority`) for that membership. Its additive
`validate_envelope(operation, envelope, expected)` API authenticates the existing
carrier using `EnvelopeExpectation`, requires a Node heartbeat or disconnect
request, compares signer with subject and explicit recipient with authority,
and compares both provisioned scope identifiers exactly. `NodeReportError`
distinguishes carrier, contract, operation, subject, authority and scope refusals.
The context-free `ControlReportOperation::validate_envelope` refuses the two new
operations with `ExchangeError::Scope`; validation of all existing operations is
unchanged. `validate_payload` only validates canonical shape, for either direction;
it cannot authorize membership or renew a runtime. Responses use the existing
carrier verification followed by exact pending-request correlation.

NSD supplies the trusted context from persisted enrollment and source custody,
and compares the carried runtime ID, generation and authority epoch with its
persisted current runtime before selecting its internal machine row and
committing renewal or disconnect. Shared decoding checks fence shape only:
success does not establish freshness, capability admission, current source
custody or a committed effect. Those checks and transactions remain consumer
responsibilities. No transport, registration acceptance field, or payload
identity key is added. These contracts are part of the public account API from `v0.8.0`.

### Service runtime liveness

The Service runtime lease is 120 seconds for a runtime admitted with
`service_lease_long.v1` and 30 seconds otherwise. This includes the enrolled
gateway's home Service runtime. NSD applies the bound on runtime lease renewal,
including renewal coupled to Service grant issuance. Consumers use the
original request anchor for local deadlines and advance them only on a
validated success. The runtime heartbeat interval is 10 seconds
(`RUNTIME_HEARTBEAT_MS`). The Service authority lease is 30 seconds.

For a successful fenced heartbeat, NSD includes `service_lease_long.v1` in
`NodeHeartbeatResponse.heartbeat.features` exactly when that heartbeat renews
the runtime for 120 seconds. Absence acknowledges a 30-second renewal. Apply
that duration to the original heartbeat anchor after verifying the signed
receipt against the pending request (including request ID, membership, runtime
ID, generation and epoch) and current custody. For renewal of the same current
bind, NSD and the caller each keep the later of their current deadline and
their new deadline. A shorter renewal after withdrawal preserves any later
prior deadline. Only a receipt confirming the 120-second renewal authorizes
that duration for the local runtime deadline.

A caller discards pending heartbeat receipts when it starts a real rebind or
a replacement capability declaration, even if the runtime fence bytes are
identical. It also discards a receipt superseded by a later applied heartbeat.
Only a receipt that passes these checks advances the local deadline. The
heartbeat acknowledgement describes only its own renewal. A receipt of a
heartbeat with a [renewal section](#lease-renewal-in-the-heartbeat) also
renews the Services it names, and only after `receipt_for` accepts it.

A signed Node liveness refusal that fails to decode is a protocol failure.
Existing presence and lease deadlines still apply. See
[Signed Node liveness refusals](#signed-node-liveness-refusals).

See [Authority restart and permit continuity](#authority-restart-and-permit-continuity)
for runtime rebind and publisher liveness across an epoch advance.

### Signed Node liveness refusals

`NodeLivenessRefusal` is a separate version-1 negative receipt. Its exact
canonical CBOR form is:

```text
[1, operation, membership_scope, requested_runtime_fence,
 logical_request_id_16, refusal_code, reason]
```

The array has exactly seven items. `operation` is the text `node.heartbeat`
or `node.posture` (`NodeLivenessOperation::{Heartbeat, Posture}`) and must equal
the signed envelope kind. Arity and the text in position 1 distinguish refusals
from successful heartbeat/posture receipts. Existing success-only
`ControlReportOperation::validate_payload` stays success-only for these response
operations; consumers select the separate refusal decoder for the statuses below.

`membership_scope` retains `[nsd_id_16, network_id_16]`.
`requested_runtime_fence` retains the rejected request's exact
`[runtime_id_16, runtime_generation, authority_epoch]`: nonzero runtime ID and
positive u64 counters. It asserts no fresh custody and reveals no replacement
runtime. `logical_request_id_16` is nonzero: heartbeat's nested
`HeartbeatRequest.request_id` or posture's `NodePostureRequest.request_id`.
The outer nonce is the separate transmission nonce. Integers use shortest
unsigned CBOR encodings; arrays/strings are definite length, with no trailing
bytes. `MAX_NODE_LIVENESS_REFUSAL_BYTES = 256` bounds the payload. Unknown
versions, operations, codes, reasons, wrong arities, malformed IDs, zero fence
fields and noncanonical encodings refuse. No free-form diagnostic text is carried.

Code and reason are exact CBOR text strings. Only these pairs are legal;
every other combination, including a known reason under the wrong code, refuses.

| Code (`NodeLivenessRefusalCode`) | Reason (`NodeLivenessRefusalReason`) | Required HTTP status | Meaning |
| --- | --- | --- | --- |
| `runtime_rebind_required` (`RuntimeRebindRequired`) | `lease_elapsed` (`LeaseElapsed`) | 409 | Presence elapsed; current credential/enrollment and scoped business authority remain valid. |
| `runtime_rebind_required` (`RuntimeRebindRequired`) | `authority_epoch_changed` (`AuthorityEpochChanged`) | 409 | NSD authority epoch changed; current credential/enrollment and scoped business authority remain valid. |
| `runtime_conflict` (`RuntimeConflict`) | `runtime_stopped` (`RuntimeStopped`) | 409 | Explicit runtime stop was committed; no automatic takeover permission. |
| `runtime_conflict` (`RuntimeConflict`) | `runtime_superseded` (`RuntimeSuperseded`) | 409 | Another process superseded this runtime; no automatic takeover permission. |
| `authority_revoked` (`AuthorityRevoked`) | `authority_changed` (`AuthorityChanged`) | 403 | Current credential/enrollment or scoped business authority was genuinely refused. |
| `attestation_required` (`AttestationRequired`) | `stream_not_attested` (`StreamNotAttested`) | 409 | `node.heartbeat` only: the bound stream holds no attestation matching the heartbeat's reference. |
| `attestation_required` (`AttestationRequired`) | `attestation_stale` (`AttestationStale`) | 409 | `node.heartbeat` only: the referenced attestation no longer names the current bind or its last committed declaration. |

The `attestation_required` pairs are legal only with the `node.heartbeat`
operation, and only for a heartbeat that carried a
[stream attestation reference](#once-per-stream-runtime-attestation).
`validate_for_heartbeat` refuses them for a heartbeat without one.

The typed code determines the [lease action](#lease-refusal-actions).
`authority_epoch_changed` also supplies evidence for attributing a correlated
M6 stale refusal to the same epoch advance.
An unavailable authority remains HTTP 503 with no `NodeLivenessRefusal` and no
invented revocation claim. Invalid or untrusted requests retain existing HTTP
security behavior; no unauthenticated receipt is synthesized. A missing or
status-mismatched reply or a signed refusal that fails to decode is a
protocol failure with no verdict and no lease effect. Decode failures include
an unknown code or reason, an illegal code/reason pair, or noncanonical
encoding. Keep the Network owner open and let existing presence and lease
deadlines govern. This allows newer liveness reasons without closing a Network
owner on an older client. Elapsed client time and reason substrings supply no
authority.

NSD authenticates the request against persisted Node membership custody and
classifies refusal under its locked current business/enrollment and runtime
authority. Genuine authority refusal must not become rebind permission merely
because a runtime also lapsed. NSD signs the canonical refusal in the existing
`BootstrapEnvelope`, response direction, explicit Node recipient, same operation
and exact request transmission nonce. Current authority, durable effects and
classification precedence remain NSD responsibilities.

The Node retains the complete pending request and nonce, and uses persisted
`NodeReportContext` and pinned NSD trust. First call
`NodeReportContext::validate_liveness_refusal(envelope, expected, pending_nonce,
http_status)`. This verifies existing signature/pins, response direction,
explicit enrolled Node recipient, exact persisted NSD signer, kind, timestamp,
replay facts, nonce, membership and code/status pair. Then call
`validate_for_heartbeat(pending)` or `validate_for_posture(pending)` to validate
the complete retained request and compare operation, both membership IDs, all
three fence fields and logical request ID. **Both checks must succeed before
acting.** The consumer supplies replay facts for the exact signer/direction/nonce,
atomically records acceptance after complete correlation, and fences obsolete
local ownership before any recovery or lifecycle change. Decoding alone
authenticates nothing, renews no lease and grants no bind.

`authority_revoked` alone does not specify permanent Account sign-out scope:
current credential, enrollment or scoped business authority and the consumer
lifecycle determine that scope. This is not a context-GET/metadata receipt and
changes no metadata renewal or sign-out wire contract. It carries no credential,
bearer, user identity, lease-owner token or replacement runtime ID. M6 error
codes, `service_control.v1`, envelope v1, gateway forms and existing successful
report bytes and fixtures remain unchanged.

Deploy NSD's correct signed 409/403 behavior before relying on new Node recovery.
Older raw carriers treat 409 as transient and cannot decode the new payload;
new clients talking to old NSD retain conservative handling of untyped 403.
No capability negotiation is introduced. Consumers pin the same immutable
release/commit and lockfile once released. This change prepares 0.11.0 without
creating a tag; the API is additive under the 0.x policy, and the minor version
follows the coordinated delivery requirement.

Code is `reports/node_liveness_refusal.rs`, re-exported through
`nsshared_control::account::control`. Independent Python-produced
`account/control/node-liveness-refusal.vec` fixtures cover every legal pair for
both operations, exact bytes/signatures, invalid combinations, zero/malformed
IDs, bounds and canonicality. Rust tests cover complete pending correlation,
success/refusal separation, bad signatures/pins/recipients/kinds/nonces,
stale/replayed carriers and HTTP status mismatches. Runtime classification,
recovery and sign-out behavior require separate consumer tests.

### Gateway observations

The 0.9.0 clean-break [Exit readiness contract](exit-readiness.md) extends the
existing authenticated report exchange. `GatewayReport` is
`[2, request_id_16, software_version_or_null,
source_revision_or_null, connections_or_null, terminate_enabled_or_null,
public_http_port_or_null, internal_http_port_or_null, draining, capabilities,
public_ingress_scopes, certificates, public_host_or_null, exit_installation_or_null]`.

- Ports are 1..65535 and authorize no public route.
- Connections are u32; absent means unknown, distinct from zero.
- The terminate flag records local service intent, never permission.
- Capabilities reuse enrollment's bounded identifier set; scopes use ordered token
  sets. Grants remain separately authenticated.
- Node identity, endpoints and addresses come from the ordinary accepted Node
  identity, signed NodeRecord and family 10 publications; the report carries no
  second gateway identity, assigned-address authority, connector listener,
  datagram relay endpoint or relay capacity.

Schema 3 (0.13.0) appends one build capability observation and is otherwise the
schema-2 form with tag 3: `[3, request_id_16, ..., exit_installation_or_null,
[capability_version, features]]` (15 elements). `capability_version` is a positive
u32; `features` holds at most 32 strictly ascending tokens of at most 64 bytes, each
`<area>.<name>.v<N>` (`area` and `name` lowercase ASCII letters, digits and
underscores starting with a letter, `N` a positive decimal without a leading zero).
`GatewayReport.build_capabilities = None` encodes exactly the schema-2 bytes and
`Some` encodes schema 3; decode accepts only these two forms, so a schema-2 report
with a 15th element, a schema-3 report without the pair and a null pair refuse.
The values are observations of the reporting binary: receivers record and show
them and never change behaviour based on them; machine capabilities stay the only
behaviour-gating tokens. A receiver built before 0.13.0 refuses schema 3, so
senders adopt it only after their receivers accept it.

`GatewayCertificateObservation` is `[id, hostnames, issuer, not_after_seconds,
fingerprint, ack_generation_or_null, last_error_or_null]`. Hostnames are ordered
unique text; generation, when present, is positive. A refusal with a nonempty
error and an absent activation generation may use empty issuer and fingerprint
strings together. Receivers that predate this rule refuse such entries, so
deploy receiver support before sending them. These nonsecret activation
observations do not replace exact material-installation correlation and are never
installation authority. Fingerprints and issuer are opaque observations, not trust
pins.

`GatewayReportResponse` is `[2, request_id_16, accepted_exit_installation_or_null,
exit_challenge_or_null]`. The accepted digest names only the exact pending Exit
observation; an ordinary health receipt is not an installation ACK. The next
challenge supplies no forwarding authority. The gateway mints a unique request id
per observation; authenticated responses are correlated with the exact pending
request (`validate_for`). Old report/response forms refuse. Exact fields,
canonical rules and installation-owner/currentness obligations are normative in
[Exit readiness](exit-readiness.md).

### Fenced shared gateway reports

The shared `gateway.report` operation carries `FencedGatewayReportRequest`:
`[1, scope, fence, canonical_GatewayReport_bytes]`. `scope` is the exact
`MembershipScope` pair `[nsd_id_16, network_id_16]`; `fence` is the existing
`NodeRuntimeFence` tuple `[runtime_id_16, runtime_generation, authority_epoch]`.
The runtime id is nonzero and both counters are positive. Missing fields, null
context, noncanonical encodings (including nested bytes) and invalid observations
are refused with typed `AccountError` values. The embedded `GatewayReport`
uses the extended clean-break form above; its `request_id` is the request correlation. Drain
uses this same operation with `report.draining = true`, without another payload
or identity model.

`FencedGatewayReportResponse` is
`[1, scope, fence, canonical_GatewayReportResponse_bytes]`. It echoes the exact
accepted scope, runtime fence and existing operation receipt. After authenticating
the response envelope's authority signer, recipient, direction and operation,
the gateway calls `validate_for` against its retained pending request; either
membership id, runtime id, generation, authority epoch or request id differing
is a typed `AccountError::Field` refusal. Receipt has the existing observation
receipt semantics and grants no registration or forwarding authority. Exit
acceptance is a separately correlated observation, not a health-success inference.

The gateway process produces observations and drain intent from its actual
state, membership from accepted registration/source custody and runtime fields
from its accepted service runtime. The signed shared `BootstrapEnvelope` carries
these bytes on `gateway.report`. `NodeReportContext::validate_envelope` verifies
the signed request and compares its enrolled subject, NSD recipient and exact
membership against trusted persisted context. The context-free report envelope
validator refuses this operation with `ExchangeError::Scope`; bare observation
and receipt bytes remain independently decodable but are not shared operation
payloads.

Before applying the existing gateway store handlers, NSD compares signer,
membership, source custody and current runtime fence with persisted custody and
checks the persisted accepted `explicit-gateway-profile`. Decoding or envelope
validation alone does not prove runtime freshness or profile acceptance. A
device-enrolled gateway acts as its own ordinary enrolled Node and needs no
gateway identity root or legacy machine lookup. The gateway compares the signed
response with its pending operation/request and scoped runtime. Runtime renewal
continues to use fenced Node heartbeat; report and drain do not replace it.

Independent `account/control/fenced-gateway` vectors cover report and drain,
correlated receipts, absent/zero fences, missing scope, mismatches, canonical
encoding and signed persisted-context checks. Existing observation, heartbeat
and posture vector bytes remain unchanged.

### Services and floor metadata

`EdgeServiceRequest`/`EdgeServiceResponse` ([edge](edge.md#service-declarations-floors-reports-responses-and-acks)) keep body kinds 0
declaration, 1 report and 2 listener. Kinds 0 and 2 and all other public-edge,
auth, material and declaration bytes are as specified in [edge](edge.md); this
section specifies kind 1.

Kind 1 request is `[1, request_id, publisher, nsd_id, network_id, revision, 1,
exact_M6_ReportContent_bytes, metadata, exit_profiles, digest]`.

- M6 service declarations and their serializer are unchanged; each declaration
  supplies its `declaration_key`, protocols, `backend_host`/`backend_port` and
  enabled values. No address-derived Resource reference is formed.
- Metadata (`EdgeServiceMetadata`) contains exactly one `[declaration_key,
  capabilities, policy_labels]` per submitted M6 declaration, in declaration-key
  order, including empty metadata. Labels are ordered unique `[key, value]` pairs.
  They are local floor metadata, never grants or policy.
- Exit profiles (`EdgeExitProfile`) are ordered by reference and encoded as
  `[profile_ref, selection, enabled, capabilities, policy_labels]`. Selection
  reuses `SubnetSelection` semantics ([subnet](subnet.md#prefixes-and-subnet-selection)): `[0]` default route
  or `[1, cidrs]` explicit SubnetPrefix tuples, strictly ordered by
  family/address/length, without overlaps; an empty explicit selection selects
  none. Profiles are declarations, not SubnetPublication route authority. No
  provider/client binding or enabled permission is inferred.
- A valid empty floor withdraws the declared floor.
- The digest is `domain_digest("ns.account.service-floor.v1", canonical
  [M6_report_bytes, metadata, exit_profiles])`, committing the entire submitted
  floor. The M6 report's own canonical bytes and digest API are unchanged.

Kind 1 response keeps the first eight fields, including that exact digest; its
last field is `[accepted_services, accepted_exit_profiles, rejected]`
(`EdgeFloorOutcomes`).

- Accepted sets are ordered unique exact data-text reference strings.
- Rejections (`EdgeFloorRejection`) are ordered unique `[kind, reference,
  reason]`, kind 0 service or 1 Exit, with a nonempty bounded reason.
- Each submitted reference has exactly one outcome of its own kind. Unknown,
  duplicate, contradictory and missing outcomes are typed refusals; the response
  never acknowledges an unsubmitted reference. A matching explicit rejection is a
  refusal of that reference, with its reason preserved. An empty floor requires
  empty outcomes.
- Kinds 0 and 2 keep whole-content accepted/rejected status.
- Acceptance records submitted content only, never listener readiness or route
  authority.

### Usage

Usage requests and answers reuse the exact `UsageReport`/`UsageAnswer` bytes and
the original immutable reporter/incarnation/profile/sequence/part/digest domain
([usage](usage.md#usage-reports)). Conflict and repair answers are never acknowledgements.
`UnknownMapping` is valid only for relay reports: a service answer carrying it
fails `validate_for` and is never an acknowledgement, even if every other
correlation field matches.

Retention seals and their acknowledgements are participant-session-only payloads
([retention](usage.md#retention-seals-and-acknowledgements)); this control carrier
does not accept them as usage reports or answers.

### Material status

Material status requests reuse the exact `EdgeMaterialAck` bytes ([edge](edge.md#edgematerialack)).

- For auth configuration, the gateway copies the request id from its exact
  pending confidential auth configuration request. That separate request/response
  and its private configuration payload are owned by the confidential auth
  configuration contract ([edge](edge.md#confidential-authentication-configuration-exchange)), not by this document.
- For certificates and client CA, the gateway mints its own unique report request
  id and retains the exact report. Certificate and client-CA acknowledgement ids
  are installation-status ids, not acquisition ids.
- In both cases correlation includes request id, served_realm, scope,
  contributing realm, material kind/reference/generation, and status. No
  identifier or generation is inferred from a certificate observation or current
  state.
- Installed is reported only after actual installation of that exact reference
  and generation; a receipt cannot synthesize installation. Rejection is explicit.

`MaterialStatusResponse` is `[1, exact_EdgeMaterialAck_bytes]`; the authority
echoes the exact accepted report. `validate_for` compares the full pending report,
including status. A rejection receipt is not successful installation.
`EdgeMaterialAck::validate_installation` compares the retained request id, full material and all
realm/scope fields and requires installed. Authentication and actual effect are
caller responsibilities.

### Relay component report

`ComponentReport` (0.14.0) is the JSON body a relay sends to NSD's component
report endpoint under its own reporting credential. It is not a signed control
report and is not carried in a control envelope. The values are observations:
the receiver records and shows them and never changes behaviour based on them.

The body is one JSON object; unknown, repeated and mistyped fields refuse, and so
does any other JSON value. Encoding omits absent optional fields; decoding also
accepts them as `null`.

| Field | Type | Rule |
| --- | --- | --- |
| `git_sha` | string | Required; exactly 40 lowercase hex digits. |
| `sent_at_ms` | u64 | Required; the sender's strictly increasing UTC Unix milliseconds. Freshness is the receiver's policy. |
| `version` | string | 1 to 128 visible ASCII bytes. |
| `capability_version`, `features` | u32, strings | Both or neither; the `BuildCapabilities` bounds of [Gateway observations](#gateway-observations). |
| `started_at_ms` | u64 | Process start, UTC Unix milliseconds. |
| `advertised_name` | string | A canonical `RelayId` `host:port` of at most 255 bytes. |
| `enabled` | strings | Non-empty subset of `udp`, `wss`, `mailbox`, `registry` in this order: the capabilities the relay started and advertises on `advertised_name`. |
| `region_member_id` | u8 | Local member id within a relay region; absent for a standalone relay. |
| `tls_not_after_s` | u64 | `notAfter` of the served WSS leaf certificate, UTC Unix seconds. |
| `admission_mode` | string | `open`, `roster`, `snapshot` or `participant`. |
| `deployment_mode` | string | `qualification` or `production`. |

`MAX_COMPONENT_REPORT_JSON_BYTES` is the longest compact encoding of a valid
report, computed from these bounds (each field at its longest value, the version
fully escaped); `MAX_COMPONENT_REPORT_BYTES` (4096) is that length rounded up to a
power of two and is the receiver's body limit. `from_json` refuses larger input
before parsing. All fields after `features` were added in 0.14.0 and are optional;
a receiver built before 0.14.0 refuses them, so relays send them only after their
receiver accepts them.

## Signed URL requests

### Signed account requests

Account requests reuse `BootstrapEnvelope` exactly, including the request domain
`ns.account.call.request.v1\0`, schema, signer, recipient, operation, timestamp,
nonce, payload and signature bytes. `signing_input` exposes the domain followed by
canonical content, for both request and response. `SignedAccountRequest` accepts
only request-direction envelopes and exposes their canonical carrier; it defines
no second signature format. Wrong direction and response-domain signatures are
refused by the envelope verifier. M6 message payloads remain opaque and unchanged.

### Signed URL scope

Signed URL request text uses the gateway's HMAC input algorithm without
implementing HMAC or credential verification. `SignedUrlScope` binds method
(GET/HEAD), http/https scheme, host, raw path, raw query, realm, route and
absolute expiry.

- Host, path and query are each bounded to 16,384 UTF-8 bytes and contain no
  controls; realm and route use the 256-byte label limit and cannot contain `/`.
- Path starts with `/` and excludes a separate query or fragment.
- Query pairs split at `&` and the first `=`; percent decoding preserves `+` and
  duplicate names. Every byte except RFC 3986 unreserved bytes is
  percent-encoded using uppercase hex, the decoded `X-Nsgw-Signature` is removed,
  encoded name/value pairs are sorted and joined with `&`.
- The trimmed host is lowercased and only the scheme's default port is removed; a
  nondefault port and raw path bytes are preserved without normalization.
- Canonical request text (`SignedUrlScope::canonical_request`) is
  `METHOD\nPATH\nQUERY\nhost:HOST\n\nhost\nUNSIGNED-PAYLOAD`.
- String-to-sign (`SignedUrlScope::signing_input`) is
  `NSGW-HMAC-SHA256\nEXPIRY\nREALM/ROUTE/nsgw_signed_url\nHASH`, where HASH is
  the lowercase hex SHA-256 of that canonical request.
- Malformed percent escapes, non-GET/HEAD methods and multiline components are
  refused rather than silently changing the signed request.

Control parameter parsing, duplicate/missing control refusal, actual expiry,
rotation, HMAC comparison and transport admission stay in the gateway consumer.
No secret or key enters this API.

## Route commands and receipts

### Encoding

Route payloads are exact canonical CBOR with minimal integers, definite lengths,
no extra fields and no trailing bytes. Integers are unsigned u64 unless stated.
Complete command, receipt and response payloads are bounded by 16,384 encoded
bytes. Identity fields are complete validated 32-byte Ed25519 public keys. Realm
text is canonical RealmId. Opaque identities are nonzero 16-byte values unless
the keep slot encodes absence. Scope text is nonempty, at most 256 UTF-8 bytes,
without control characters.

### Commands

The confidential operations are `node.route.select`, `node.route.clear` and
`node.route.clear-except.v1` on the control endpoint.

`RouteCommand` is `[1, bstr(SignedSourceBinding), request_id, selection_id,
action]` (`RouteAction`).

- Select action is `[0, provider_node_I, bstr(canonical_M6_ServiceRef),
  selection]`. Selection reuses `SubnetSelection`'s exact `[0, []]` default or
  `[1, ordered_prefixes]` explicit scope; prefixes use its family/address/length
  encoding, validation, ordering and overlap bounds. An empty explicit selection
  selects none. Resource authorization and containment in a published route are
  NSD transaction checks, not inferred from identity or decoded bytes.
- Clear action is `[1, target_selection_generation]` with a positive generation.
  Clear's source binding, selection identity and generation name an exact target.
- ClearExcept action is `[2]`. The selection-ID slot carries the ID to
  keep, or 16 zero bytes to keep none. This is the only action that accepts
  a zero selection-ID slot. The binding recipient must equal its source Node.
- Select requires a full provider I and stable ServiceRef. All actions require
  a nonzero request ID. Unknown action tags, gateway-ID fields and appended
  fields are refused.

The signed carrier request nonce is a fresh nonzero transmission-attempt
identity, independent of the immutable payload `request_id`. The signer equals
the binding recipient, the recipient equals the binding NSD, and the operation
equals the action's operation. The binding signature verifies against the
independently trusted NSD. The transaction compares the authenticated caller,
assigned profile and supplied binding with committed current source authority
before a new mutation. NSD assigns the `explicit-gateway-profile` profile in
enrollment ([publication](publication.md#source-binding)).

### Receipts

`RouteReceipt` is `[1, bstr(RouteCommand), selection_generation, outcome]`
(`RouteOutcome`): outcome 0 selected, 1 cleared, 2 clear target absent,
3 clear-except sweep completed.

- Select generation is NSD's positive committed generation. Clear results keep the
  exact targeted generation whether cleared or absent. ClearExcept uses
  generation zero for every successful sweep, including an empty sweep. This
  receipt makes no assertion about the existence or generation of the kept ID.
- A receipt is immutable for its exact profile/source/request identity: every
  original receipt is stored, never only the latest per machine. Original
  receipts survive source replacement and restart with no current mutation
  authority.
- The same identity with changed command bytes conflicts. A different source has
  a separate request namespace even when I/K/addresses and request ids match.

### Responses

`RouteResponse` is `[1, bstr(RouteReceipt), replayed_bool]` in an NSD-signed
control response with the action's operation, explicit recipient and the pending
attempt's nonce. The consumer supplies and compares that exact nonce as well as
its entire pending immutable request and source/profile with the receipt.

- Retransmission uses a fresh carrier timestamp and nonce under the unchanged
  carrier replay rules while keeping payload `request_id` and exact command
  bytes. Fetching the original receipt never reuses the first carrier's replay
  authority.
- A response establishes the committed command outcome, never applied routing.
- A replay returns the original receipt bytes and reports `replayed=true`; it
  grants no current mutation authority.

### Decisions

`decide_route_command` returns a `RouteDecision` distinguishing Replay from
Select, Clear, ClearAbsent and ClearExcept. Replays verify the original binding,
caller and exact command, then return before comparing mutation authority with a
replacement source. New requests must match the current source. Clear only
removes a caller-supplied `CommittedSelection` with the exact binding, identity and
generation. ClearExcept directs the store to end every active row with the exact
signed binding, except any row with the kept ID. It succeeds if the kept ID is
missing and allocates no generation. The store commits the ends, associated
custody retirements and immutable receipt in one transaction. Errors are
reported as `RouteError`.

See the [clear-except interface](../../design/node-route-clear-except/interface.md)
for NSD and ns integration.

Durable transaction rechecks, generation allocation, receipt lookup and history,
and restart restoration are NSD responsibilities; pending journals and routing are
Node consumer responsibilities.

## Node L3 status

### Mapped-prefix route admission

This subsection specifies the admission predicate summarized in
[Node](node.md#mapped-route-admission) and
[subnet](subnet.md#exit-grants-and-client-route-views).

Ordinary Node-L3 rules govern direct identity-derived N6/N4 destinations. A
Subnet mapped-prefix destination is resolved to its exact resource and selected
route, never converted into a Node-L3 destination rule naming the provider.
Neither a Subnet permission nor provider membership opens direct N6/N4 access.
`NodeL3` and `NodeL3Authority` bytes ([Node](node.md#normalized-node-l3-form)) are unchanged by this
admission. Independent service admission keeps its source ownership and is
separate from ordinary host permission.

- Provider: admit a mapped-prefix packet only through the current Exit owner's
  exact join of resource, authenticated client and provider, grant incarnation,
  payer and expiry, the embedded validated route's real/mapped selection minus
  exclusions and its SubnetProxyCoverage, and validated local enablement/binding.
  Existing resource-authority/payer joins and retirement apply. A client route
  view alone cannot authorize service.
- Client: the current authenticated `subnet-routes` view authorizes selecting only
  its named resource's selected mapped destinations and covered TCP/UDP/echo
  traffic for the route's provider. The client compares client with self and
  provider with the independently installed peer identity/key, within the
  accepted source and Network. This is permission to select that route, not
  provider-side grant authority.
- Neither side creates or requires a Node-L3 rule for the mapped-prefix path.
  Direct N6/N4 traffic still needs its independent authority; route withdrawal,
  exclusion or missing coverage cannot fall back to a provider-wide Node rule.
- Bypass data and its routing semantics, source/destination ownership, and
  established reverse-flow ownership are preserved. Real IPv6 forwarding and live
  default Exit are outside this scope.

Provenance: NSD produces provider Exit grants and the separate client route view
from committed permission, mapping, offers and selection; authenticated source
publications carry them under the respective recipient's current nodes binding.
The Subnet validator derives the selected cover and protocol coverage from those
route bytes. Local configuration and validated Linux state produce provider
enablement/binding, and peer installation supplies authenticated identity/key
ownership. Each side compares its own current inputs as above; the client neither
receives nor fabricates provider payer/incarnation facts.

### Status operation

Family 11 snapshot `node-l3` keeps its bytes and source ownership. The
confidential operation `node.l3.status` uses `BootstrapEnvelope` to report actual
application of an exact signed inner family 11, kind `node-l3`, snapshot event.
It is available to the authenticated recipient Node, including a gateway. It does
not reuse the Node-L3 ACK, M6 SnapshotAck or heartbeat `policy_version`. There is
no separate accepted-only phase: only actual enforcement application can produce
Applied.

### Request

`NodeL3StatusRequest` is `[1, request_id, key, source_binding_bytes,
event_version, event_digest, status]`.

- `request_id` is a recipient-produced nonzero 16-byte byte string identifying its
  pending report.
- `key` (`NodeL3StatusKey`) is `[issuer, recipient, served_realm, scope, 11,
  "node-l3"]`, using full 32-byte identity byte strings, canonical RealmId text
  and the publication scope text.
- `source_binding_bytes` is a byte string containing the `SourceBinding::canonical()`
  bytes, copied from the independently accepted `SignedSourceBinding`; it carries
  every source field, not just its generation, without duplicating the binding
  signature. Its NSD/recipient/realm/scope must match the key.
- `event_version` is the positive enclosing event version; a nonempty Data
  `NodeL3Authority` must have matching `NodeL3` issuer, recipient and revision.
- `event_digest` (`node_l3_event_digest`) is exactly 32 bytes:
  SHA-256(ASCII `ns.account.node-l3.v1` || one zero byte ||
  `PublicationEvent::canonical()` of the signed inner event), computed with the
  `domain_digest` helper. It includes the inner signature and all publication
  metadata and payload, but excludes the outer SourcePublication and delivery
  context. Retransmission of the same retained inner event therefore keeps its
  digest; its source is separately compared in full. A re-created policy or only
  the `NodeL3Authority` bytes are never hashed.
- `status` (`NodeL3Status`) is exactly `[0]` Applied, `[1, reason]` Rejected, or
  `[2]` FetchFailedDenied. The rejection reason is nonempty UTF-8 text of at most
  256 bytes without control characters and grants no authority.

Status meanings:

- Applied means the recipient's current enforcement has installed that exact Data
  event's replacement, including completed removal for a complete-empty
  withdrawal.
- FetchFailedDenied is only for a verified authenticated FetchFailed event after
  its exact collection has been denied.
- Rejected reports a verified event that could not be installed; it is never
  applied evidence.
- Unauthenticated input and outer fetch failure produce no report purporting to
  identify an authenticated issuance. Invalid-input, version/tombstone and expiry
  rules of the publication contract apply unchanged.

Encoding is strict canonical CBOR within the control, source and publication
bounds; unknown statuses and extra fields fail.

The request uses the confidential authenticated Request envelope with operation
`node.l3.status`, signer equal to `key.recipient` and envelope recipient equal to
`key.issuer`. NSD uses authentication and source authorization and compares the
full key, all binding fields, version and digest with its retained current
issuance for that recipient (`NodeL3StatusRequest::validate_issuance` with a
`NodeL3StatusContext`); a report's own values cannot establish that expected
context. NSD retains the exact signed inner event and its source when issuing it
and computes the same digest. Only a matching Applied Data report establishes
applied evidence for that issuance. Rejected and FetchFailedDenied never become
affirmative permission evidence; an Applied empty withdrawal proves removal, not
access. A superseded source or issuance cannot satisfy the current predicate.
`policy_required` and effective-authority checks remain independent; successful
report transport does not authorize a resource.

### Response

A successful Response envelope from that NSD to the Node echoes the pending
envelope nonce and carries `NodeL3StatusResponse` `[1,
bstr(exact_canonical_request)]`. The Node compares the full echoed request bytes,
including `request_id` and status, with its pending report under envelope
trust/direction/operation checks (`NodeL3StatusResponse::validate_for`). This is
receipt of the exact status, not an assertion of remote data-plane observation. A
mismatch or refusal is not a success receipt. Request ids correlate reports; they
do not replace event identity or source fencing.

### Application association

The runtime carries the accepted key, source, and event bytes/version/digest from
the control writer to the enforcement application result. The Node compiler
supplies the actual install/deny result for that collection; the status sender
compares that result with the still-current accepted context before reporting it
(`NodeL3StatusRequest::validate_application`). A global maximum revision,
aggregate rule count, successful decode, queued installation or diagnostic counter
cannot substitute for this association. This requires only a narrow local
application association/readback and report adapter, not a shared enforcement
runtime or a change to other collections' ownership.

| Family | Collection | Applied state | Other statuses |
| --- | --- | --- | --- |
| 11 | exact nodes/source/realm node-l3 snapshot | Exact installed Data replacement; empty means removal | Rejected and FetchFailedDenied grant no permission |

## M6 service control carrier

Versioned whole-floor `report.replace` content is specified in
[the M6 floor contract](../m6-floor.md). The operation and Node runtime fence
are unchanged; floor-aware decoding and pending correlation retain metadata
and Default or explicit-CIDR Exit profiles in the acknowledged content digest,
including disabled profiles. Default is exactly `[0]`; it requires compatible
immutable producer/consumer revisions as specified in
[Default compatibility and delivery](../service/default-exit-floor.md#compatibility-and-immutable-delivery).
Old explicit-only decoders are not Default-capable; unsupported tuples remain
unavailable. Profile publication alone grants no traffic authority.

The carrier maps M6 service control onto the confidential control endpoint. It
has no transport, persistence, session state or I/O. It replaces the JSON
ControlEnvelope carrier of the M6 service lifecycle. The outer M6 schema is 1.
Service sessions, including enrolled gateway sessions, require the authenticated
`service_snapshot.v3` capability alongside `service_control.v1`. The
[Service snapshot and lease contract](../../../crates/nsshared-service-control/README.md)
defines the snapshot content schema, digest and runtime fencing.

### Unary operation

`SERVICE_CONTROL` is `service.control.v1`, on the confidential `/api/v1/control`
endpoint. The Node signs Request `BootstrapEnvelope`s addressed to its
authenticated NSD; NSD signs Responses addressed to the Node. The envelope
signature domains, trust pins, recipient, clock, replay and size checks apply.
Except for the receipt below, ordinary payloads are exactly
`nsshared_control::service::Message::encode()` bytes, decoded by
`Message::decode`. Extended whole-floor `report.replace` payloads use
`FloorReportMessage::encode` and `decode` (or authenticated `from_envelope`),
as specified in [the M6 floor contract](../m6-floor.md). The outer operation and
the inner MessageBody kind are distinct.

| Node request body | Successful response |
| --- | --- |
| RuntimeFloor | RuntimeFloorResult |
| RuntimeBind | RuntimeBindResult |
| RuntimeBindV2 | RuntimeBindResultV2 |
| SessionOpen | SessionOpenResult |
| ReportHead | ReportHeadResult |
| ReportReplace | ReportAccepted |
| ListenerReady, LeaseRefresh | LeaseResult |
| LeaseAcquire of one Service | LeaseResult for its sole service |
| LeaseAcquire of 2 to 16 Services ([batched](#batched-consumer-acquires)) | LeaseResults, one consumer result per Service in request order |
| SnapshotAck, PortResult, PortQueryResult, ServiceRetryPort | Empty carrier receipt |

No other body is a Node unary request (`validate_unary_request`). Every response
echoes the pending outer nonce. A logical retry keeps the M6 `request_id`, exact
content and original lease timing anchor, using a fresh outer nonce.
`PendingRequest` retains the exact validated message, NSD identity and nonce.
Callers that verify at ingress can pass the witness to
`PendingRequest::from_verified_envelope` for the same Service request checks
and correlation. Consumers retain its association with current contribution/source
ownership before calling `validate_unary_reply`, which yields a `UnaryReply`.

A receipt is an authenticated Response with exactly zero payload bytes, never CBOR
null, an empty Message, HTTP-only success or Error. It confirms carrier acceptance
only, never application, termination, readiness, lease authority or completion of
a retry allocation round. It is refused for other requests and on streams.
ServiceRetryPort refusal, including recovery-required, is failure.

Typed replies compare `request_id`, NSD/Network, subject, runtime pair, epoch and
session.

- Floor and bind results echo the supplied optional/runtime pair, carry the
  current positive epoch consistently with their body and have no session. They
  do not compare an unknown request epoch for equality.
- SessionOpenResult echoes the requested session.
- ReportAccepted matches the submitted revision/digest.
- Publisher LeaseResult matches service, listener revision/digest and
  `refresh_seq`; consumer LeaseResult additionally matches `consumer_seq` and
  snapshot revision/digest. A successful consumer result must name the exact
  publisher incarnation of the retained ready route. The caller verifies that
  tuple against the current applied snapshot before activating the lease.
- On this carrier a LeaseAcquire contains exactly one Service unless the
  authority has advertised [batched consumer acquires](#batched-consumer-acquires)
  and decodes them with the batch entry points. Empty requests, and batches sent
  to `validate_unary_request` or `PendingRequest::from_verified_envelope`, are
  refused without changing the underlying M6 list type. Without batches, use
  separate logical requests with distinct `request_id` and scope/runtime
  `consumer_seq` values.

Error is a separately returned failure, never success. It matches NSD/Network,
subject and `request_id`, echoes the supplied runtime pair, and has no session.
Non-bootstrap errors echo the request epoch; floor errors with a supplied runtime
pair and bind errors carry NSD's current positive epoch. The outer nonce and
retained pending context supply session ownership. Floor without a runtime pair
cannot receive a representable Error. Such failures, pre-decode failures and
failures without correlation facts are carrier failures; no runtime or epoch is
fabricated. When the authenticated carrier and retained request establish a
correlated M6 lease operation refusal, a payload decode failure follows the
[lease refusal actions](#lease-refusal-actions). `publisher-not-ready` is a
signed failure for a single-Service LeaseAcquire only; a batch reports it per
Service.
It is bound to the pending proof by the request ID and outer nonce. A typed
negative lease result carries no publisher incarnation.

Apply the [lease refusal actions](#lease-refusal-actions) to authenticated,
correlated failures affecting the lease. An uncorrelated reply or local
timeout has no lease effect. See
[Authority restart and permit continuity](#authority-restart-and-permit-continuity)
for the producer and client rules for carrying an old-epoch permit.

Once NSD decides a refusal, an error in a later optional step must preserve the
decided refusal. If producing the carried successor head fails, NSD returns
the bare `publisher-not-ready` refusal.

### Lease refusal actions

For a decoded, authenticated and correlated M6 lease operation refusal,
pass the exact code to `nsshared_control::service::classify_lease_refusal`.
For a [batched acquire](#batched-consumer-acquires), classify each item's code
this way for its Service alone, and classify a request-level Error with
`classify_lease_batch_refusal`. For an item of a
[heartbeat renewal](#lease-renewal-in-the-heartbeat), `classify_renewal_item`
applies this classification to a refusal code, for its Service alone.
This includes a decoded Error or negative lease result where defined. For
either form of `publisher-not-ready`, pass `PUBLISHER_NOT_READY`.

If the signed carrier and retained request establish an authenticated,
correlated M6 lease operation refusal, fence the affected permit even when
its payload fails to decode. An unknown structure or unsupported field can
be handled as `unsupported-field`.

For Node liveness, pass `code.as_str()` only after the whole refusal decodes
and passes authentication and correlation. A
[liveness protocol failure](#signed-node-liveness-refusals) bypasses the
classifier and leaves the lease and Network owner governed by their existing
presence and deadlines.

| Refusal code or condition | Action |
| --- | --- |
| `invalid-floor-cidr` | `Fence` |
| `invalid-floor-binding` | `Fence` |
| `invalid-floor-order` | `Fence` |
| `default-exit-unsupported` | `Fence` |
| `floor-limit` | `Fence` |
| `unsupported-version` | `Fence` |
| `unsupported-field` | `Fence` |
| `invalid-encoding` | `Fence` |
| `unauthorized` | `Fence` |
| `stale-runtime` | `RebindIfAttributable` |
| `stale-epoch` | `RebindThenRenew` |
| `stale-session` | `RebindIfAttributable` |
| `stale-report` | `Fence` |
| `stale-snapshot` | `Fence` |
| `stale-listener` | `Fence` |
| `stale-proposal` | `Fence` |
| `stale-refresh` | `Fence` |
| `enforcement-not-applied` | `Fence` |
| `runtime-recovery-required` | `Fence` |
| `digest-conflict` | `Fence` |
| `state-inconsistent` | `Fence` |
| `port-unavailable` | `Fence` |
| `port-pool-exhausted` | `Fence` |
| `allocation-exhausted` | `Fence` |
| `recovery-required` | `Fence` |
| `apply-failed` | `Fence` |
| `lease-expired` | `Fence` |
| `storage-unavailable` | `Retry` |
| `counter-exhausted` | `Fence` |
| `authority-unavailable` | `Retry` |
| `stream-not-attested` | `Retry` |
| `stream-attestation-stale` | `Retry` |
| `scope-mismatch` | `Fence` |
| `publisher-not-ready` (bare or carried successor) | `Fence` |
| `runtime_rebind_required` (`lease_elapsed` or `authority_epoch_changed`) | `RebindThenRenew` |
| `runtime_conflict` (`runtime_stopped` or `runtime_superseded`) | `Fence` |
| `authority_revoked` (`authority_changed`) | `Fence` |
| `attestation_required` (`stream_not_attested` or `attestation_stale`) | `Retry` |
| Other code in a decoded M6 lease operation refusal | `Fence` |
| Signed M6 lease operation refusal that fails to decode after authentication and correlation | `Fence` |

- `RebindThenRenew` triggers rebind and renewal. A still-valid permit
  carries only while the identity, custody, ownership and grant facts hold.
- `RebindIfAttributable` uses the same action only when the refusal is
  attributable to the epoch advance by the rule below. Otherwise fence now.
- `Retry` keeps the existing permit at its original deadline while its
  binding is current. After a stream attestation refusal, the caller first
  attests the stream again, as in
  [Once-per-stream runtime attestation](#once-per-stream-runtime-attestation).
- `Fence` immediately ends the affected consumer permit and its flows,
  or the publisher listener validity.

For `stale-runtime` and `stale-session`, correlate the refusal to the
exact pre-rebind pending request, including its retained session and old
epoch. The caller must already have authenticated evidence for the advance
from the same NSD and current custody. Accept a correlated Node liveness
`runtime_rebind_required` with reason `authority_epoch_changed` for that
old runtime fence, or an authenticated floor or bind result for the same
runtime with an epoch strictly greater than the refused request's epoch.
The NSD id, Network, subject, runtime identity and generation, custody,
ownership and grant facts must match the carried permit. For a gateway
contribution, correlate the epoch evidence to its home runtime and check
the contribution's own scope and custody separately. An ordinary
non-bootstrap Error echoes the pending epoch. The echo, elapsed time and
the stale code alone supply no evidence of advance. `lease_elapsed` allows
rebind and carry for its own Node liveness refusal. It supplies no evidence
of an epoch advance for an M6 stale refusal.

### Authority restart and permit continuity

The M6 service contract failure table in the Node repository
(`docs/plan/20261017-m6-service-contract.md`, section 6) gives this
restart row, translated into English.

> **B authority restart** | The authority advances the epoch. Old grants are
> not restored. The authority retains resources, ports and counters. Nodes may
> use at most the remaining lifetime of their old local permission.

Stage 3 supersedes the historical immediate client cutover in section 4.4
and defines the publisher liveness that the new authority retains.

The epoch fences older NSD processes from control mutations and grant
issuance. The new NSD retains eligible old-epoch publisher liveness for
consumer projection and `LeaseAcquire`. A publisher with unchanged
authorization, listener, incarnation, custody and ownership counts as live
while both its old runtime and publisher grant remain within their original
deadlines. Keep its Ready route and authorized consumer grants in the
projection. A consumer that rebinds first can acquire a new-epoch grant
against that publisher. Cap the new consumer grant at the publisher's
retained deadline and all other applicable bounds, including the end of
retained runtime liveness. Rechecks at issuance and projection use current
business facts. The old publisher record confers no old-epoch control
authority, and neither restart nor consumer acquire extends either deadline.

Retained liveness ends when the publisher completes new-epoch rebind and
readiness, either old deadline expires, or authorization loss, withdrawal,
custody change, ownership conflict or explicit stop ends it. New-epoch
readiness then uses the new grant. A genuinely omitted or withdrawn route,
`stale-proposal` or `stale-snapshot` retains its immediate fencing effect.

Source authentication carry applies to `machine.auth` for the shared gateway
Egress contribution and other publication sources whose authentication
requires a runtime. Nodes-scope `machine.auth` has no runtime precondition
and gains no retryable 503 response under this rule.

For these runtime-dependent sources, NSD classifies the authentication result
as follows.

- **HTTP 200** requires a runtime bound under the current authority epoch or
  an earlier one, before its original deadline, with all other authentication
  facts unchanged and valid. Carry returns the same signed source binding,
  extends no deadline, performs no rebind and issues no grant.
- **HTTP 503** is retryable and applies only at or after the original runtime
  deadline, with all other conditions for carry still met. The caller retains
  the source and existing grants, honors the grants' original deadlines, and
  retries without withdrawing or renewing either.
- **HTTP 403** applies immediately when any condition other than the deadline
  fails, including a runtime bound under a later epoch, a stopped, superseded
  or recovery-required runtime, a runtime ownership conflict, changed source
  authority or custody, changed credentials, or a revoked source. An elapsed
  deadline does not change this result.

An epoch advance alone leaves an issued consumer permit or publisher listener
validity usable for the same NSD id, Network, subject, runtime custody and
grant facts. The client retains the issuing epoch and original local deadline
of every permit on a suspend-inclusive monotonic clock. Rebind, retry and
reconnect leave that deadline fixed. At the deadline the client denies new and
existing flows under the old permit, including after resume. An authenticated
withdrawing snapshot, a change in grant facts or custody, an ownership conflict
or a fencing refusal ends the affected permit or validity immediately.
A Node liveness refusal decode failure leaves the existing lease and
Network owner in place, subject to their normal presence and deadline checks.

The eligible client rebinds the same runtime in place, retires old control
sessions and pending replies, re-establishes admission for the new bind,
and reopens its Service sessions. A bind, heartbeat or session open grants
no Service traffic. Renew against the current session with the required
applied snapshot and listener proofs. A validated new-epoch grant replaces
the old permit with its own deadline computed from the new request's original
timing anchor and its issued lifetime, even when earlier. Replies from retired
epochs or sessions cannot renew or restore a permit.

Keep the data plane, its peers, and existing Exit and relay sessions during
this rebind. Service, Egress, Node-to-Node and Exit traffic can continue
under their applicable admission rules. A custody change or runtime ownership
conflict follows the runtime replacement path. NSD re-establishes
[Exit provider confirmation](exit-readiness.md#currentness-and-invalidation-obligations)
after restart. For ordinary ns Exit forwarding it is status, and nsgw
reports installation from its existing route and grant admission.
The explicit proxy Exit path in ns requires a current confirmation for
new connections and existing proxy flows.

### Reconnect, retry and rebind jitter

Clients spread their reconnects, retries and epoch rebinds, so an authority
restart does not bring every client back at the same moment. The helpers in
`nsshared_control::service` draw the delays from a random source the caller
supplies. Scheduling stays with the caller. No delay moves a deadline:
carried permits keep their original deadlines, as in
[Authority restart and permit continuity](#authority-restart-and-permit-continuity).

**Full-jitter backoff.** Every reconnect and retry loop toward the authority
waits `full_jitter_backoff(base, cap, n)`, a delay drawn uniformly from
`[0, min(cap, base * 2^n)]`. This covers control stream and bind reconnects,
authentication and setup retries, publication retries, heartbeat backoff and
retries after a transport error.

- `base` is 1 second (`RETRY_BACKOFF_BASE_MS`). Each loop keeps its existing
  cap. A loop that used a fixed retry delay, such as the retry after a
  transport error, uses this backoff with a 30-second cap
  (`RETRY_BACKOFF_DEFAULT_CAP_MS`).
- `n` is the zero-based retry index. It starts at 0 after the first failure
  and resets after a success.
- A retryable HTTP 503 counts as a failure and advances `n`.
- The `Retry-After` header of a 503 is an unsigned hint. The client accepts
  only its delta-seconds form, one or more ASCII digits, and ignores any other
  value, including an HTTP date. It clamps the hint to 1–60 seconds and waits
  the larger of the clamped hint and the backoff draw.

**Deadline bound on retry waits.** Every retry wait is bounded by the deadline
that the retried request keeps alive. This covers the backoff draw, the
`Retry-After` hint and the cap of every loop. The bound takes precedence over
all three. In the last 15 seconds before the deadline, the bound on the hint
is the last attempt instead, as below.

- The deadline is the earliest carried deadline that depends on the request,
  directly or through the rebind it belongs to. For the bind, admission,
  `info.get` and Service session steps of a rebind, it is `min_remaining` as
  defined below.
- While more than 15 seconds (`RETRY_DEADLINE_MARGIN_MS`) remain, the client
  starts the retry no later than 15 seconds before that deadline:
  `clamp_retry_wait(wait, min_remaining)`. A failure earlier than that
  therefore never schedules its retry past the start of the last 15 seconds.
- When 15 seconds or less remain, the client does not retry at once. This
  covers every retry the bound applies to: runtime heartbeats, publisher
  `LeaseRefresh`, consumer permit renewals and the steps of a rebind. After
  each failure it ignores the backoff draw and the loop cap, and waits a
  floor drawn uniformly from `[0.5 s, 2 s]` (`DEADLINE_RETRY_FLOOR_MIN_MS`,
  `DEADLINE_RETRY_FLOOR_MAX_MS`). The draw narrows to end at least
  1 millisecond before the deadline, like the epoch rebind delay. The floor
  keeps a fast failure, such as a refused connection, from retrying back to
  back, and the draw keeps clients with similar deadlines spread. A success
  leaves the floor.
- In that window the client waits the larger of the floor draw and the
  clamped `Retry-After` hint of the failure, with the hint bounded at
  0.5 seconds before the deadline. Up to that bound the hint is not
  shortened, so a shedding authority is not retried sooner than it asked. A
  hint that ends later still leaves one last attempt 0.5 seconds before the
  deadline, or at the end of the floor draw if that is later. The client
  does not give up instead, because a lapse comes back as rebind load that
  no hint sheds.
- After a failure with 0.5 seconds or less left, the client starts no
  further attempt for that deadline. At most one retry therefore starts in
  the last 0.5 seconds, and none at or after the deadline.
  `deadline_retry_wait(loop_wait, retry_after, min_remaining, rng)` returns
  the wait, or no wait once no further attempt may start. `loop_wait` is the
  loop's own wait before any hint, and the hint enters only through
  `retry_after`.
- When no further attempt may start, a request that keeps only that deadline
  alive lets it lapse under its own rules. A loop that keeps several
  deadlines alive, such as a rebind or a batched consumer renewal, does not
  abandon the request. It waits until that deadline passes, then computes
  the next wait against the next carried deadline. Optional bind discovery
  instead yields to the reserved bind window under
  [Runtime bind evidence](#runtime-bind-evidence).
- In the last 15 seconds, a `Retry-After` hint of 15 seconds or more always
  reaches the last-attempt bound. An authority whose maximum hint is
  15 seconds or more therefore ends every in-window retry except the last
  attempt. Operators should keep the maximum hint short.
- A deadline that has passed keeps nothing alive and no longer bounds the
  wait.

**Epoch rebind spread.** On authenticated evidence of an epoch advance, the
client waits `epoch_rebind_delay(role, min_remaining)` before it starts the
rebind. The evidence is a correlated Node liveness `runtime_rebind_required`
with reason `authority_epoch_changed`, or an authenticated bind or floor
result for the same runtime with a higher epoch.

- The window (`RebindRole`) is 2 seconds for a gateway, 10 seconds for a Node
  runtime with publisher listeners, and 30 seconds for a consumer-only Node
  runtime. A gateway uses its window for its home runtime and contributions.
- `min_remaining` is the remaining lifetime of the earliest-ending carried
  consumer permit, publisher listener validity or runtime lease, when the
  client accepts the evidence. The runtime lease counts from the last
  heartbeat receipt, because retained liveness ends at the old runtime
  deadline. Without any of them, the bound is the window.
- The delay is drawn uniformly from `[0, min(window, min_remaining - 45 s)]`.
  It is zero when 45 seconds or less remain (`REBIND_PERMIT_MARGIN_MS`). The
  margin covers the rebind, its admission, the Service session and the first
  renewal, so the delay itself lets no carried permit lapse. Retries within
  the rebind follow the deadline bound above.
- The clamp narrows the range. It does not move draws onto the bound, so
  clients with similar deadlines stay spread.
- During the delay, requests on the old bind pause until the rebind. A
  `stale-runtime` or `stale-session` refusal that arrives during the delay
  joins the pending rebind and does not start a rebind at once.
- The client draws once per epoch advance. Further evidence of the same epoch
  during the delay does not draw again. Evidence of a later epoch replaces the
  pending rebind: the client draws again with the current `min_remaining` and
  rebinds under the newer epoch.
- A rebind for any other reason, including `runtime_rebind_required` with
  reason `lease_elapsed`, starts without this delay.

### Runtime bind evidence

The decoding authority advertises `service_runtime_bind.v2`
(`RUNTIME_BIND_V2_CAPABILITY`) in its signed `info.get` capability list.
A routed endpoint advertises it only for a current authority that supports
the versioned bind and declaration. Callers use the v2 bind only after
authenticating that support.

The caller MUST authenticate and correlate a signed `info.get` reply for
the endpoint and authority being bound before acting on its capabilities.
Each verified [authority gap signal](#service-capability-discovery) MUST
advance the discovery retry sequence like a retryable failure. The caller
uses the existing `info.get` backoff and deadline pacing with no delay hint.

While the latest verified response carries the signal, the caller MUST
defer the legacy bind only while a full paced discovery read still fits.
Use a monotonic clock and compute these times before scheduling the retry.

- `bind_end = min(bind_budget_end, earliest_carried_deadline)`. Use the
  earliest still-live carried consumer permit, publisher listener validity
  or runtime lease that depends on the bind. With no such deadline, use
  `bind_budget_end`.
- `discovery_end = bind_end - v1_bind_response_window`. This reserves the
  response window needed by the v1 bind within both bounds.
- `latest_discovery_start = discovery_end - discovery_read_window`. The
  read window includes admission and receiving and verifying the response.

The caller MUST wait for another read only if
`now + paced_wait < latest_discovery_start`. If either subtraction leaves
no time for the read, discovery is exhausted. After a pacing sleep and
before sending another read, the caller MUST check the saved latest start
against the clock again, applying any tighter bound. If the latest start
has been reached or passed, the caller MUST skip the read. A read that
starts in time MUST end by `discovery_end`.

When discovery is exhausted with the gap still present, the caller MUST
proceed immediately to the v1 bind under the existing bind deadline rules.
It MUST NOT wait for a carried deadline to lapse in order to retry
discovery. A fresh verified response without the signal ends the wait
early and selects the bind version according to its capabilities. A later
discovery of v2 support MUST NOT by itself trigger replacement of a live
bind within the same authority epoch.

The M6 kind `runtime.bind.v2` carries the same recovery proof and header
conditions as `runtime.bind`. Its signed success is exclusively
`runtime.bind.result.v2`. The exact body is `{authority_epoch, bind_id}`.
`authority_epoch` is a positive u64 equal to the response header. `bind_id`
is a nonzero 16-byte string. The caller verifies the same scope, identity,
runtime pair, logical request ID and outer nonce as for a legacy bind and
retains the evidence with the accepted current runtime. The legacy request
still gets only `runtime.bind.result` and its original body.

For a live bind with the same custody and public fence, NSD retains the bind
instance, its evidence, the last committed v2 receipt and its admission. Both
an exact logical retry and a request with a different logical request ID
return the same `bind_id` on the v2 wire. On the first v2 request for a live
legacy bind without evidence, NSD allocates and commits an ID for that
instance before signing success. The bind starts at the short bound with no
accepted v2 declaration. The v1 success retains its legacy shape.

A replacement bind, including a lapsed same-fence rebind, atomically retires
the prior ID and clears its long admission and accepted v2 declaration. The
replacement receives fresh evidence on v2 bind, even if the public fence
and logical request ID are reused. This also applies when a legacy runtime
authentication revives a lapsed row. Every issued ID is a distinct opaque
value independent of the public fence and of transmission and request IDs.

### Bind-scoped runtime declaration

The signed operation `node.runtime.declare.v2` has the exact canonical payload
`[2, declaration_v1_bytes, bind_id]`. The byte string encloses the complete,
unchanged canonical eight-field `RuntimeDeclarationRequest` tuple used by
`node.runtime.declare.v1`. It preserves the accepted registration, `nodes`
source witness, public runtime fence, sequence and complete capability
snapshot. The outer payload keeps the 65,536-byte limit. The `bind_id` is the
nonzero 16-byte string from the current signed bind success.

The v2 Response on that same operation uses
`[1, declaration_seq, request_digest]`. The digest is SHA-256 over the ASCII
domain `ns.node.runtime.declaration.v2`, a zero byte and the entire canonical
v2 request including `bind_id`. NSD acknowledges only committed declarations.
A caller checks the response against the exact pending request, its nonce
and its current bind. A logical retry on the same bind keeps the canonical
payload and sequence, using a fresh outer nonce. A replacement bind needs a
fresh declaration. The v1 declaration and receipt keep their operation, bytes
and digest domain.

`node.runtime.declare.v2` is the only capability snapshot that can set or
withdraw long admission. Nodes and gateways use it after authentication and
v2 bind. Signed capability lists on `machine.auth` retain their existing
behavior for unrelated capabilities. They have no effect on long admission
or declaration ordering for a live bind. The v1 declaration also has no
effect on those fields.

### Long Service leases

`service_lease_long.v1` (`LONG_LEASE_CAPABILITY`) is an opt-in runtime
capability. A Node or enrolled gateway declares it alongside
`service_control.v1` and `service_snapshot.v3` in `node.runtime.declare.v2`.

NSD must accept the token from enrolled gateways as well as Nodes under the
same current-runtime, custody and source checks. It records admission for the
authenticated subject, NSD, source Network, runtime ID, generation, authority
epoch and current `bind_id`. For a gateway this is its **home Service
runtime** in the home Network. The shared declaration requires accepted home
`nodes` custody. Both NSD and the caller use that home runtime for the gateway's
authorized contribution sessions in other Networks. The Service request and
reply still carry the contribution Network, and contribution authorization and
session checks still apply. Enrollment metadata and gateway reports supply no
runtime admission.

NSD compares the signed `bind_id` with the exact current, live bind under the
same writer serialization as admission or withdrawal. It verifies current
custody, fence and liveness there and rejects a mismatched ID before any
admission effect or acknowledgement, including for a higher sequence on first
delivery or a replay under the same public fence.

For a matched bind, `RuntimeDeclarationRequestV2::decide_update` compares the
incoming declaration with the last committed v2 sequence and request digest
for that bind. NSD accepts the first v2 declaration or one with a higher
sequence as a new snapshot. An equal sequence with the same digest returns
the existing receipt without changing admission. Lower sequences and equal sequences
with a different digest are refused. NSD commits the advanced sequence,
digest and capability decision atomically before signing the receipt.
Omission of the capability from an advancing snapshot withdraws long
admission for future issuance. A late first delivery of an older signed
snapshot leaves the bind at its current bound. Live grants retain their
original deadlines while their bindings stay current, subject to
authenticated fences.

`LeaseAcquire`, `ListenerReady` and `LeaseRefresh` each accept an optional
`max_lease_ms` unsigned integer in their signed body. Its sole explicit value
is 120,000 (`LONG_MAX_LEASE_MS`). Omit it to accept up to 30,000 ms
(`MAX_LEASE_MS`), using the legacy request bytes. Null and all other explicit
values are invalid. A logical retry keeps the exact signed body and original
request anchor, including this ceiling.

A current NSD Service authority implementing this field advertises
`service_lease_long.v1` in the existing signed `info.get` response capability
list, subject to [Service capability discovery](#service-capability-discovery).
A capable caller includes the field only after authenticating that wire support
for the current NSD endpoint and accepting the current v2 bind. Re-establish
wire support after an endpoint, authority or epoch change. Without verified
support, send the legacy request. This signal covers the request syntax.
Each signed request authorizes its own response ceiling.

At the point of issuance, NSD caps Service grants at the lesser of the
request's ceiling and the bound of the current admitted runtime, including
on a replayed result. Only the combination of explicit 120,000 ms and current
long-lease admission allows a result above 30,000 ms. A consumer grant also ends
by the confirmed publisher's deadline. The codec accepts replies up to
120,000 ms. `validate_unary_reply` rejects a correlated success above the
retained request's ceiling with `ServiceControlError::LeaseBound`, or, for a
batch item, with `ServiceControlError::LeaseBatchReply` boxing it
([invalid items](#batched-consumer-acquires)). This is an invalid success and supplies neither a fence nor an extension of an existing
permit or readiness lease. The caller must still check current custody and
session before applying the result.

The publisher deadline that bounds consumer grants and keeps the route Ready
is the deadline of the newest confirmed publisher grant for the listener. A
`ListenerReady` grant is unconfirmed: it keeps no route Ready and bounds no
consumer grant until a `LeaseRefresh` confirms it. Each accepted
`LeaseRefresh` confirms the session's latest grant and extends it in place to
the deadline NSD committed for that refresh. The bound is that committed
deadline, not the last deadline the publisher acknowledged by accepting a
reply. The publisher's retained deadline in
[Authority restart and permit continuity](#authority-restart-and-permit-continuity)
is the same committed deadline.

After a lost `LeaseRefresh` reply, or when the publisher process ends between
NSD's commit and the reply without an explicit stop, the publisher keeps its
earlier listener validity while NSD keeps the route Ready and can issue new
consumer grants up to the committed deadline. Each lost reply lets the route
and new consumer grants stay Ready for up to one publisher renewal interval
past the publisher's own listener validity. Across consecutive lost replies
they stay Ready no later than the committed deadline, so the window is
bounded by the lease duration of the last committed grant. This widens no
authorization:

- the publisher enforces its own listener validity and refuses flows past it;
- usage is billed from carried traffic, not from issued grants;
- every fence still acts at once, including withdrawal, a fencing refusal,
  authorization loss, a custody change, an ownership conflict and an explicit
  stop.

As under Stage 3, NSD does not cut consumer grants or the route early because
a reply went unacknowledged, and gives no consumer grant more than the
committed deadline of the confirmed publisher grant.

Requests can proceed while a heartbeat receipt is pending, lost or delayed.
Requests that omit the ceiling receive at most 30,000 ms even after runtime
admission. Requests that advertise the ceiling can accept a short or long
success without first receiving a heartbeat receipt.

For a successful lease with an issued lifetime over 30 seconds, consumer and
publisher compute `base_delay = min(remaining / 2, 30 s)` and subtract jitter
between 0% and 10% of `base_delay`. Schedule renewal at
`anchor + base_delay - jitter`, using the retained original request anchor
and the issued `remaining_ms`. The delay is at most 30 seconds, with a range
of 27–30 seconds when `base_delay` reaches the cap.
A successful lease of 30 seconds or less keeps the existing renewal cadence,
with caps of 10 seconds for Node consumers and 5 seconds for Node publishers and
gateways. Renewal scheduling leaves the lease deadline unchanged.
Under [heartbeat renewal](#lease-renewal-in-the-heartbeat) the same renewal
times decide when a heartbeat carries a renewal section.

The [permit continuity rules](#authority-restart-and-permit-continuity)
also apply to long leases carried across an authority epoch advance.

### Once-per-stream runtime attestation

`service_stream_attestation.v1` (`STREAM_ATTESTATION_CAPABILITY`) lets a
caller attest its committed runtime declaration once per bound stream instead
of replaying it around every long lease operation and heartbeat. The bind, the
declaration, long admission and the lease bounds above are unchanged. This
section changes only how a long request names the bind and declaration it
relies on.

**Bound stream.** A bound stream is one caller byte stream that its
terminator forwards to exactly one authority connection for the byte stream's
whole lifetime. The terminator carries no other byte stream on that authority
connection. Examples are a Noise session, or one bidirectional stream of a
QUIC connection. It is not a transport connection in general:

- each QUIC bidirectional stream is a separate bound stream, even within one
  QUIC connection;
- an HTTP(S) path through a request-routing or connection-pooling proxy has
  no bound stream at all;
- a new byte stream starts a new bound stream, including after a reconnect.

**Negotiation.** The authority advertises the capability in its signed
`info.get` capability list, alongside `service_runtime_bind.v2` and
`service_lease_long.v1`, only while it implements this section.

- **Authority deployment.** An authority MUST advertise the capability only
  on a listener that every caller byte stream reaches pinned 1:1 to one
  authority connection. It MUST NOT advertise the capability on a listener
  that is also reachable through a request-routing or connection-pooling HTTP
  proxy. An intermediary cannot change the signed list, so the authority must
  not rely on one to withhold it.
- **Caller transport.** A caller MUST send references only over a transport
  that forwards each of its byte streams to a single upstream connection for
  that byte stream's lifetime, such as a Noise session or a QUIC
  bidirectional stream, whatever `info.get` says. Over any other transport,
  including HTTPS, it keeps the per-operation pattern.
- **Verification.** The caller authenticates the `info.get` response on the
  same bound stream before it sends a reference on that stream. Without
  verified support on the stream, it keeps the per-operation pattern.

Requests without a reference keep their bytes and meaning. The authority
keeps accepting the per-operation pattern, an exact declaration replay before
and after each operation, until every consumer has migrated.

**Attestation.** An authenticated `node.runtime.declare.v2` that the
authority commits, or answers with the exact retry receipt, attests the
stream (`StreamAttestation::accepted`). The attestation records the signer,
the home membership, the runtime fence including the authority epoch, the
`bind_id` and the committed receipt. The authority keeps at most one
attestation per stream, in memory only. A later accepted declaration on the
stream replaces it. Any declaration on the stream that the authority does not
accept clears it, whether it is refused or fails with a retryable error such
as `authority-unavailable` or unavailable storage. The end of the stream
discards it. The declaration and receipt bytes are unchanged.

The caller counts a stream as attested only once it holds a validated receipt
for a declaration it sent on that stream. A declaration on the stream with no
validated receipt, for example after a retryable error or a local timeout,
leaves the stream not attested for the caller, even if the authority later
accepted it. The caller attests again before its next reference.

**Reference.** A long request on an attested stream names the attestation
with `stream_attestation = [bind_id, declaration_seq]`
(`StreamAttestationRef`). `bind_id` is the nonzero 16-byte bind evidence, and
`declaration_seq` is the positive sequence of the attested declaration.

- `LeaseAcquire`, `ListenerReady` and `LeaseRefresh` carry it as the optional
  signed body field `stream_attestation`. The field is valid only together
  with the explicit `max_lease_ms` of 120,000. Null, zero values and any other
  shape are invalid. A request without the field keeps its legacy bytes.
- `node.heartbeat` carries it as the eighth item of `NodeHeartbeatRequest`:
  `[1, membership_scope, runtime_fence, heartbeat_request_bytes,
  udp_reachable, pair_transport, gateway_rtt, stream_attestation]`. The three
  observation positions keep their meaning and may each be null. A null
  eighth item is refused, because the four- and seven-item forms are the
  canonical encodings without a reference. Existing four- and seven-item
  vectors remain byte-identical. The nine-item form of
  [Lease renewal in the heartbeat](#lease-renewal-in-the-heartbeat) keeps the
  reference in this position, where it may be null.

A logical retry keeps the exact signed body, including its reference.

**Authority check.** For a request with a reference, the authority runs
`StreamAttestation::check` after authentication and the existing M6 binding,
runtime, epoch and session checks, whose refusals take precedence. The check
runs before any lease decision, durable effect or replay of a logical retry's
result. The authority reads the current bind and its last committed v2
receipt under the writer serialization that issues the grant or renewal. The
checked runtime is the one the request uses for long admission. For an
enrolled gateway this is its home Service runtime, including for contribution
sessions in other Networks.

| Condition | M6 lease request | `node.heartbeat` |
| --- | --- | --- |
| The stream holds no attestation for this signer, home membership, runtime fence and reference | Error `stream-not-attested` (`STREAM_NOT_ATTESTED`) | `attestation_required` / `stream_not_attested`, HTTP 409 |
| The attested `bind_id` is not the current live bind, or the attested receipt is not that bind's last committed v2 receipt | Error `stream-attestation-stale` (`STREAM_ATTESTATION_STALE`) | `attestation_required` / `attestation_stale`, HTTP 409 |

The M6 Error carries the normal refusal correlation: request ID, outer nonce,
NSD/Network, subject, runtime pair and epoch, and no session. The heartbeat
refusal is a [Node liveness refusal](#signed-node-liveness-refusals). The
authority sends these refusals only for a request that carried a reference.
`validate_unary_reply` and `NodeLivenessRefusal::validate_for_heartbeat`
refuse them for any other request. The authority does not retain the refusal
as the logical request's outcome, so a retry after a new attestation is
decided afresh. A passing check leaves every existing rule in force. The
issued lifetime is still capped by the request ceiling and the current long
admission, and a heartbeat renews for 120 seconds only under that admission.

**Proof of the binding.** The caller receives a validated success for a
request with a reference on the stream that carried it. This shows that the
authority found the referenced attestation on that stream, and the bind and
declaration current, when it decided the request. The caller needs no
confirming declaration after the operation. Before it applies the result, it
still checks that its current local bind and committed declaration are those
it referenced, and it applies the existing custody, session and ceiling
checks.

**Re-attestation.** The caller attests again with its current committed
declaration before it sends another reference:

- on every new bound stream;
- after a rebind, including one caused by an authority epoch change, because
  a replacement bind needs a fresh declaration and has a new `bind_id`;
- after it commits a declaration with a new sequence, on every other stream
  it keeps using;
- after a new `machine.auth` authentication of the subject, which can revive
  or replace the bind.

Attesting an unchanged declaration again is its exact logical retry and
leaves admission unchanged. If the authority refuses the declaration because
the bind is no longer current, the caller follows the existing rebind path.

A pending logical request keeps its reference. Once the caller has committed
a newer declaration or replaced the bind, that reference can no longer be
attested. The caller then ends the logical request with no lease effect and
sends a new logical request, with new sequences and the current reference,
under the rules for a new request.

**Refusals and fallback.** `classify_lease_refusal` maps
`stream-not-attested`, `stream-attestation-stale` and `attestation_required`
to `Retry`, so the existing permit keeps its original deadline while its
binding is current. Re-attestation is bounded to once per logical request per
stream. `StreamAttestationRefusal::caller_response` gives the caller's next
step from two facts (`StreamRefusalContext`):

- whether the caller attested the stream and has since committed no new
  declaration, replaced no bind and run no `machine.auth`;
- whether it already attested the stream again for this logical request.

| Refusal | Caller state | Next step (`StreamRefusalResponse`) |
| --- | --- | --- |
| `stream-not-attested`, or `attestation_required` with `stream_not_attested` | Attested the stream, nothing changed since | `PerOperation` |
| Any stream attestation refusal | Already attested again for this logical request | `PerOperation` |
| Any stream attestation refusal | Any other state | `AttestAndRetry` |

- **`AttestAndRetry`.** The caller attests the stream again, then retries the
  same logical request with a fresh outer nonce.
- **`PerOperation`.** The stream does not keep the attestation. A typical
  cause is a path that is not pinned despite the rules above.
  - The caller stops sending references on that stream for its lifetime.
  - It ends the logical request with no lease effect and sends a new logical
    request without a reference, using the per-operation pattern on that
    stream from then on.
  - It should also stop sending references on later streams of the same
    endpoint and transport until its endpoint or transport selection changes.

On a path that does not keep the attestation, these rules cost at most one
refused request per stream and no repeated attestation.

### Batched consumer acquires

`service_lease_batch.v1` (`LEASE_BATCH_CAPABILITY`) lets a consumer renew or
acquire the leases of several Services in one `LeaseAcquire`. Leases stay
per Service: each Service keeps its own grant, deadline, refusal and renewal
rule. Only the number of requests changes. The renewal schedule in
[Long Service leases](#long-service-leases) is unchanged. Every Service is
renewed at or before its own renewal time, idle Services keep being renewed,
and no rule depends on the consumer's own lifetime cap.

**Negotiation.** The authority advertises the capability in its signed
`info.get` capability list only while it decodes and answers batches.

- An authority that implements batches decodes requests with
  `PendingRequest::from_verified_envelope_batch` or
  `validate_unary_request_batch`. `PendingRequest::from_verified_envelope`
  and `validate_unary_request` keep refusing batches, so an authority that
  only updates its library does not accept them by accident.
- A routed endpoint advertises the capability only while every authority
  process that can receive the caller's requests implements batches. During a
  rolling upgrade it withholds it until the last one does.
- The caller sends a batch only after authenticating that support for the
  current endpoint, authority and epoch. Without verified support it sends
  exactly one Service per `LeaseAcquire`.
- After `Unbatch` (below), the caller sends single-Service requests to that
  endpoint until the endpoint, authority or epoch changes. Only then may a
  fresh signed `info.get` re-enable batches. Reading `info.get` again for the
  same endpoint, authority and epoch does not, so a routed endpoint that
  advertises support wrongly costs at most one refused batch per epoch.
- The capability version fixes the `lease.results` item form. An authority
  that advertises `service_lease_batch.v1` MUST NOT send an item result code
  or item field outside that version: `ok`, the M6 lease refusal codes and
  `publisher-not-ready`. A new item code or field needs a new capability
  version, which the caller opts into. A caller that receives an item it
  cannot decode treats the reply as `Unbatch` (below).

**Request.** A batch is a `LeaseAcquire` with 2 to 16 Services
(`MAX_LEASE_BATCH`), each with a distinct `ServiceRef`. It keeps the existing
M6 list form, strictly ordered by canonical bytes. All Services share the
request's Network, Service session, applied snapshot proof
(`snapshot_revision` and `snapshot_digest`), `consumer_seq`, optional
`max_lease_ms` and optional `stream_attestation`. A Node therefore sends one
batch per Network and session. A single-Service `LeaseAcquire` keeps its
exact bytes and meaning, and is answered with `LeaseResult` as before.

The bound of 16 covers the observed 10 consumed Services of a Node in one
request with room to spare. It keeps a batch inside one short authority
transaction, so a 2-vCPU authority does not hold its writer for an unbounded
list. It keeps a full reply to about 6 KiB. A consumer with more Services
sends `ceil(N / 16)` batches; a larger bound would save little beyond that.

**Reply.** A successful batch reply is `lease.results` (`MessageBody::LeaseResults`):
`{results: [lease_result, ...]}`.

- There is exactly one item per requested Service, in request order.
- Each item is the exact consumer `lease.result` body: Service, listener
  revision and digest, `grant_id`, `consumer_seq`, `remaining_ms`, `result`,
  snapshot revision and digest, and, on success, the publisher incarnation.
- A successful item carries its own grant and `remaining_ms`, so each Service
  gets its own deadline.
- A refused item has `result` set to its code, no grant, `remaining_ms` 0
  and no incarnation. An item may also carry `publisher-not-ready`, which a
  single-Service `lease.result` cannot.
- The reply has the normal correlation (request ID, outer nonce, NSD/Network,
  subject, runtime pair, epoch and session).

`validate_unary_reply` refuses the whole reply if any of these holds:

- it has the wrong count or order of items;
- an item names a different Service, listener, `consumer_seq` or snapshot;
- an item has a publisher form;
- an item uses a code that is not allowed;
- an item exceeds the request's ceiling.

A batch never receives a single `LeaseResult`, and a single-Service request
never receives `lease.results`.

**Undecodable and invalid items.** A signed, correlated `lease.results`
reply that answers each requested Service but is wrong about one of them is
reported apart from the other refusals, because a retry cannot cure it. An
item from a newer authority with an unknown code, or a malformed item, makes
the whole reply fail to decode. An item above the request's ceiling, or for
another Service, `consumer_seq` or snapshot, or items out of request order,
make it fail the later checks. A caller that kept batching would send the
same group again within the 30-second window, and an authority whose batch
path is wrong would answer the same way again. Up to 16 Services would stop
renewing and lapse, where single-Service requests confine the missing verdict
to the one Service whose result is wrong.

The caller MUST NOT accept the other items of such a reply. The reply is shown
to be wrong, so none of its items is a verdict: partial acceptance would trust
a reply the caller has just refused, and would need a rule for which checks
may fail per item and which ones taint the whole reply. Sending each Service
in its own single-Service request instead lets the existing single-Service
checks accept every correct answer and refuse only the wrong one, one round
trip later.

`validate_unary_reply` returns one of two errors when all of these hold:

- the request is a batch, and the reply envelope is authenticated and
  correlated as for any reply: pinned signer of the pending request, the
  request's recipient and outer nonce;
- the payload is canonical CBOR with a valid header of kind `lease.results`
  whose NSD, Network, subject, request ID, runtime pair, epoch and session
  equal the pending batch's;
- the body is exactly `{results: [...]}` with one entry per requested Service;
- the entries are wrong in one of these ways:
  - `ServiceControlError::LeaseBatchItem`: at least one entry fails the item
    decoder on its own, with an unknown result code, an unknown or missing
    field, a value of the wrong type or range, or a publisher,
    granted-refusal or request-level form;
  - `ServiceControlError::LeaseBatchReply`: every entry decodes, but an entry
    exceeds the request's ceiling (boxed `LeaseBound`), names a different
    Service, listener, `consumer_seq` or snapshot (boxed `Context`), or the
    entries are out of request order or repeat a Service (boxed `Message`).

`ServiceControlError::lease_batch_action` maps both to `Unbatch` and every
other error to `None`. A reply that fails any other check, such as a bad
signature, another signer, nonce, request ID or other header field, a
different item count, another body shape, a single `lease.result` or
non-CBOR bytes, is not `Unbatch`. It carries no verdict and is handled as an
unanswered request: batch support stays and the logical request is retried.
A forged or misrouted reply therefore cannot withdraw batch support, and an
`Unbatch` withdraws it only for the endpoint and epoch: it grants nothing,
extends no permit and fences no Service.

**Refusals.** One Service's refusal never fails the others.

- **Per Service.** The authority decides each Service separately and reports
  every Service-specific refusal as that item's result. The caller classifies
  each item's code with `classify_lease_refusal`, exactly as the same code in
  a single-Service reply, and applies the action to that Service only.
  `publisher-not-ready` in an item is the bare refusal: a batch never carries
  a successor head. A consumer that needs the carried head for a Service
  sends that Service in a single-Service request.
- **Request level.** A failure of the request's shared facts is one signed
  M6 Error for the whole batch. These are the encoding, the signer, the
  runtime, epoch or session, the stream attestation, and authority or storage
  availability.
  - The code must be one of `LEASE_BATCH_REQUEST_CODES`:
    `unsupported-version`, `unsupported-field`, `invalid-encoding`,
    `unauthorized`, `stale-runtime`, `stale-epoch`, `stale-session`,
    `runtime-recovery-required`, `storage-unavailable`,
    `authority-unavailable`, `counter-exhausted`, `scope-mismatch`,
    `stream-not-attested` and `stream-attestation-stale`. The two stream
    codes also require the batch to carry a reference.
  - The authority MUST answer every Service-specific outcome as that
    Service's item, even when it decides every Service the same way. This
    covers `stale-refresh`, `digest-conflict`, `stale-proposal`,
    `stale-snapshot`, `stale-listener`, `lease-expired`, `state-inconsistent`,
    `port-unavailable` and `publisher-not-ready`.
  - `validate_unary_reply` refuses a request-level Error with any other code
    for a batch. Such a reply carries no verdict and has no lease effect, like
    an uncorrelated reply, so one Service's refusal can never fence the other
    Services of the batch. `PublisherNotReady` never answers a batch.

  The caller classifies an accepted request-level code with
  `classify_lease_batch_refusal`:
  - `unsupported-field`, `unsupported-version` and `invalid-encoding` give
    `Unbatch`. The authority did not accept the batch form. The caller
    withdraws its verified batch support for the endpoint, keeps every permit
    to its original deadline, and sends each Service in its own
    single-Service request. If a single-Service request is refused with one
    of these codes, the normal `Fence` applies.
  - Every other code gives `Each(action)`, the action `classify_lease_refusal`
    gives for that code, applied to every Service of the batch.
  - A definite unsigned refusal of the request has no lease effect, as
    before, and the caller also handles it as `Unbatch`. This means an HTTP
    4xx status from the carrier; an authority without batch support answers a
    batch with HTTP 400.
  - A signed, correlated `lease.results` reply with an undecodable or
    invalid item gives `Unbatch` through
    `ServiceControlError::lease_batch_action`
    ([undecodable and invalid items](#batched-consumer-acquires)). The caller
    handles it as for the three codes above: every permit keeps its original
    deadline and each Service is sent again in its own single-Service request.
  - Only these statuses, the three signed codes above and an undecodable or
    invalid item trigger `Unbatch`. A timeout, a transport error or an HTTP 5xx status
    leaves batch support in place. The caller retries that logical request
    unchanged, as for any unanswered request.

**Idempotency and retries.** A batch is one logical request. It has one
`request_id` and one fresh, persisted `consumer_seq` from the scope/runtime
counter. A logical retry keeps the exact signed body, `request_id` and
original timing anchor, and uses a fresh outer nonce.

The authority keeps the existing per-Service replay record, the
(Service, consumer runtime, epoch) high-water `consumer_seq` with its request
ID and request digest. For a batch it computes the digest over the whole
canonical request and records it for every granted item. For each Service:

- A `consumer_seq` below that Service's high-water mark gives the item
  `stale-refresh`.
- An equal `consumer_seq` with a different request ID or digest gives the item
  `digest-conflict`.
- An equal `consumer_seq` with the same request ID and digest replays that
  Service's committed grant. The replay still runs the current checks, as for
  a single-Service replay.
- An item that was refused is not recorded, so a retry decides it afresh.

A retry therefore returns a complete `lease.results` reply. It contains the
replayed grants of the items committed earlier and fresh decisions for the
others. A request-level Error can follow committed items, for example a
storage failure after some items committed. The caller applies only the
classified action, and its logical retry replays those items.

**Applying results.** For each item the caller applies the rules of a
single-Service result for that Service:

- verify the publisher incarnation against the current applied snapshot;
- compute the deadline from the batch's original request anchor and the
  item's own `remaining_ms`;
- check custody and session.

**Aligning renewals.** Each Service keeps its own renewal time under the
existing schedule. A Service that needs its first lease is due immediately.
The caller MUST keep one logical request per Service at a time. A Service
with an unanswered logical request, including one waiting for a retry, stays
out of every new batch and every new single-Service request until that
request is answered or abandoned. Selecting it again would send a higher
`consumer_seq`. A late retry of the older request would then get
`stale-refresh`, which fences a permit that holds a newer valid grant.
The caller forms a batch only when the earliest Service of a group is due.
A group shares Network, session, applied snapshot, ceiling and stream
attestation reference. Every other Service of the group whose own renewal
time is within `LEASE_BATCH_WINDOW_MS` (30 seconds) of that moment joins the
batch early, earliest first, up to the bound (`select_lease_batch`).

- A Service is never held back past its own renewal time to wait for others.
- Joining early renews a Service before its time and never shortens a lease:
  each item's deadline follows from the batch's own anchor.
- The window equals the largest renewal delay. After one batch, every Service
  of the group therefore shares one renewal time, and later cycles need one
  request per group. A Service granted shortly before is renewed early once.
- A Service whose lease allows a shorter delay pulls the group's renewal
  forward. This is one request per its cycle instead of extra requests.
- The caller draws one jitter fraction per batch and applies it to each
  member's own `base_delay`, so members with equal delays stay aligned.

**Stream attestation and ceiling.** A batch carries at most one
`stream_attestation` reference and one `max_lease_ms`, which apply to every
Service. A stream attestation refusal is request-level and follows
[Once-per-stream runtime attestation](#once-per-stream-runtime-attestation)
for the whole logical request.

**Publisher refresh.** `ListenerReady` and `LeaseRefresh` stay single-Service.
Each carries a full per-listener proof, and a Node publishes far fewer
Services than it consumes. The measured load comes from consumer acquires.

### Lease renewal in the heartbeat

`service_lease_renewal.v1` (`LEASE_RENEWAL_CAPABILITY`) lets a runtime renew
every long Service lease it holds in its `node.heartbeat`, instead of sending
`lease.acquire` and `LeaseRefresh` requests for them. Leases stay per Service:
each keeps its own grant, deadline, refusal and fencing. `lease.acquire` stays
the issuance path. A renewal only extends a grant the caller already holds, so
openings, new grants and every item the authority cannot renew in place still
use it.

**Negotiation.** The capability follows the
[batch rules](#batched-consumer-acquires).

- The authority advertises it in its signed `info.get` capability list only
  while it decodes and answers renewal sections.
- A routed endpoint withholds it until every authority process that can
  receive the caller's heartbeats supports them.
- The caller verifies it for the current endpoint, authority and epoch.
- Renewal is defined for long leases only. The caller attaches a section only
  while it has also verified `service_lease_long.v1` and
  `service_runtime_bind.v2` and holds an accepted v2 declaration with long
  admission. `RenewalSupport::verified` and `RenewalSupport::enabled` apply
  these conditions.
- The capability version fixes the item codes and item form below. An
  authority that advertises `service_lease_renewal.v1` MUST NOT send another
  item code or field. A new one needs a new capability version.
- An authority that decodes nine-item heartbeats with this library but does
  not answer renewal sections MUST refuse them with HTTP 400, as an older
  decoder does. It MUST NOT answer them with a four-item receipt. Such a
  receipt gives the caller `Unrenew` and leaves that heartbeat's runtime
  renewal unapplied.
- One capability covers consumer and publisher items. An authority that does
  not renew publisher listeners in place answers every publisher item with
  `reproof`. Each listener then sends one `LeaseRefresh` per renewal cycle,
  as without renewal.

**Request.** A heartbeat with a renewal section is the nine-item
`NodeHeartbeatRequest`:

```text
[1, membership_scope, runtime_fence, heartbeat_request_bytes,
 udp_reachable, pair_transport, gateway_rtt, stream_attestation,
 lease_renewal]
```

Items 5 to 8 keep their meaning and may each be null in this form. A null
ninth item is refused, so the four-, seven- and eight-item forms stay the
unique encodings without renewal, and their vectors stay byte-identical.

| Value | Canonical form | Rules |
| --- | --- | --- |
| `lease_renewal` (`LeaseRenewal`) | `[renewal_seq, max_lease_ms, groups]` | `renewal_seq` is a positive u64, persisted per runtime and strictly increasing. The authority echoes it and neither orders nor refuses on it; the request ID correlates the receipt. `max_lease_ms` is exactly 120,000. `groups` has 1 to 64 entries (`MAX_RENEWAL_GROUPS`), strictly ordered by `network_id`. |
| group (`RenewalGroup`) | `[network_id_16, session_seq, snapshot_revision, snapshot_digest_32, consumers, publishers]` | One Network, its current Service session and its applied snapshot: the same sharing unit as a batch. `session_seq` and `snapshot_revision` are positive. A group has at least one item. |
| consumer item (`RenewalItem`) | `[service_lease_ref, grant_id_16]` | A held consumer lease. `grant_id` is the nonzero held grant. |
| publisher item (`PublisherRenewalItem`) | `[service_lease_ref, refresh_proof_digest_32, grant_id_16]` | A confirmed listener. `grant_id` is the nonzero confirmed grant. |
| `service_lease_ref` | `[service_ref, listener_revision, intent_digest_32]` | The fields of a `lease.acquire` Service entry. `service_ref` is the canonical M6 `ServiceRef` bytes, as in other account tuples. Its NSD is the heartbeat's NSD and its Network is the group's. `listener_revision` is positive. |

- `consumers` and `publishers` each have 0 to 256 items
  (`MAX_RENEWAL_GROUP_ITEMS`), strictly ordered by `ServiceRef`.
- A section has at most 1024 items in total (`MAX_RENEWAL_ITEMS`). The decoder
  checks each list's count against the remaining total before it allocates.
  A full section is about 110 KiB, well under the 1 MiB ceiling.
- A gateway sends one group per contribution Network on its home runtime's
  heartbeat. A Node sends one group for its Network.
- `refresh_proof_digest` is `ReadyProof::refresh_proof_digest`: the SHA-256 of
  the canonical `lease.refresh` body of the **latest** `LeaseRefresh` that the
  authority accepted for `grant_id` in the group's session. That is the
  refresh whose committed deadline is current. Every accepted refresh
  confirms and extends the same grant, and each has its own `refresh_seq`,
  which the digest covers.
  - The digest binds the listener, its installation and the applied snapshot
    without repeating them.
  - A publisher renews a listener in the heartbeat only while its current
    proof facts are those of that proof. Otherwise it sends `LeaseRefresh`.
  - After a lost `LeaseRefresh` reply, the publisher does not know which
    refresh the authority accepted last. Its digest can then differ, and the
    item gets `reproof`.
- The authority answers a publisher item `ok` only when all of these hold.
  Otherwise it answers `reproof`, or a refusal for a fencing outcome.
  - The digest equals the one it stored for the same runtime, session,
    `ServiceRef` and grant.
  - The item's `service_lease_ref` equals the proof's proposal: `service_ref`,
    `listener_revision` and `intent_digest`.
  - The proof's `snapshot_revision` and `snapshot_digest` equal the group's.

  The digest does not bind the grant or the publisher incarnation. They are
  bound through that stored association, and the heartbeat is signed by the
  runtime. A replayed digest, or one from another Service, therefore yields
  only `reproof`.

**Reply.** A receipt of a heartbeat with a section is the five-item
`NodeHeartbeatResponse`:

```text
[1, membership_scope, runtime_fence, heartbeat_response_bytes,
 lease_renewal_result]
```

The fifth item is present if and only if the request had a section. A null
fifth item is refused.

| Value | Canonical form | Rules |
| --- | --- | --- |
| `lease_renewal_result` (`RenewalResult`) | `[renewal_seq, groups]` | `renewal_seq` echoes the section's. One result group per request group, in order. |
| result group (`RenewalGroupResult`) | `[network_id_16, consumers, publishers]` | Echoes the group's Network. One result per request item, in order, in the same list. |
| item result (`RenewalItemResult`) | `[service_ref, code, remaining_ms, grant_id_or_null, publisher_incarnation_or_null]` | `service_ref` echoes the item's, as canonical M6 bytes. `publisher_incarnation` is `[runtime_id_16, generation]` with a nonzero ID and a positive generation. |

The item result echoes its `service_ref`, so the caller can check the Service
of every item, not only its position. `code` (`RenewalCode`) is one of:

| Code | Lists | Fields | Meaning |
| --- | --- | --- | --- |
| `ok` | both | `remaining_ms` 1 to 120,000; `grant_id` the held grant; for a consumer the publisher incarnation, for a publisher null | Renewed. The deadline is the heartbeat's **original request anchor** plus `remaining_ms`. |
| `acquire` | both | `remaining_ms` 0, both others null | The authority cannot renew the item in place: it holds no current entry, for example on the first renewal after an authority restart, or the outcome needs a writer, such as a carried successor head, a new publisher incarnation or session ownership stamping. |
| `reproof` | publisher | `remaining_ms` 0, both others null | The listener needs a `LeaseRefresh` now. |
| A Service-specific refusal code (`RENEWAL_REFUSAL_CODES`): `stale-session`, `stale-snapshot`, `stale-listener`, `stale-proposal`, `state-inconsistent`, `port-unavailable`, `lease-expired` | both | `remaining_ms` 0, both others null | Refused, as the same code in a `lease.results` item. |
| `publisher-not-ready` | consumer | `remaining_ms` 0, both others null | The bare refusal. A renewal never carries a successor head. |

Item codes are Service-specific: each is an outcome of deciding that one
held lease. `stale-session` is the outcome for the group's session, so the
authority answers it for every item of the group. No other code is an item
code.

- Codes about facts the whole heartbeat shares are not item codes: the
  encoding (`unsupported-version`, `unsupported-field`, `invalid-encoding`),
  the signer (`unauthorized`), the runtime and epoch (`stale-runtime`,
  `stale-epoch`, `runtime-recovery-required`), the stream attestation,
  availability (`storage-unavailable`, `authority-unavailable`), counters and
  scope.
- The authority checks those facts for the whole heartbeat, and their
  failures answer it as a heartbeat. A runtime, epoch or attestation failure
  is a signed Node liveness refusal. An unavailable store or authority is
  HTTP 503.
- An item that the authority cannot decide for such a reason after the
  heartbeat was admitted gets `acquire`. A refused `lease.acquire` then
  carries the request-level code.
- Codes of other operations are not item codes either: floor, report, port
  allocation, replay and enforcement codes. Neither are unknown codes.

**Validation.** `NodeHeartbeatResponse::receipt_for(bytes, pending)` decodes
the payload of an authenticated response and checks it against the retained
request in two steps.

1. The membership, runtime fence, request ID and features must decode and
   match the pending heartbeat, as for every heartbeat receipt. A failure, or
   a renewal result answering a request without a section, refuses the reply
   (`Err`). It is an unanswered heartbeat: no lease effect, and renewal
   support stays.
2. For a request with a section, the result must be present, decode and match
   the section (`RenewalResult::validate_for`). It checks:
   - `renewal_seq`, and the count, order and Network of every group;
   - the count, order and `ServiceRef` of every item, in its own list;
   - that each `remaining_ms` is at most the section's ceiling;
   - that an `ok` item names the held grant, and that the code and fields
     follow the table above.

   A result that is missing, undecodable or wrong gives
   `NodeHeartbeatReceipt::Unrenew`. A valid one gives
   `NodeHeartbeatReceipt::Accepted`.

A reply that gives `Unrenew` is still refused as a whole: the heartbeat stays
unanswered, and the receipt renews neither the runtime nor any item. The
caller MUST NOT accept the other items of a result shown to be wrong, as for
[invalid batch items](#batched-consumer-acquires).
`NodeHeartbeatResponse::validate_for` applies the same checks and refuses on
any failure.

**Applying results.** For each item of an accepted result the caller applies
`classify_renewal_item(code)`:

| Code | `RenewalAction` | Caller step |
| --- | --- | --- |
| `ok` | `Renewed` | Set the deadline from the heartbeat's anchor and the item's `remaining_ms`, keeping the later of the current and the new deadline. |
| `acquire` | `Acquire` | Keep the permit or listener validity at its current deadline. Send the Service in the next `lease.acquire` now; send a publisher listener in a `LeaseRefresh`. |
| `reproof` | `Reproof` | Keep the listener validity. Send its `LeaseRefresh` now. |
| refusal code | `Refused(action)` | Apply `classify_lease_refusal(code)` to that Service only: `RebindIfAttributable` for `stale-session`, `Fence` for every other item refusal. |

- The anchor is taken before the first transmit of the heartbeat. A logical
  retry keeps it.
- Before it applies an `ok` item, the caller checks the item as for a single
  `lease.result`. For a consumer it verifies the publisher incarnation
  against the current applied snapshot. It checks that custody and the
  group's session are current, and that the Service still holds the grant
  that the item names. If the Service has a newer grant, for example from a
  `lease.acquire` sent after the heartbeat, the item is ignored.
- A refused item affects its own Service only. For example, `stale-snapshot`,
  `stale-proposal` and `lease-expired` fence that Service. The other Services
  of the group and of the heartbeat keep their own results. As in
  `LEASE_BATCH_REQUEST_CODES`, a Service-specific code never answers more
  than its own item. When the group's session is not current, the authority
  answers each item of the group with `stale-session`, and each is classified
  as `RebindIfAttributable` as today.
- **Request-level outcomes are the heartbeat's own.** A signed Node liveness
  refusal (`runtime_rebind_required`, `runtime_conflict`, `authority_revoked`
  or `attestation_required`) answers the whole heartbeat. It is classified as
  today, and renews no item. Timeouts, transport errors and HTTP 5xx leave
  every deadline in place, and the heartbeat is retried unchanged.

**Idempotency.** A heartbeat retry keeps its exact bytes, request ID,
`renewal_seq` and anchor, with a fresh outer nonce. Applying a renewal keeps the
later of the current and the new deadline, so a late or duplicated receipt
cannot shorten a lease. A receipt superseded by a later applied heartbeat is
discarded, by the existing
[heartbeat receipt rule](#service-runtime-liveness). Its refusal items are
discarded with it. A new logical heartbeat takes a new request ID and a
higher `renewal_seq`.

A Service whose renewal has not been applied stays due. This holds whether
its section is unanswered, retried, refused at step 1, answered `Unrenew` or
discarded as superseded. Every later section carries the Service until a
result for it is applied, or until it leaves renewal by `acquire`,
`reproof`, a refusal or the safety net. Being in flight does not take a
Service out of later sections.

**Fallback (`Unrenew`).** The caller applies `Unrenew`
(`RenewalSupport::unrenew`) when one of these happens:

- an unsigned HTTP 4xx answers a nine-item heartbeat. An authority without
  renewal support answers 400. Any other 4xx counts too, including a proxy's
  413 or 429: it costs renewal only for that endpoint, authority and epoch;
- `receipt_for` returns `Unrenew`: a signed, correlated receipt lacks the
  result item, or its result is undecodable or does not match the section.

On `Unrenew` the caller withdraws renewal support for the endpoint, keeps
every permit and listener validity at its deadline, and renews by
`lease.acquire` and `LeaseRefresh` again. Renewal comes back only after the
endpoint, authority or epoch changes, through a fresh signed `info.get`.
Reading `info.get` again for the same endpoint, authority and epoch does not
restore it. Timeouts, transport errors and HTTP 5xx keep renewal support. A
receipt refused at step 1 above keeps it too, so a forged or misrouted reply
cannot withdraw it. `Unrenew` grants nothing, extends no permit and fences no
Service. The safety net below bounds the cost of any lost renewal.

**Held long leases.** A lease renews in the heartbeat while its last issued
lifetime is over 30 seconds (`MAX_LEASE_MS`, `renews_in_heartbeat`). The
issued lifetime is the `remaining_ms` of the last grant or renewal the caller
applied for it, by any path, measured from that reply's own anchor.

- A renewal that leaves the deadline unchanged still resets the issued
  lifetime. This happens when the later current deadline is kept.
- A lease issued for 30 seconds or less is not a held long lease. Examples:
  - a consumer capped by a publisher still on 30-second leases;
  - a grant shrinking toward the deadline of a publisher that went offline;
  - a runtime whose long admission was withdrawn.
- Such a lease stays out of every section and has no safety net. It keeps the
  short-lease schedule of [Long Service leases](#long-service-leases) through
  `lease.acquire` or `LeaseRefresh`.
- It joins sections again once a grant or refresh issues it more than 30
  seconds.

**Safety net (normative).** The safety net sends a held long lease's Service
in a `lease.acquire`, or its listener in a `LeaseRefresh`, once its renewal is
overdue. That is when less than its bound remains on the permit or listener
validity (`renewal_safety_net_due(remaining_ms, issued_ms)`).

The bound depends on the last issued lifetime (`renewal_safety_net_bound`):

```text
bound = min(60 s, issued - base_delay - 15 s)
base_delay = min(issued / 2, 30 s)
```

`base_delay` is the lease's renewal delay. The net therefore becomes due only
after the lease's renewal time plus a grace of 15 seconds
(`RENEWAL_SAFETY_NET_GRACE_MS`) have passed without an applied renewal. The
bound is at most 60 seconds (`RENEWAL_SAFETY_NET_MS`). A lost heartbeat
degrades to the acquire path, not to an expiry.

| Issued lifetime | Renewal time | Bound | Net due after |
| --- | --- | --- | --- |
| 30 s or less | short-lease schedule | none | never |
| 50 s | 22.5–25 s | 10 s | 40 s |
| 60 s | 27–30 s | 15 s | 45 s |
| 90 s | 27–30 s | 45 s | 45 s |
| 105 s to 120 s | 27–30 s | 60 s | 45–60 s |

The times count from the anchor of the last applied grant or renewal.

- Any applied grant or renewal resets the issued lifetime and the anchor. So
  the net does not fire again after a grant that is short by design, such as
  one capped by the publisher's deadline, a Stage 3 carry bound or the
  runtime admission.
- A grant shrinking to 0 keeps renewing on schedule and leaves the sections
  once it is issued 30 seconds or less. The net never fires while renewals
  are applied.
- A renewal section in flight does not make the net due before the bound,
  and does not hold it back after the bound. Both answers are then applied
  by the rules above.
- The net never cuts a permit early or extends one. It only selects the path
  of the next request.

**Scheduling (normative).**

- Each held long lease keeps its renewal time under the schedule in
  [Long Service leases](#long-service-leases), computed from its last
  applied grant or renewal.
- The caller attaches the section to the first heartbeat sent at or after
  the earliest renewal time of the runtime's held long leases. The section
  renews **every** held long lease of the runtime, so after one cycle all of
  them share one renewal time, as `select_lease_batch` achieves for batches.
  A lease issued shortly before is renewed early once. Renewing early never
  shortens a lease, because each deadline follows from that heartbeat's own
  anchor.
- The heartbeat cadence stays 10 seconds (`RUNTIME_HEARTBEAT_MS`). When the
  heartbeat timer would be more than 2 seconds
  (`RENEWAL_HEARTBEAT_LATENESS_MS`) late for a due renewal, the caller may
  send the heartbeat at the due time instead (`renewal_heartbeat_at`). The
  moved heartbeat replaces that timer slot: the next heartbeat is due
  10 seconds after it.
- A heartbeat without a due renewal carries no section, and keeps its four-,
  seven- or eight-item form.
- A Service with an unanswered `lease.acquire` stays out of every section
  until that request is answered or abandoned. Because the heartbeat
  carries no `consumer_seq`, a Service in an unanswered section may still be
  sent in a `lease.acquire`, for example by the safety net. Its grant check
  above then discards a late renewal of the older grant.

**Interactions.**

- **Batched acquires.** `acquire` items, the safety net and the acquires after
  `Unrenew` use `lease.acquire`, batched under `service_lease_batch.v1` when the
  caller has verified it ([Batched consumer acquires](#batched-consumer-acquires),
  `select_lease_batch`). The two capabilities are independent. `Unbatch`
  through `classify_lease_batch_refusal` or
  `ServiceControlError::lease_batch_action` withdraws batches only, and
  `Unrenew` withdraws renewal only. A heartbeat is never an `Unbatch` signal,
  and a `lease.results` reply is never an `Unrenew` signal.
- **Deadline bound on retry waits.** A heartbeat with a section is a consumer
  permit renewal for the [deadline bound](#reconnect-retry-and-rebind-jitter).
  The deadline its retries keep alive is the earliest of the runtime lease
  and the deadlines of the Services in its section. A Service whose heartbeat
  keeps failing moves to `lease.acquire` through the safety net, and that
  request's own retries then follow the bound.
  - For a lease issued for 105 seconds or more, this happens with 60 seconds
    left. That leaves 45 seconds before the last 15 seconds the bound governs.
  - For a lease issued for 60 seconds or less, it happens within those last
    15 seconds.
- **Authority restart and the grant bounds.** An `ok` item gives no Service
  more than an issued grant could get. Its lifetime is capped at the section's
  ceiling, the current runtime admission and, for a consumer, the committed
  deadline of the newest confirmed publisher grant or its Stage 3 carry
  bound. That is the bound stated in
  [Long Service leases](#long-service-leases). An authority keeps renewal
  state in memory. After a restart, which is an epoch advance, it answers
  every consumer item with `acquire`, and the caller carries each permit to
  its own deadline as in
  [Authority restart and permit continuity](#authority-restart-and-permit-continuity).
  A publisher `ok` is signed only after the extended deadline is committed,
  so the stored publisher deadline always equals the newest signed one.
- **Once-per-stream attestation.** The stream attestation reference keeps
  position 8. On an attested bound stream the nine-item heartbeat carries it,
  and on any other path the position is null and the per-operation pattern
  applies. The [attestation check](#once-per-stream-runtime-attestation) runs
  before any renewal. Its `attestation_required` refusal answers the whole
  heartbeat and renews nothing. After re-attestation the caller retries the
  same logical heartbeat, section included. After `PerOperation`, the next
  heartbeat is a new logical request without a reference, with its own
  `renewal_seq`.

**Code.** `LEASE_RENEWAL_CAPABILITY`, `MAX_RENEWAL_ITEMS`,
`MAX_RENEWAL_GROUPS`, `MAX_RENEWAL_GROUP_ITEMS`, `RENEWAL_REFUSAL_CODES`,
`RENEWAL_SAFETY_NET_MS`, `RENEWAL_SAFETY_NET_GRACE_MS`,
`RENEWAL_HEARTBEAT_LATENESS_MS`, `RenewalCode`, `RenewalAction`,
`classify_renewal_item`, `renewal_refusal_code`, `RenewalSupport`,
`renews_in_heartbeat`, `renewal_safety_net_bound`, `renewal_safety_net_due`
and `renewal_heartbeat_at` are in `nsshared_control::service`
(`service/lease_renewal.rs`), and
`ReadyProof::refresh_proof_digest` is on the M6 message type. The wire types
`LeaseRenewal`, `RenewalGroup`, `RenewalItem`, `PublisherRenewalItem`,
`RenewalResult`, `RenewalGroupResult`, `RenewalItemResult` and
`NodeHeartbeatReceipt` are in `nsshared_control::account::control`
(`reports/lease_renewal.rs`, `reports/node.rs`).

### Carried successor head

A `publisher-not-ready` reply to LeaseAcquire may carry the consumer's
successor head, so the refusal and the waiting state arrive in one signed
reply. The Error body is then exactly `{code: "publisher-not-ready",
successor}`, decoded as `MessageBody::PublisherNotReady`. `successor` is the
exact `snapshot.push` body `{snapshot_revision, snapshot_digest, content}` of
one complete schema 3 consumer snapshot, with the same content, digest and
scope checks as a stream SnapshotPush. No other Error code, reply kind or
request may carry it. A null or malformed `successor` is refused; an absent one
is the bare refusal.

- Negotiation: NSD includes a successor only for a Service session whose bound
  runtime holds the authenticated `service_successor_head.v1` capability
  (`SUCCESSOR_HEAD_CAPABILITY`) alongside `service_control.v1` and
  `service_snapshot.v3`. Older decoders refuse the field, so a runtime without
  the capability receives the bare refusal. The capability changes no other
  message.
- Signature: the Response envelope signature covers the whole payload,
  including the carried head. There is no second envelope, nonce or clock. The
  reply carries the refusal's normal correlation: request ID, outer nonce,
  NSD/Network, subject, runtime pair and epoch, and no session.
- Correlation (`validate_unary_reply`): the snapshot scope is the reply's
  subject, NSD and Network. Its revision is strictly greater than the
  LeaseAcquire `snapshot_revision`, the predecessor proof. Its route for the
  requested ServiceRef has `publisher_state` `waiting-successor`. A reply that
  breaks any of these rules is refused as a whole and never treated as a bare
  refusal.
- Stream equivalence (`carried_successor`): from the validated reply and its
  pending request, the consumer derives the SnapshotPush message on the
  acquire's exact context, including its `request_id` and `session_seq`. The
  derived message must match the accepted stream binding and NSD signer
  exactly as `validate_stream_event` requires, so a head for a superseded
  session is refused.

NSD producer obligations: the carried snapshot is a head of the requesting
consumer that is already committed when the refusal is decided, read by the
transaction that decides the refusal. When the refused proof's head is still
current, NSD first commits the consumer's waiting successor head (in a
separate projection transaction) and then decides the request again; it never
carries a head that exists only in the reply. The carried head is therefore
one the consumer's stream delivers unless a newer head supersedes it, so the
reply grants no visibility the recipient's stream would not.

Consumer obligations: verify the reply with `validate_unary_reply`, derive
the push with `carried_successor`, and then compare it with the current
applied head, as for a stream head.

- Older than the applied head: the head is ignored and the refusal still
  applies.
- Equal revision: the digest must match the applied head, and the head adds
  nothing.
- Newer: the consumer applies it through the normal SnapshotPush gates and
  ACK.

The consumer applies the refusal and an admitted head in one state
transition. It fences the refused lease and its forwarding permits, then
installs the waiting route and its grant floor before it evaluates another
opening. Its incarnation must differ from that of the refused proof's ready
route. As on the stream, a waiting route only holds openings; forwarding still
needs a Ready head, its ACK and a successful lease for that incarnation.

### Subscription binding

`PublicationSubscriptionRequest` ([publication](publication.md#request-tuple)) is exactly
`[1, subscriber_I, scopes, capabilities, public_ingress, boot_nonce,
attempt_counter, service_control]`. Inputs of any other arity, including seven
elements, are refused with no fallback. The `service_control` slot
(`ServiceControlBinding`) is null or exactly `[nsd_id, network_id,
runtime_generation, runtime_id, authority_epoch, session_seq,
session_request_id]`.

- Identifiers are M6 16-byte strings; the three counters are positive u64 values.
- `runtime_id` and `session_request_id` must each be nonzero, matching the M6
  `runtime_id` and `request_id` constraints. All-zero NSD and Network identifiers
  remain representable where the M6 codec permits them; this does not establish
  their authority.
- Canonical construction, decoding, authenticated subscription ingress and
  directly supplied stream bindings all apply the same identifier checks.
- The other seven fields keep their meanings as specified in
  [publication](publication.md#subscription-requests-and-stream-delivery).

The caller authenticates current contribution/source authority independently. It
persists a runtime, reserves a fresh `session_seq` and logical SessionOpen
`request_id` for each actual connection attempt, obtains admission, then sends
that exact accepted tuple. `session_request_id` is the accepted SessionOpen id, not
the envelope nonce or publication `boot_nonce`. Each stream binds one Network;
separate Networks use separate bound attempts. A null binding permits no M6
delivery. The authority compares the full tuple against its current persisted
admitted session and contribution before delivery. Ordinary publication authority
and versions remain independent; this slot grants no scope. Reconnect opens a new
session and retains replay observations and content floors.

### Stream events

The SSE event name is `service.control.v1`; data is URL-safe unpadded Base64 of a
complete signed `BootstrapEnvelope`. Response direction, operation, authenticated
NSD signer and mandatory Node recipient are checked. The payload is exactly one
SnapshotPush, PortCancel or PortQuery Message. No receipt or other body is
accepted. The event nonce is generated by NSD under the carrier replay rules;
there is no pending unary nonce correlation. The signed subscription can opt
into [early Service replay](publication.md#early-service-replay) on the shared
stream.

`validate_stream_event` compares NSD/Network, subject, runtime, epoch and session
against the accepted stream binding (`StreamExpectation`) and exact authenticated
authority/subject. Consumers additionally compare retained current
contribution/source ownership. For SnapshotPush they compare persistent snapshot
revisions/digests and apply the M6 application/ready rules; a snapshot or ACK
never grants a lease.

### Reverse operations

NSD retains each reverse operation's `request_id` and exact proposal under the
current session. The Node compares it against persisted proposal/ownership state,
durably handles cancel or reads query state, then sends a unary PortResult for
cancel or PortQueryResult for query, using a fresh Node outer nonce.
`validate_reverse_result` compares the retained operation with every answer
proposal field and its `request_id`, NSD/Network, subject, runtime, epoch and
session. Its empty receipt echoes this new unary nonce. An unsolicited PortResult
uses a Node-produced `request_id` and requires the consumer's known proposal.

Cancel delivery and receipt are never termination proof: the consumer checks the
durable terminal floor and pinned lifecycle rules. Contribution withdrawal or
replacement fences pending requests and streams; source binding epochs and
generations ([publication](publication.md#source-binding)) are never substituted for M6 epochs or
generations. Original report ownership and bytes are unchanged. Receipts, content
ACKs and cancel delivery never grant readiness, termination or lease authority.

Authentication, clocks, replay observations and accepted stream facts are caller
supplied. Source contribution custody, persistence, content floors, persistent
proposal and lease timing checks are consumer work. Errors are reported as
`ServiceControlError`.

## Code and vectors

Code, in `crates/nsshared-control/src/account/control/` with public items at
`nsshared_control::account::control`:

| File | Contract |
| --- | --- |
| `bootstrap.rs` | `BootstrapDiscovery`, `BootstrapEndpoint`, `ConfidentialCarrier`, `EnvelopePins`, `ControlBoundary`, `validate_control_input`, boundary constants, `BootstrapError` |
| `envelope.rs` | `BootstrapEnvelope`, `VerifiedEnvelope`, `EnvelopeDirection`, `EnvelopeExpectation`, clock and replay constants |
| `methods.rs` | Operation and endpoint path constants |
| `exchange.rs` | `MembershipScope`, `RegistrationRequest`, `RegistrationAcceptance`, `compare_registration_acceptance`, `AuthenticationRequest`, `RegistrationCondition`, `AuthenticationSourceScope`, `AuthenticationResponse`, `InformationRequest`, `InformationResponse`, `ExchangeError` |
| `machine_token.rs` | `MachineClaims`, `TokenAudience`, `MachineTokenHeader`, `RsaJwk`, `JwkSet`, `QualifiedKeySet`, `KeySetOwner`, `StoredKeyPins`, `qualify_key_set`, `qualify_owned_key_set`, `machine_refresh_needed`, `TokenError` |
| `reports.rs` | `ControlReportOperation`, `HeartbeatRequest`, `HeartbeatResponse`, `GatewayReport`, `GatewayCertificateObservation`, `GatewayReportResponse`, `MaterialStatusResponse` |
| `reports/component_report.rs` | `ComponentReport`, `RelayCapability`, `RelayAdmissionMode`, `RelayDeploymentMode`, `COMPONENT_GIT_SHA_BYTES`, `MAX_COMPONENT_VERSION_BYTES`, `MAX_COMPONENT_REPORT_JSON_BYTES`, `MAX_COMPONENT_REPORT_BYTES` |
| `stream_attestation.rs` | `StreamAttestation`, `AttestedRuntime`, `CurrentBind`, `StreamAttestationRefusal`, `StreamRefusalContext`, `StreamRefusalResponse` |
| `reports/node.rs` | `NodeRuntimeFence`, `NodeHeartbeatRequest`, `NodeHeartbeatResponse`, `NodeHeartbeatReceipt`, `NodeDisconnectRequest`, `NodeDisconnectResponse`, `NodeReportContext`, `NodeReportError` |
| `reports/lease_renewal.rs` | `LeaseRenewal`, `RenewalGroup`, `RenewalItem`, `PublisherRenewalItem`, `RenewalResult`, `RenewalGroupResult`, `RenewalItemResult` |
| `signed_request.rs` | `SignedAccountRequest`, `SignedUrlScope` |
| `route_command.rs` | `RouteCommand`, `RouteAction`, `RouteReceipt`, `RouteOutcome`, `RouteResponse`, `CommittedSelection`, `RouteDecision`, `decide_route_command`, `RouteError` |
| `node_l3_status.rs` | `NodeL3StatusRequest`, `NodeL3StatusKey`, `NodeL3Status`, `NodeL3StatusContext`, `NodeL3StatusResponse`, `node_l3_event_digest` |
| `service_control.rs` | `ServiceControlBinding`, `PendingRequest`, `UnaryReply`, `StreamExpectation`, `validate_unary_request`, `validate_unary_request_batch`, `validate_unary_reply`, `carried_successor`, `validate_stream_event`, `validate_reverse_result`, `ServiceControlError` |

Signature domains are at `nsshared_control::account::domains`
(`ACCOUNT_REQUEST_DOMAIN`, `ACCOUNT_RESPONSE_DOMAIN`, `SOURCE_BINDING_DOMAIN`).
Kind 1 service floor values are in `crates/nsshared-control/src/account/families/edge/declaration.rs`
(`nsshared_control::account::edge`); M6 messages and `domain_digest` are at
`nsshared_control::service`. That module also has the batched-acquire items:
`LEASE_BATCH_CAPABILITY`, `MAX_LEASE_BATCH`, `LEASE_BATCH_WINDOW_MS`,
`MessageBody::LeaseResults`, `classify_lease_batch_refusal`
(with `ServiceControlError::lease_batch_action` for undecodable and invalid
items),
`LeaseBatchRefusalAction`, `LEASE_BATCH_REQUEST_CODES`,
`is_lease_batch_request_code` and `select_lease_batch` (`service/lease_batch.rs`,
tested by `service::lease_batch`).
The [heartbeat renewal](#lease-renewal-in-the-heartbeat) items are in
`service/lease_renewal.rs`: `LEASE_RENEWAL_CAPABILITY`, `MAX_RENEWAL_ITEMS`,
`MAX_RENEWAL_GROUPS`, `MAX_RENEWAL_GROUP_ITEMS`, `RENEWAL_REFUSAL_CODES`,
`RENEWAL_SAFETY_NET_MS`, `RENEWAL_SAFETY_NET_GRACE_MS`,
`RENEWAL_HEARTBEAT_LATENESS_MS`, `RenewalCode`, `RenewalAction`,
`classify_renewal_item`, `renewal_refusal_code`, `RenewalSupport`,
`renews_in_heartbeat`, `renewal_safety_net_bound`, `renewal_safety_net_due`
and `renewal_heartbeat_at`, with `ReadyProof::refresh_proof_digest`.

Vectors are produced independently by the Python producers in
`tools/vectors/nsvec/producers/control/account/` and consumed by Rust tests
without using Rust output as producer input.

| Test module | Vectors | Coverage |
| --- | --- | --- |
| `account::control::envelope` | `crates/nsshared-control/tests/vectors/account/control/envelope.vec` | Discovery and carrier bytes, signatures, expected pins/order/payload/authority, explicit decisions, trust downgrade refusals |
| `account::control::bootstrap_origins` | (inline) | Invalid IDNA origin refusal |
| `account::control::exchange` | `crates/nsshared-control/tests/vectors/account/control/exchange.vec` | Exchange tuples, registration acceptance comparison, signed source binding in responses, machine claims, audience, refresh, key selection and pin ownership |
| `account::control::reports` | `crates/nsshared-control/tests/vectors/account/control/reports.vec`, `crates/nsshared-control/tests/vectors/account/edge/routing.vec` | Report tuples, receipts, kind 1 floor outcomes, usage and material correlation |
| `account::control::reports::component_report` | (inline) | Exact JSON, optional and null fields, shape and bound refusals, the derived size limit |
| `account::control::reports::node_liveness_refusal` | `crates/nsshared-control/tests/vectors/account/control/node-liveness-refusal.vec` | Signed refusal bytes, closed code/reason combinations, status/nonce/trust checks and complete request correlation |
| `account::control::reports::node_liveness` | `crates/nsshared-control/tests/vectors/account/control/node-liveness.vec` | Independent Node request/response bytes, gateway separation, typed shape and trusted-context refusals, exact receipts |
| `account::edge::auth` | `crates/nsshared-control/tests/vectors/account/edge/auth.vec` | Pending/current auth configuration dependency correlation and private configuration refusals used by material status |
| `account::realm::claims` | `crates/nsshared-control/tests/vectors/account/realm/claims.vec` | `SignedAccountRequest` and `SignedUrlScope` inputs and refusals |
| `account::publication::source_selection` | `crates/nsshared-control/tests/vectors/account/publication/source-selection.vec` | Route command fence (`source_selection_fence`), pending registration, Equal and nodes/egress authentication in one Network including swapped-scope and swapped-realm refusal, exact clear target and source request namespace |
| `account::control::node_l3_route_admission` | `crates/nsshared-control/tests/vectors/account/control/node-l3-route-admission.vec` | Mapped selection versus direct host permission |
| `account::control::node_l3_status` | `crates/nsshared-control/tests/vectors/account/control/node-l3-status.vec` | Signed event digest bytes, canonical reports, exact receipts, replaced-source and same-version/different-event fencing, rejection, authenticated FetchFailed denial and complete-empty removal |
| `account::control::service_control` | `crates/nsshared-control/tests/vectors/account/control/service-control.vec` | Exact bytes for two Networks (`contribution_network_sessions`), receipts, failures and bootstrap results, singleton leases, carried successor heads, reverse operations, encoding, bounds, cross-Network and stale-session refusals, stream attestation references and refusals, batched acquires and `lease.results` replies, including which refused replies are `Unbatch` and the refusal each would otherwise get (`batched_lease_requests`, `batched_lease_replies`) |
| `account::control::stream_attestation` | `crates/nsshared-control/tests/vectors/account/control/stream-attestation.vec`, `crates/nsshared-control/tests/vectors/account/control/service-control.vec`; Rust-only tables | Vectors: eight-item heartbeat bytes and refusals, `attestation_required` refusals and their correlation, references in lease requests. Rust-only tables (no wire item): the stream check matrix, the stream record and the bounded re-attestation and fallback rule |
| `account::control::lease_renewal` | `crates/nsshared-control/tests/vectors/account/control/lease-renewal.vec`, with the legacy forms of `node-liveness.vec` and `stream-attestation.vec`; Rust-only tables | Vectors: nine-item requests in every valid shape, every bound at and over its limit, order, missing, extra and swapped items; five-item responses with every item code and field rule; receipts against their retained request (`accept`, `unrenew`, `refuse`), including a ceiling breach, a result without a section and a section without a result; item code classification per list, with the request-level codes refused as item codes; the safety-net bound per issued lifetime; the publisher proof digest. The legacy four-, seven- and eight-item forms re-encode byte for byte. Rust-only tables: encoder bounds, `RenewalSupport`, the safety net for 30, 50, 90 and 120 s grants, a grant shrinking to 0 and lost heartbeats, and the heartbeat schedule |

The route command fence sequence uses a labelled authority with the same full
source I, K and derived addresses across sources A and B: register a pending
gateway with no contribution and accept A as nodes authority in its enrollment
Network (Equal keeps that scope); authorize a contribution in that same Network,
then authenticate independently for nodes and egress with the exact pending
selector and nonce, retaining both bindings; refuse swapped scope or realm,
requests missing the selector, missing or mismatched bindings and wrong
correlation for both operations; select and clear A's route; replace only
contribution/generation with B and select B's route; refuse A's delayed signed
success at a higher per-key version; replay A's clear before and after restoring
immutable receipts and current selection from canonical bytes, keeping A's
receipt and leaving B intact; accept the current B publication. Variants refuse
wrong request, boot/attempt or poll context, wrong profile, missing binding,
gateway-ID and carrier-credential fields.

## Ordinary Node device posture

`NODE_POSTURE` (`node.posture`) is a distinct `ControlReportOperation::NodePosture`
operation in the existing signed confidential control carrier, available
unconditionally from `v0.8.0`. It is independent of `node.heartbeat`; existing heartbeat,
disconnect and observation tuples retain their bytes.

`NodePostureRequest` is exactly `[1, membership_scope, runtime_fence, request_id,
snapshot]`. Membership and runtime fence use the same tuples and validity rules
as Node liveness. `request_id` is a 16-byte string, unique for each pending exact
snapshot. There is no machine id. `NodePostureSnapshot` is exactly:

`[os, os_version, arch, client_version, hostname, disk_encryption, uptime_seconds,
local_ips]`.

The first five fields are UTF-8 strings, each at most 1024 bytes; empty strings
remain explicit collected values. `DiskEncryptionStatus` is exactly the text
`encrypted`, `unencrypted` or `unknown`. Uptime is an unsigned 64-bit number of
seconds. The complete local IP list has at most 256 entries, each a valid IPv4 or
IPv6 literal of at most 45 bytes. Supplied spelling, order and duplicates are
preserved. An empty list explicitly replaces the previous addresses. The request
is a complete snapshot, never a partial update. Strict canonical CBOR, exact
arity, the existing overall account byte bound and typed `AccountError` refusals
apply. In-memory bounds violations return `Bounds`; decoding oversized fields or
lists returns `Cbor`; invalid literals and unknown enum values within the text
bound return `Field`.

The ns platform collector produces the facts. Accepted registration and source
custody supply the membership scope; the accepted service runtime supplies the
fence. `NodeReportContext::validate_envelope` verifies the signed request and
compares signer, recipient and membership with persisted enrolled Node and NSD
identities, returning typed `NodeReportError` refusals. The generic report
validator refuses this operation without that context. NSD additionally checks
current source custody and runtime freshness, resolves the internal Node from
that authority, and commits through its existing posture store transaction and
topology notification before emitting a receipt. Client version maps to stored
`nsn_version`; NSD supplies `reported_at` at commit. Client facts neither select
an internal machine id nor grant policy or route admission by themselves.

`NodePostureResponse` is exactly `[1, membership_scope, runtime_fence,
request_id]`. The signed Response uses the existing trust, recipient, direction,
operation and pending envelope nonce checks. `validate_for` compares both scope
identifiers, all three fence fields and the request id with the retained sent
request. Senders retain the exact snapshot under that unique id and only mark
it delivered after the matching receipt. The receipt acknowledges only that
snapshot, never a later sample; missing or mismatched receipts acknowledge
nothing. It does not renew a runtime or establish current posture freshness.

Collection and reporting retain their independent periodic/triggered cadence;
they are not attached to every heartbeat. Missing, stale or nonmatching posture
continues to deny posture-conditioned policy through the existing evaluator.

The implementation is `reports/node_posture.rs`; tests in
`account::control::reports::node_posture` consume independent Python-produced
`account/control/node-posture.vec` fixtures for complete and empty snapshots,
each encryption value, exact boundaries, typed refusals, authenticated context
and each receipt correlation field.

## Historical shared registration recovery

During transition, `machine.registration_receipt.v1` retains its legacy
named-field carrier, locators and signing rules. Its adapter and the shared
receipt exchange carry the same pure versioned recovery contracts.

`RegistrationRecoveryQuery` is exactly `[1, operation_id, membership_scope,
request_digest]`: operation is the existing nonzero 16-byte approved operation,
membership scope is the existing `[nsd_id, network_id]` pair, and digest is
SHA-256 of the complete canonical `RegistrationRequest` bytes, including the
credential and lifecycle. `RegistrationRecoveryAttachment` is exactly
`[1, canonical_query_bytes, original_canonical_acceptance_bytes]`. Versions,
arity, lengths, canonical integers and trailing bytes are checked strictly.
Existing request and acceptance encodings are unchanged.

NSD's original registration transaction produces the attachment from the
approved device operation and exact authorized request. It must atomically
retain the original signed acceptance with enrollment, source allocation,
old-source retirement and grant consumption, and return those persisted bytes
on first response and exact recovery. A historical result without those bytes
cannot be repaired by signing today's source. The existing named-field adapter
compares the authenticated installation and query against the immutable result.
Activation generation and credential incarnation are facts of the original
receipt result and its current-authority comparison.

The ns pending replacement plan retains each approved operation, canonical
request, unchanged committed binding, lifecycle authorization, pinned NSD
issuer, exact source custody tuple and epoch/generation floors independently of
the response. `RegistrationRecoveryExpectation` supplies those inputs.
`validate` compares operation, NSD/Network, digest, enrollment including identity
and WireGuard key, capabilities, profile and the lifecycle decision using the
same comparisons as the original exchange. It verifies the original source
signature against the retained issuer and compares recipient, realm, nodes
scope, profile, source Node, contribution, epoch and generation exactly, while
refusing values below either retained floor. A response cannot supply its own
expected issuer or baseline. No floor is lowered to accept historical bytes.

The receipt transport is authenticated separately against the independently
pinned issuer and staged installation. A recovery query has a fresh transport
nonce; it is never compared to the original registration nonce by these pure
validators. The original source signature has no transport nonce. A fresh outer
signed receipt does not refresh the original source binding. The attachment
establishes historical acceptance only: NSD separately observes current custody,
account activation and credential authority; ns requires that fresh observation
for every Network and rechecks unchanged local baselines before publishing the
one staged identity and all accepted records together. Lookup absence alone
does not establish nonacceptance or authorize reenrollment.

Independent Python recovery vectors are appended to the existing exchange
fixture through `registration_recovery.py`; Rust consumes original signed bytes
without re-signing. The account feature remains an unstable opt-in public
surface; default-feature compatibility is checked through the existing semver
entry point.


## Shared registration receipt exchange

`machine.registration_receipt.v2` is a confidential unary operation on
`/api/v1/control`, using the normal signed M6 `BootstrapEnvelope` on HTTPS,
Noise or QUIC. NSD advertises the exact operation string as a capability in its
signed `info.get` only while it serves the shared route. A client selects the
shared route using authenticated information from the pinned NSD. During
transition the legacy route remains independently available to old callers.
A refusal on the shared route does not authorize a retry on the legacy route.

The payloads use schema 1 canonical CBOR arrays. The version of the operation
distinguishes the shared exchange from the predecessor carrier.

- `RegistrationReceiptRequest` is `[1, canonical_query_bytes]`. The nested
  `RegistrationRecoveryQuery` contains the exact original operation ID,
  membership and request digest. The request carries neither the original
  enrollment grant nor a current bearer. The installation for that operation
  signs the request, with a mandatory recipient equal to the independently
  pinned NSD key. The query's NSD ID must be the configured NSD UUID in its
  exact 16-byte order. The operation and Network IDs are the nonzero 16-byte
  values of the old canonical uppercase ULIDs. The request uses a fresh
  nonzero nonce under the normal carrier clock and replay rules.
- `RegistrationReceiptResponse` is
  `[1, canonical_attachment_bytes, condition, account, current_authority, consumed_at, checked_at, recovery_expires_at, kind, machine_id]`.
  The attachment is the persisted `RegistrationRecoveryAttachment`, including
  the byte-exact original signed acceptance. It supplies the original operation,
  NSD and Network and the accepted installation and WireGuard peer key.
  `condition` is the original `RegistrationCondition` with the exact Node ID,
  credential incarnation and activation generation. The response is signed by
  the same NSD key to the request's installation and echoes the request's nonce.
- `kind` is the original registered machine kind (0 Connector, 1 Gateway).
  `machine_id` is the original public machine locator, a nonblank text string
  of at most 256 UTF-8 bytes without control characters. Both are copied
  from the consumed outcome and signed by the outer envelope. The client
  compares kind to the local approval flow and compares the public ID exactly
  when it has an independent ID for the approved machine. On first enrollment
  or replacement the NSD-assigned ID may be unknown until the receipt. The
  shared `explicit-gateway-profile` is valid for both machine kinds.
- `account` is `[owner_user_id, account_identity]`. A Directory Account uses
  `[0, identity]`. A Local Account uses `[1, network, user]` with
  `network` equal to the receipt Network and `user` equal to `owner_user_id`.
  All identifiers here are nonzero 16-byte values. The owner slot remains
  independent of a Directory identity.
- Times are unsigned Unix seconds. `consumed_at <= checked_at < recovery_expires_at`.
  The producer copies the original consumption and exclusive recovery deadline
  from the existing receipt result, preserving the post-consumption retention
  window. `checked_at` is the time of the separate authority observation and
  must be within 120 seconds of the signed response timestamp. The carrier
  clock rule applies independently. The receiver requires
  `now < recovery_expires_at`.

NSD looks up the consumed operation by ID and authenticated installation,
compares the stored query exactly and checks the immutable outcome against
the attachment, including the committed installation, peer key and Network.
The producer copies the stored kind and public ID independently of the profile.
Both routes can read the same record and attach the same original bytes. NSD evaluates the
current-authority flag for that exact outcome using the existing registration,
Account, activation, credential and custody checks. A missing record, missing
attachment, mismatched proof or expired history is refused. A revoked or
superseded registration may still return its authenticated original result
within the recovery window with `current_authority = false`. The exchange
performs no registration, reactivation, credential issuance or source
allocation. Absence or refusal does not prove that registration never committed.

`RegistrationReceiptResponse::from_envelope` correlates the reply with the
sent request and independently retained operation and registration. It verifies
both the pinned NSD's outer signature and the original source signature.
`RegistrationReceiptAcceptance::Retained` compares the original acceptance
exactly, including the source signature.

`RegistrationReceiptAcceptance::Recover` uses the staged request and any
accepted predecessor independently kept in the durable plan. Initial
enrollment requires the Initial decision. A capability update requires the
same binding, the Equal decision and absent lifecycle. Identity replacement
requires the approved lifecycle to link the predecessor and staged successor
bindings and the acceptance to carry the IdentityReplacement decision. The
staged successor signs its lookup. The signed source must bind the same
NSD, the staged installation as recipient and source Node, and the exact
Network, nodes scope and profile. The contribution and both counters are
nonzero. With a predecessor, the source epoch and generation must each
meet the corresponding predecessor floor. A replacement contribution must
differ from the predecessor contribution. The freshly allocated contribution
and generation come from the verified original receipt and are not expected
inputs. The exact-source `RegistrationRecoveryAttachment::validate` remains
available to callers that independently know the complete source tuple.

Only the authenticated and correlated receipt exposes `current_condition`.
At custody use the carrier timestamp must still be within 60 seconds of the
actual decision time, the recovery deadline must still be in the future,
and the separate current-authority observation must be positive. Decoded
wire history and stale or revoked observations grant no current condition.
The caller still checks unchanged local baselines, Account continuity, the
original approval deadline and the transition's condition rules. The current
condition is a comparison token for subsequent admission.

### Account continuity across versions

The comparison is **normalized equivalence**. Decode the retained predecessor
Account CBOR descriptor using its existing named-map layout. The Directory
variant is a map with exactly `kind = "Directory"` and `identity`. The Local
variant has exactly `kind = "Local"`, `network` and `user`. Require the retained
registration's separate `owner_user_id` as well. Translate each canonical
nonzero uppercase ULID to its 16-byte big-endian value with no aliases.
Compare the owner, variant and every identifier exactly to the new Account
context. For Local, also require the same membership Network and owner.
Different variants, owners, Directory identities, Local Networks or users
are distinct. The shared receipt never supplies the expected predecessor
context. On restart the comparison uses the previously retained Account.
Keep the predecessor journal bytes readable by the old binary for rollback.

Independent Python vectors cover both Account variants, signed capability
advertisement, fresh and retained history, lost response, capability update,
identity replacement, expiry, revocation and carrier or proof disagreement.

## Private ordinary NodeRecord submission

`node.record.report.v1` carries an existing ordinary Node's signed root record
through its confidential authenticated control channel. It does not publish to
the Quick registry, replace a Network-derived relay record, grant membership,
or authorize any packet or route.

The canonical request is the seven-item array
`[1, membership_scope, node_binding, registration_condition, signed_source_bytes,
node_runtime_fence, root_record_bytes]`. Nested scope, binding, registration,
source and runtime forms are the existing canonical contracts. The complete
request is at most65,536 bytes; the source and root record also retain their
independent existing bounds. The root record is an unchanged signed NodeRecord
and must have exactly the accepted root identity, WireGuard key and record
generation. Its relay list is empty. Source scope is `nodes`, with the exact
Network, recipient and source-node identity. Decoding verifies the root record's
signature and canonical encoding. Context validation verifies the source
signature against independently retained NSD trust.

Request envelopes require the exact operation, full enrolled Node signer,
mandatory expected NSD recipient and a nonzero nonce, in addition to ordinary
pinned carrier, time and replay checks. Decoding or source self-consistency does
not establish current authority. The NSD consumer must independently verify the
current exact enrollment, registration incarnation, activation, source and bound
runtime at its serialized admission cut, check record freshness and reuse the
existing retained-record replay/conflict ordering. Failed, stale or uncertain
admission must not clear retained evidence or manufacture an access grant.

The receipt is `[1, request_digest]`, where the digest is SHA-256 over the ASCII
domain `ns.node.record.report.v1`, one zero byte, and every canonical request
byte. The server commits the submitted evidence before signing a receipt.
Consumers verify the pinned NSD signer, exact operation, mandatory Node
recipient, pending nonzero nonce and complete pending-request digest, then
recheck their current local attachment. A receipt acknowledges persisted
submission only; it does not imply current peer eligibility, resolved conflict,
policy enforcement, listener readiness or usable payload.

The producer reuses its durable root record owner and renews/report records
without waiting for the peer collection that this evidence enables. The
Network-specific derived signer, registry record, relay authorization and DATA
path remain independent. Product producer/consumer integration and real E2E
qualification are required beyond this pure shared contract.

## Relay payload custody report

`node.relay.custody.report.v1` is an additive Network evidence operation over the
existing confidential Node control carrier. Its frozen request, receipt, explicit
qualification outcomes, digest/signature domains, bounds, replay semantics and
consumer persistence/rollout obligations are specified in
[the stage-one interface](../../../interface.md). Support is negotiated with
`relay_payload_custody_v1`; cohort activation is independently durable. The private
root record report, Network proof/record encodings, directory bindings and schema-3
rosters are unchanged. Reusable signed acquisition and lost-response retry
transcripts are available from `nsshared_testkit::relay_custody`.
