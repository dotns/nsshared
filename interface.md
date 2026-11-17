# Relay payload custody: frozen stage-one interface

Status: implementation contract for custody acquisition and NSD projection, 2026-11-17.
The approved design and owner selections govern this document. Stage two adds an
independent relay deadline; it is outside this contract. No nsgw change is required
or authorized here. Existing schema-3 signed rosters remain unchanged. If all NSD
publishers stop, a cached roster does not independently enforce an ordinary Node's D.

## Source baseline

Fresh SSH clones of `https://internal.example.invalid/<repository>.git`, main:

| Repository | Commit |
| --- | --- |
| nsshared | `60746d80a8938877ca2d26b191a2065315032d25` |
| nsd | `1585e2633236966433ee719b365d6a397ef7008c` |
| ns | `9431554ce717cae89394f62a285466286a7af101` |

Relevant current paths: nsshared `crates/nsshared-control/src/account/control/`,
`account/publication/{envelope,source_binding}.rs`,
`account/families/relay/directory.rs`, and
`crates/nsshared-identity/src/{record.rs,record/network.rs}`; NSD
`crates/nsd-api/src/envelope/{control_reports,node_record_report}.rs`,
`crates/nsd-store/src/repositories/{service_control/node_record_report,roster_history,machine/relay_admission}.rs`,
`crates/nsd/src/account_relay_admission.rs`, and
`crates/nsd-api/src/node_l3_producer/{prepare,payload}.rs`; ns
`crates/network/control/src/auth/heartbeat/shared/private_record.rs`,
`crates/ns-runtime/src/account_relay_v2/{network_runtime,store}.rs`, and
`crates/ns/src/engine/memberships/`. These paths supersede the older design's
`nsd/src/service_control` route location.

## Shared operation and encoding

Exports live in `nsshared_control::account::control`:
`RELAY_CUSTODY_REPORT = "node.relay.custody.report.v1"` and
`RELAY_PAYLOAD_CUSTODY_CAPABILITY = "relay_payload_custody_v1"`.
Both peers advertise the capability in their existing authenticated capability
sets (InformationResponse/enrollment and RuntimeDeclarationRequest/subscription).
NSD exposes ingestion support independently of cohort activation. A client sends
v1 only after authenticated server support; capability absence preserves today's
behavior without claiming custody. Unknown operation, schema, outcome, or reason
must never decode as acceptance. There is no v1 root-record fallback for this data.

Canonical CBOR uses definite arrays, shortest unsigned integers, exact byte widths,
no extra fields, no trailing bytes and no normalization. `bstr(X)` means the exact
canonical encoded bytes of X as one byte string. All IDs are 16 bytes and nonzero;
identity/WireGuard keys are 32 bytes; digests are 32 bytes; signatures are 64 bytes.
Reused objects keep their existing encodings and validation, including
MembershipScope's two raw IDs, NodeBinding's independent generation,
RegistrationCondition and NodeRuntimeFence. NetworkIdentityProof,
NetworkNodeRecord and SignedDirectoryBinding are unchanged. The derived record's
generation is independent of the root binding generation. NodeRecordReportRequest
v1 remains strictly root-only with an empty relay list.


For byte-level interoperability, the reused signed forms are:
`NodeBinding = [identity_version, identity_b32, wg_key_b32, generation]`
(the first field is a positive membership identity version, not a CBOR schema tag);
`SignedSourceBinding = [bstr(source_content), signature_b64]`, where source_content
is `[1, nsd_b32, recipient_b32, served_realm_text, scope_text,
"explicit-gateway-profile", source_node_b32, contribution_b16, source_epoch,
source_generation]`; `NetworkIdentityProof = [1, network_b16, root_b32,
derived_b32, signature_b64]`; `NetworkNodeRecord = [1, network_b16,
bstr(NodeRecord), signature_b64]`; and `NodeRecord = [2, derived_b32, wg_key_b32,
generation, issued_seconds, expires_seconds, relay_endpoint_texts, signature_b64]`.
`SignedDirectoryBinding = [bstr(binding_content), signature_b64]`, with content
`[1, issuer_b32, numeric_relay_id, participant_b32, sorted_realm_texts, version,
issued_at_unix_ms, expires_at_unix_ms]`. Realm text is the unchanged canonical
26-character RealmId representation. These signature domains and byte encodings
remain exactly those of the reused types; no nested signature is reinterpreted.

`RelayCustodyReportRequest` wire array, exactly 11 items:

| Index | Field |
| --- | --- |
| 0 | version `1` |
| 1 | `scope`: existing MembershipScope `[nsd_id, network_id]` |
| 2 | `binding`: existing NodeBinding |
| 3 | `registration`: existing RegistrationCondition `[node_id, credential_incarnation, activation_generation]` |
| 4 | `signed_source`: bstr(existing SignedSourceBinding) |
| 5 | `fence`: existing NodeRuntimeFence `[runtime_id, runtime_generation, authority_epoch]` |
| 6 | `proof`: bstr(existing NetworkIdentityProof) |
| 7 | `record`: bstr(existing NetworkNodeRecord) |
| 8 | `directory`: bstr(RelayCustodyDirectory) |
| 9 | `condition`: null for FirstAcquisition, or `[custody_id, revision]` for Expected |
| 10 | `request_digest`: derived below, verified on decode |

The Rust request derives field 10; it is not an independently mutable struct field.
`RelayCustodyVersion` is a nonzero custody ID plus a positive u64 revision. First
means no prior custody or anti-replay floor for this root/Network under this logical
NSD. Expected compares both fields, including terminal rows. A successor after
expiry/revocation requires fresh authenticated runtime/source evidence, a new ID,
a monotonically advanced revision and retained ordering/version floors. Retrying a
socket, changing an envelope nonce or restarting NSD never allocates a successor.
A same-incarnation renewal keeps the custody ID and advances revision. Receipt
validation requires revision 1 for FirstAcquisition, and a strictly larger revision
for Expected; only NSD's transaction can establish the exact successor/renewal.

`RelayCustodyDirectory = [1, publication_version, publication_digest, bindings]`:
version is positive; bindings is a strictly increasing numeric relay_id list of
bstr(existing SignedDirectoryBinding). It contains exactly every matching eligible
slot for the record's advertised endpoint RelayIds in the retained installed
publication, including multiple matching slots. NSD independently derives that
set from the full directory. An unmatched advertisement grants nothing; an empty
matching set cannot qualify. Every witness must exactly match the authoritative
signed bytes, slot endpoint and participant owner; latest withdrawal, replacement
and version/conflict floors override older witnesses. Reject omitted matches,
extra witnesses, duplicate/unsorted slots and mixed issuers.

The referenced object is the exact signed inner PublicationEvent, not its mutable
delivery attempt wrapper. Its identity is the request's trusted issuer, root
recipient, Network, `nodes` scope, family `8`, kind `directory`, Snapshot channel,
and the witness version. Require complete nonempty Data, exact current source
contribution/epoch/generation and original bytes. NSD loads those bytes and source
provenance from its own retained publication storage; client digests are witnesses,
not authority. ns retains the authenticated SourcePublication and installed binding
evidence. A control reconnect/delivery attempt does not change this reference.

All digests use existing `service::domain_digest`: SHA-256(ASCII domain || 0x00 ||
canonical bytes). Domains:

| Digest | Domain | Input |
| --- | --- | --- |
| request/idempotency | `ns.node.relay.custody.report.v1` | canonical 10-item request array containing fields 0..9 |
| directory reference | `ns.node.relay.custody.directory.v1` | exact signed PublicationEvent bytes |
| evidence | `ns.node.relay.custody.evidence.v1` | `[1, bstr(signed_source), bstr(proof), bstr(record), bstr(directory)]` |

The outer BootstrapEnvelope uses the unchanged request signature domain
`ns.account.call.request.v1\0` and response domain
`ns.account.call.response.v1\0`, followed directly by its existing canonical
8-field content `[1, direction, signer_b32, recipient_b32, kind_text,
unix_seconds, nonce_b16, payload_bstr]`, wrapped as `[bstr(content), signature_b64]`.
The request signer is the full authenticated root, recipient is
mandatory configured NSD signing identity, kind is RELAY_CUSTODY_REPORT, and nonce
is nonzero. Response signer is that NSD, recipient is the exact root, kind is the
same operation, and nonce equals the current pending carrier nonce. Apply existing
60s clock skew and 120s nonce replay window; persist replay observations across
restart/failover. The logical digest excludes carrier timestamp/nonce/signature.

Bounds are inclusive: report 65,536 bytes, source 16,384, proof 192, Network record
768, directory witness 60,000, each signed binding 16,384, at most 256 bindings,
response 1,024. Enforce aggregate bounds in addition to each component. Existing
MAX_CONTROL_BODY and confidential carrier limits still apply. Oversize requests
fail atomically; never truncate a matching-slot set.

## Receipts and outcomes

`RelayCustodyReportAccepted = [1, request_digest, custody_id, revision,
evidence_digest, deadline_unix_ms, committed_at_unix_ms]`. Both times are u64;
`committed_at < D`, revision positive, ID nonzero. It means that the qualified exact
bundle and this immutable receipt committed in one transaction. It does not mean
that a roster was delivered, REGISTER succeeded, or payload is ready. Shadow-mode
acceptance means acquisition is qualified, while cohort enforcement remains off.

`RelayCustodyReportResponse = [1, outcome, request_digest, detail]`:

| Outcome | Detail | Meaning |
| --- | --- | --- |
| 0 Accepted | bstr(RelayCustodyReportAccepted), with the same digest | original committed receipt |
| 1 PendingEvidence | `[reason, current]` | referenced server evidence is not yet available; no new authority |
| 2 Unqualified | `[reason, current]` | authenticated candidate cannot presently qualify; no receipt |
| 3 Refused | `[reason, current]` | request refused; no new authority |

`current` is null or the caller-owned current RelayCustodyVersion, including a
terminal fence. It conveys comparison state, never permission. Failure responses
never carry D or a candidate receipt. The reason/outcome/HTTP mappings are fixed:

| Reason | Code | Outcome | HTTP |
| --- | --- | --- | --- |
| MissingPublication | 1 | PendingEvidence | 202 |
| MissingBindings | 2 | PendingEvidence | 202 |
| NoMatchingRelay | 3 | Unqualified | 422 |
| Expired | 4 | Unqualified | 422 |
| Superseded | 5 | Unqualified | 409 |
| BusinessWithdrawn | 6 | Unqualified | 403 |
| SourceRetired | 7 | Unqualified | 403 |
| InvalidEvidence | 8 | Refused | 400 |
| AuthorityMismatch | 9 | Refused | 403 |
| RuntimeRejected | 10 | Refused | 409 |
| RevisionMismatch | 11 | Refused | 409 |
| RecordConflict | 12 | Refused | 409 |
| StaleEvidence | 13 | Refused | 409 |
| Capacity | 14 | Refused | 429 |
| StorageUnavailable | 15 | Refused | 503 |
| UnsupportedVersion | 16 | Refused | 400 |

Accepted uses HTTP 200. The operation's typed response is signed for valid,
authenticated requests, including pending/refusal HTTP statuses. Pre-authentication
malformation, envelope failure, nonce replay, unsupported routing and transport
failure may use the carrier's existing HTTP errors without a typed response; they
never imply withdrawal. Clients verify signed status correlation through the
shared response helper. A newer incompatible version needs a new kind/capability.

A COMMIT transport timeout is ambiguous. Preserve the exact request bytes and replay
them with a fresh timestamp, nonce and root signature. NSD authenticates ownership,
then looks up `(logical NSD, root, Network, request_digest)` before applying the
request's now-obsolete expected revision. Return the original persisted receipt,
never recompute its D/time or allocate another revision. Verify the digest against
retained request bytes, not just a hash key. A historical receipt may be returned
after its D; the client must compare time and current local incarnation. A changed
current registration/source is refused rather than reauthorizing its predecessor.
Replaying an old receipt or an old accepted request never clears a terminal floor.
A stale carrier nonce is rejected even for a known digest. Keep digest/receipt
history for the lifetime of retained authority and its replay floors.

## Validation and deadline

Shared `validate_context` authenticates source and exact root/Network/derived/key
joins. `validate_evidence` also verifies the exact referenced signed publication,
its lifetime and all supplied matching signed bindings, using independently
resolved `RelayCustodySlot` entries. The helper does not decode the existing
product JSON directory payload or establish current database authority. Its caller
must supply the full, independently validated matching slot set and enforce
retained version/record/source floors and exact publication/binding bytes.

NSD validation order:

1. Bound carrier input, route kind, verify confidential transport and envelope
   signature/pins/direction/mandatory recipient/time/nonzero nonce. Decode strict
   bounded request, verify logical digest, full root identity, scope and source.
   Persist/check normal nonce replay state. Authenticate current enrollment.
2. Begin one bounded write transaction. Take the lock order below, reload current
   authority and trusted time after waits. An authenticated exact prior digest can
   read its original receipt; no new admission is inferred from that read.
3. For new admission, require exact current NodeBinding and registration condition,
   `MachineKind::Connector` and required ordinary capabilities, active authorized runtime fence and current admission-time runtime lease,
   membership/Organization/account/payer/relay entitlement and nonretired source.
   Verify both Network record signatures, root proof, full derived identity and
   WireGuard key. Apply shared RecordState/RecordMarks ordering: no stale records,
   equal-order changed bytes are a durable conflict, never last-arrival-wins.
4. Enforce FirstAcquisition/Expected under the same locks. A terminal predecessor
   needs a fresh authenticated successor and fresh evidence above retained floors.
   Load exact installed publication plus signed source provenance and all current
   matching binding versions/owners/endpoint mappings. Reject future issue instants,
   replaced/withdrawn/equal-version changed facts, and any source mismatch.
5. Compute exclusive `D = min(record.expires * 1000, publication.expires_seconds *
   1000, every matching eligible binding.expires_at_unix_ms, any explicit durable
   entitlement/source expiry)`. Use checked u64 conversion and the database's
   representable time range; overflow refuses. Require at least one match and
   `now < D`. Equality is ineligible. Sample time again after all waits and before
   final persistence/signing. Neither last_seen, a 150s timer, runtime heartbeat
   lease expiry, arrival time, restart nor roster re-signing contributes to D.
6. Atomically persist custody/revision/incarnation, exact evidence and component
   deadlines, canonical request/digests/receipt, conflicts/terminal floors as
   applicable, capture-input revision and publication notification/outbox intent.
   Only successful COMMIT returns Accepted. Storage/cancellation failure never
   means successful absence. No external I/O occurs inside the transaction.

A conflict may be durably recorded with a refusal and urgent withdrawal; no failed
candidate replaces other valid evidence. A duplicate leaves D unchanged. A valid
newer complete bundle can extend or shorten D within the same custody. At `t >= D`
passive readers exclude immediately; the writer sweep durably marks terminal.
Late renewal cannot revive that incarnation. Clock high-water/terminal floors
survive restart. A runtime lease must be current to acquire, but its later passive
expiry alone cannot shorten committed payload authority. Explicit stop, successor
runtime, credential/activation/root/derived/WireGuard replacement, membership or
payer/permission loss, Organization disablement and source retirement invalidate
custody and advance the fence in the authority mutation transaction.
Directory binding withdrawal/replacement or a shorter authoritative bound also
participates in that fence: recompute the conservative bound or invalidate the
affected custody and urgently publish withdrawal. A newer unrelated directory
publication does not automatically extend D. Passive projection never writes expiry;
the separately serialized writer sweep persists terminal observations.

## NSD transport, persistence and projection

Use the existing Node confidential control carrier: signed POST
`CONTROL_ENVELOPE_PATH` (`/api/v1/control`), dispatched alongside NODE_RECORD_REPORT
in `nsd-api/src/envelope/control_reports.rs`. Add a dedicated
`envelope/relay_custody_report.rs`; storage admission belongs with
`repositories/service_control`, following private root-report source/runtime
admission, not the Registry refresh worker. Notify the existing topology/roster
producer after commit; delivery retries committed bytes.

Reserve these additive migrations (the baseline's latest is
`2026-11-15-143000-0000_public_ingress_receipts`):

| Directory / ledger version | New tables |
| --- | --- |
| `2026-11-17-160000-0000_relay_payload_custody` / `202611171600000000` | `relay_payload_custody` |
| `2026-11-17-160100-0000_relay_payload_evidence` / `202611171601000000` | `relay_payload_evidence` |
| `2026-11-17-160200-0000_relay_payload_fences` / `202611171602000000` | `relay_payload_fences`, `relay_payload_cohorts` |

`relay_payload_custody` keys logical NSD authority + Network + root; includes full
derived identity, current custody ID/revision, registration/credential/activation
and semantic runtime fingerprints, source contribution/epoch/generation, current
qualification/terminal/conflict state, reason/time and predecessor/successor.
Enforce unique current ownership of a full derived identity within the logical
NSD: reject conflicting root or Network claims, not just duplicate short NodeIds.
`relay_payload_evidence` is immutable per custody revision, retaining original
proof/envelope/source/publication/binding bytes (or immutable publication references
protected from cleanup), component deadlines, D, record ordering, complete request,
request/evidence digests and original canonical receipt. Store receipt lookup by
logical owner plus digest; collision requires exact bytes. Preserve prior revisions
needed for replay and roster retention.
`relay_payload_fences` serializes authority and holds monotonic revision, trusted
time high-water, compact terminal/conflict/record/binding floors after bulk cleanup.
No cascade may erase floors. A pending subscription proof association has no
committed custody ID/revision and consumes no FirstAcquisition condition; it must
not create an empty-table bootstrap timer or an eligible grant. Custody revisions
are per root/Network, starting at 1, and are distinct from the shared fence/input
revision. `relay_payload_cohorts` keys logical NSD + Network,
with durable `enabled=false` by default, cutover revision, required capability and
writer compatibility floor. These tables do not replace current business/source
or participant authority tables. New downs refuse populated authority/floor state.

Global lock order for every participating path: transaction writer acquisition
(SQLite BEGIN IMMEDIATE) -> existing `service_control_authority` singleton ->
`relay_payload_fences` row -> Account/Network rows in sorted key order -> machine
registration/runtime rows in sorted key order -> source rows -> custody/evidence
and record capacity/order rows -> `roster_epoch_allocator` -> publication allocation
and retained material/outbox. Refactor existing paths that acquire the allocator
first; never acquire an earlier lock while holding a later one. Mutation, ingest,
expiry sweep, cohort switch, ordinary roster commit, epoch recovery and Node-L3
capture must all join this order. A service-control lock alone is insufficient
until every relevant authority writer participates. PostgreSQL takes row locks and
retries serialization/deadlock failures with a fresh transaction/snapshot; a stale
repeatable-read snapshot is not proof of fresh authority. SQLite takes the writer
before reads. Re-sample time after waits. Test inversions on both backends.

Extend `RosterInputs` with complete custody observations and cohort mode from one
coherent snapshot: authority/registration/source tuple, ID/revision, derived full
identity, authorized record digest/order, D, component/binding scope, conflict and
terminal state. The scoped `Publisher::publish_with`, `project_inputs_observed`,
`commit_snapshot_scoped` and `recover_with_grants` replacement read these durable
observations. After cutover, `Publisher::network_grants` and
`PublicationSubscriptions::active_network_grants` are delivery/diagnostic inputs
only. No absent-custody fallthrough to the test/legacy `grants=None` root mode.
Keep gateway contribution predicates unchanged. Keep ordinary kind/capability,
account/Network/permission and explicit runtime-stop/rebind predicates; replace
transient presence/lease eligibility with qualified unexpired custody.

After fence/allocator waits, recapture authority, evidence and time and compare the
entire observation to the candidate, including D/digest/incarnation even when the
RosterModel identity membership is unchanged. Retry stale candidates. Render and
retain immutable local/participant bytes in that transaction, with atomic file
replacement and existing publication outbox. Same-custody renewal advances material
publication version; unchanged class/provenance can preserve attribution epoch and
sessions. Stage one does not claim the relay can distinguish a same-key successor
from cached schema-3 bytes; explicit withdrawal must propagate, and key replacement
rotates keys. Do not add fields to schema 3.

Node-L3 `prepare.rs`/`payload.rs` replace their active subscription grant lookup with
the same qualified custody reader under source capture fences. Rebuilding a peer
publication must retain a disconnected peer's derived relay identity until its D,
without extending its independent root record, policy, L3 or publication validity.

In shadow mode legacy production projection continues; acquired rows and operator
coverage are visible. Only a durable fenced per-Network switch changes both roster
and Node-L3 readers together, increments capture/publication versions and excludes
missing evidence without fallback. All writers honor the same mode; refuse
incompatible/old writers. Enable only after expected-cohort coverage and normal-path
qualification. Already disconnected pre-upgrade Nodes cannot be reconstructed from
a root checkpoint or a roster identity; fresh connected acquisition is required.
Rollback keeps compatible readers/floors or explicitly withdraws/drains custody.

Expose per root/Network: committed custody ID/revision, request/evidence digest,
D and component deadlines, state (`pending_evidence`, `qualified`, `expired`,
`conflict`, `superseded`, `business_withdrawn`, `source_retired`), cohort mode and
last refusal. Missing evidence is `missing_payload_evidence`; storage failure is a
separate unavailable result, never an empty successful capture. Receipts remain
inspectable after terminal expiry. Coverage reports show expected, qualified,
missing and incompatible Nodes before cutover.

Preflight inventories historical `network_identity_custody`,
`network_record_custody`, expiry columns, capture hooks, and ledger versions
`202611142242000000`/`202611142243000000`, including populated/terminal rows.
Report fresh, retained-old, cleaned or partially cleaned state explicitly. Verify
new schema independently and install current capture hooks/deadline dependencies
for custody/evidence/fences/cohort and every authority mutation. Preserve all old
rows, old ledger timestamps and unrelated data; never reuse old names/versions,
import/promote old rows, clear expiry or require historical down-migrations.
Unexpected partial states are operator-visible and prevent unverified cutover.

## ns startup, renewal and status

Keep existing authenticated subscription and directory installation independent of
relay DATA admission. Persist the pending root/Network proof association first.
After directory install, `NetworkRuntime::start` already prepares its durable
derived NodeRecord and Network envelope in Store; submit the report at this point,
before starting/waiting for confirmed relay sessions and before Registry publish.
Include exact installed source/publication/bindings, current membership/runtime and
FirstAcquisition/Expected. Persist pending canonical bytes and receipt atomically
with the authorized record selection. Begin/retry ordinary REGISTER as roster
publication propagates. Existing Registry publication waits for confirmation and
continues through its authenticated Node path; NSD performs no lookup.

Renew on newer durable Network record, installed directory/publication/binding,
source/registration/runtime change requiring reacquisition, approaching the earliest
component deadline, or a shorter authoritative bound. Revalidate the entire bundle.
Obtain receipt and allow the corresponding roster publication to propagate before
switching the authorized relay record. Retain the previous accepted record only
through its prior minimum bound during bounded propagation. A new local signature
or successful keepalive cannot renew NSD custody.

On lost COMMIT response retain/replay identical logical request with a fresh
carrier nonce. On RevisionMismatch authenticate/reconcile the returned owned
version; do not mutate a pending request merely to satisfy a returned floor.
On control loss keep the last committed record/envelope, proof, installed signed
publication/source/bindings, pending request bytes, receipt, custody ID/revision
and original D. Preserve relay owners/sessions while independently valid. Do not
retire/re-sign/extend merely because the control task ends. At D stop claiming
qualified custody; reconnect with fresh authenticated successor evidence if terminal.
Surface receipt/digest, committed revision, D, qualification and refusal in the
membership's existing CLI/daemon status. Control connected and payload readiness
remain separate observations. Against an NSD without this operation/capability,
keep today's behavior and expose unsupported custody, without a retention claim.

## Acceptance obligations (not lab results)

These are design 8.1's stage-one rows, allocated to their owning repository:

| Repository | Required tests |
| --- | --- |
| nsshared | Independent golden request/digest/evidence/receipt/outcome and signed envelope bytes; strict arity/version/length/trailing/nonminimal rejection; corrupted signatures; wrong full root/Network/derived/WireGuard/issuer/source/recipient/nonce; independently ordered record generation; exact receipt correlation; fresh-nonce same-digest replay; unknown outcome/reason; all size/count bounds; checked overflow and each D minimum at D-1ms/D/D+1ms; unchanged proof/record/binding and strict old root-report encodings. Reusable fixtures do not pretend to implement durable admission. |
| NSD | Actual control decoder/auth/store normal startup on empty tables with outbound Registry blocked; no direct private-writer seeding for acquisition. Real admitted subscription guard drop, cut+35s and >150s, new app and epoch recovery retain identity/D. Missing envelope/publication/unmatched binding/unsupported client remain unqualified. Full signed-join/order/conflict/replay matrix; each record/publication/all-bindings/source/entitlement minimum and exact equality; duplicate/newer/shorter/failed/late renewal; complete revocation matrix including unrelated Network isolation. Fence races capture vs revoke/renew/conflict/owner/D crossing, unchanged membership with changed digest/D/incarnation, COMMIT response loss; SQLite and real PostgreSQL. Shared-DB writers/failover/restart with empty subscriptions preserve D/floors, globally ordered material and reject predecessor writes. Node-L3 rebuild retains then omits correctly. Fresh/dirty/terminal/cleaned/partial migration, twice apply, hooks, ledger/data preservation, guarded downs. Shadow/cutover/incompatible writers/capacity failure are atomic. |
| ns | Actual directory-install -> durable envelope -> report -> receipt -> relay confirmation ordering; no Registry-confirmation bootstrap cycle; pending/unqualified/refusal/unsupported handling; exact source/runtime/incarnation and digest/nonce correlation; persist pending across lost COMMIT and replay under fresh nonce without duplicate renewal; renewal/shorter-bound and authorized-record switch order; control loss retains last evidence/record/receipt/D without renewal; restart/status restoration; fresh successor after terminal; old NSD behavior unchanged. |
| Cross-repository | Production composition against real unchanged relay admission, UDP and WSS; naked lookup and unauthorized NSD Registry actor remain rejected; normal upload succeeds with NSD Registry egress blocked. No SQL-seeded custody or permissive lookup mock qualifies acquisition. |

Stage-one C10: record exact image/commit/capability/DB logical authority, roots,
derived identities, registration/custody IDs/revisions, digests and every component
deadline. Force relay-only paths and verify carrier counters, rr1/rw, both directions,
UDP and WSS separately. (1) Install signed short bindings, perform normal reports,
save receipts and exact DB evidence and signed roster entries; ensure other bounds
exceed the chosen minimum, otherwise call it D. (2) Cut only Nodes' NSD reachability;
record firewall time, last exchange and actual stream close; exclude hidden renewals.
(3) Every scheduled application probe before D succeeds, explicitly +35s, last
control +150s, mid-window, D-1; custody/D and signed membership survive zero
subscriptions. (4) Separate subruns restart NSD before D and fail over between
shared-DB instances without Node resubscription. Recovery <=30s, no new custody or
extended D; all subsequent pre-D probes succeed. Relay restart and stopping every
publisher across D are stage-two scenes. (5) Keep NSD publication available: at D
NSD excludes the Node and publishes a newer authenticated withdrawal; observe the
relay installing that withdrawal and its resulting session/registration denial.
Use controlled clocks for exact decisions, measured clock skew and <=1s observation
tolerance (never added to D), distinguishing in-flight packets. Do not assert a
relay-only hard bound before stage two. Repeat record/publication minima, replay
old reports/receipts, then restore control and require fresh successor acquisition.
Include explicit delivered revocation scenes before D. Archive cold-start receipt,
exact envelope association, >150s unchanged custody, no-subscription restart,
actual-minimum expiry and negative replay evidence.

## Open points

These choices specialize ambiguous design text and are frozen for stage one;
implementers use them unless this document and shared contract change together.

1. Directory evidence uses a digest of retained exact inner PublicationEvent plus
   existing signed binding bytes, rather than uploading a complete SourcePublication.
   NSD must retain exact source provenance and prevent cleanup of referenced bytes.
   The helper receives authoritative slot mappings; product directory JSON stays
   in its existing owner. The complete matching set may exceed the report bound;
   reject atomically and expose Capacity instead of truncating.
2. FirstAcquisition means no historical owner floor; successors use Expected of the
   terminal version with fresh authenticated evidence. Revisions increase across
   successors, while custody IDs change. An authenticated exact duplicate retrieves
   its historical receipt even after D and never renews it.
3. Shadow-mode Accepted certifies qualified acquisition at COMMIT, with activation
   reported separately. It cannot certify offline continuity until cohort cutover.
   Historical receipts likewise are not current qualification attestations.
4. Migration timestamps above are reserved against the recorded fresh NSD main;
   integration must verify no subsequent main migration allocated them. If occupied,
   allocate later timestamps and update this document before implementation lands.
5. Schema-3 does not transport a custody incarnation or record digest. Same-key
   successor session invalidation and a relay-only D bound cannot be proved by this
   stage. NSD must publish withdrawal; stronger continuity fencing is stage two.
