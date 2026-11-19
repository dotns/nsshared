# nsshared

Shared Rust crates for the generic protocols and tools that two or more NSIO
components encode or use. Application protocols (the ns app channel, pairing,
file transfer) and component-internal architecture (node address planning,
in-tunnel control, relay regions) stay with their owners. The scope is defined
on the docs site (`ns-shared/index.md`).

It contains these library crates (all pure: no I/O, async runtime or TLS):

| Crate | Contents |
| --- | --- |
| `nsshared-codec` | Canonical CBOR in two profiles (the NS array profile, `cbor::CborReader` / `cbor::CborWriter`, and the M6 value profile, `cbor::value`) and strict base64url / base64 |
| `nsshared-identity` | Identities and typed keys (generation, canonical text and binary forms, node ID, `node6` / `node4`), canonical realm ids, relay ids, `NodeRecord` and its ordering rules, public DNS discovery of records (quick-v2 §11.2) |
| `nsshared-relay` | Relay packets v2: header and bodies, REGISTER, session key, MACs, DATA admission, budget defaults (docs `ns/quick-v2.md` §8) |
| `nsshared-rendezvous` | The `/rendezvous/v1` messages: transport, capabilities, actor `hello`, relay directory v2, mailbox phase rules, node registry (docs `ns/rendezvous.md`) |
| `nsshared-control` | `service`: the M6 private service control contract; `node_control`: Node-control v2 messages; `account`: the public account payload contracts by layer and family (specifications in `docs/spec/`) |
| `nsshared-telemetry` | `tracing` subscriber setup (text or JSON, env filter with a default) and redaction helpers; no exporter |
| `nsshared-proto` | Deprecated facade: the 0.6 module paths (`keys`, `identity`, `record`, `discovery`, `encoding`, `constants`, `relay`, `rendezvous`, `node_control` and the root types), re-exported from the crates above |
| `nsshared-service-control` | Deprecated facade: the M6 contract at its existing paths, re-exported from `nsshared-control` |

`account` is available unconditionally and covered by semver from `v0.8.0`. The
`unstable-account` feature has been removed. Consumers upgrading from earlier
revisions must remove `features = ["unstable-account"]` from their dependencies:

```toml
nsshared-control = { git = "...", tag = "v0.8.0" }
```

Development and test support (`publish = false`):

- `nsshared-testkit` — the `.vec` fixture reader, hex helpers and seeded fixture
  authorities used by the integration tests (a development dependency only)
- `nsshared-mock-relay` (`examples/mock-relay`) — in-memory relay v2 mock over UDP
  and WSS for tests, as a library and a binary
- `nsshared-mock-rendezvous` (`examples/mock-rendezvous`) — single-instance
  `/rendezvous/v1` mock (mailbox broker, directory, node registry) over TLS
  WebSocket for ns development and tests
- `nsshared-mock-server` (`examples/mock-server`) — both mocks on one `host:port`
  and certificate (UDP, `/ns/v2`, `/rendezvous/v1`)

`tools/vectors` is an independent Python generator of the conformance vectors in
`crates/<crate>/tests/vectors/` (`just vectors`, `just vectors-check`). Spec
coverage: `docs/spec-coverage/quick-v2.md`, `docs/spec-coverage/rendezvous.md`.

The v1 workspace (`control`, `common`, `acl`, `tunnel-ws`, `telemetry`) is
archived at tag `archive/v1-20261002`; see `docs/design/v1-crate-analysis.md`.

## Status: maintenance

Since `v0.6.0` (2026-10-10) nsshared is a foundation library in maintenance.
It takes only:

- fixes: bugs, specification mismatches, security issues;
- dependency and toolchain updates;
- new contracts that a consumer migration needs, each as a new module or crate
  in a minor release, specified first: the control resource and session
  protocol (when the gateway protocol is chosen), the account payload contracts
  (including the serialized policy contract) and short names with the relay to
  authoritative DNS feed.

It does not take features of a single component (relay mailbox storage, the
node relay client, policy compilation for one consumer) or application
protocols. `v1.0.0` follows once ns and the relay v2 server pass their interop
tests on one implementation. See
`docs/plan/20261010-1200-nsshared-maintenance.md`.

## Consuming

Consumers use Cargo git dependencies pinned by tag. The public mirror needs no
credentials:

```toml
nsshared-identity = { git = "https://github.com/dotns/nsshared", tag = "<tag>" }
```

Existing dependencies on `nsshared-proto` and `nsshared-service-control` keep
building through the facades; move each import to the defining crate.

Use this exact URL (no `.git` suffix): Cargo treats URL spellings as
different sources, so a `[patch]` only applies when it matches the consumer's
dependency. `https://git.pvv.cc/nsiod/nsshared.git` is the primary remote with
the same refs.

For local development against a sibling checkout, add an uncommitted override
in the consumer's `.cargo/config.toml`:

```toml
[patch."https://github.com/dotns/nsshared"]
nsshared-identity = { path = "../nsshared/crates/nsshared-identity" }
```

See `docs/decisions/2026-10-02-ns-shared-next-baseline.md`.

## Versioning

Tags `vX.Y.Z` mark releases. While in 0.x, a minor bump may break the API and
a patch bump must not; from 1.0, semver applies. `just semver` enforces this
against the highest reachable stable release before the candidate release for
every library crate that exists at that tag. RCs compare with that stable release,
not an earlier RC. For example, `0.15.0-rc.0`, `0.15.0-rc.1` and the `0.15.0`
release compare with `v0.14.0`; `0.15.1` compares with `v0.15.0`.
An unchanged version after a stable release still compares with that release.
Fetch the full history and release tags before running the check.
The checks use
cargo-semver-checks for the crates that define their items, and
`scripts/api_surface.py` for the facades, whose items live in other workspace
crates. Facade checks always report removed API paths, even when an incompatible
version bump permits them. An insufficient bump fails with the baseline and
candidate versions and a suggested incompatible release line; missing or invalid
version information fails rather than bypassing checks. No per-field exception
is used for the service VIP removal.

Wire
formats change only with a new protocol version or context string, never
silently within one.

## Development

```sh
just dev-check   # fmt + clippy
just qa          # full quality gate
```

### CI cache

The Gitea `Workspace QA` job runs the same `just qa` gate on `ci-pvv-cc`.
It installs checksum-verified sccache 0.19.0 and sets `RUSTC_WRAPPER=sccache`,
`CARGO_INCREMENTAL=0`, `SCCACHE_DIR=/sccache`, `SCCACHE_CACHE_SIZE=60G` and
`SCCACHE_IDLE_TIMEOUT=0`. The runner mounts its persistent host directory
`/var/srv/gitea-runner/sccache` at `/sccache` in every job container. Keep the
checkout at `/workspace/nsiod/nsshared`, since paths affect compiler cache keys.
The final step prints `sccache --show-stats` even when QA fails.

Swatinem/rust-cache retains Cargo registry and git sources to avoid repeated
source downloads. Target directories and tool binaries are not archived;
compiler results use the shared sccache and tools use pinned release downloads.
The source cache is saved only on main pushes or manual main runs. Its separate
cache namespace avoids restoring legacy target archives. To measure a warm
compiler cache, dispatch `qa.yml` twice on the same branch head and compare the
QA timings and final cache statistics; neither run changes the checks.

The 0.9.0 cohort adds [provider-confirmed Exit observations](docs/spec/account/exit-readiness.md).
Its GatewayReport and publication-subscription forms are a clean break; adopt
one reviewed shared revision across the control service, gateway and node.
Installation observations remain independent of local applied readiness and
never authorize packet forwarding. No release tag is created by this change.

The 0.10.0 minor transition adds [participant epoch recovery](docs/spec/account/relay.md#epoch-recovery)
with version-1 kinds 11/12 and dedicated request/result/pending types. Existing frame,
DATA, roster and usage/seal bytes stay unchanged. Upgrade the authority before
enabling requesting relays; an EpochResult never substitutes for a verified signed
roster. See the [consumer migration inventory](docs/review/account-migration.md#epoch-recovery-in-0100).

The prepared 0.11.0 adds [signed Node liveness refusals](docs/spec/account/control.md#signed-node-liveness-refusals)
for heartbeat and posture: correlated runtime rebind/conflict (409) or actual
authority refusal (403). Authority unavailable stays 503. Existing success,
envelope, M6 and gateway bytes remain unchanged. Deploy NSD support before relying
on new Node recovery; decoding alone grants no authority or Account sign-out.

### Consumer Subnet routes v2 (0.17.0)

Consumer publications support signed per-route admission and provider class via the new
`ConsumerSubnetPublicationV2` codec and version-preserving
`decode_consumer_subnet_payload` API. V1 always requires Select; provider grants
and all existing inventory/report/Gateway bytes are unchanged. Classed v2 refuses
Gateway + OrdinaryAutomatic; v1 exposes no inherited provider class. Runtime token
`subnet_routes.v2` is advertised only after complete product verification and
capture support. See [the Subnet contract](docs/spec/account/subnet.md). No tag
is created; matching NSD/ns adoption and product qualification remain separate.

### Resource authority retirement floor (0.18.0)

`ResourceAuthority` (family 6) adds schema 2 with a signed 16-byte retirement
floor: a token at or below a nonzero floor is retired unless it is explicitly
active, so the explicit retired list holds only retirements above the floor.
Schema 1 decodes with a zero floor and keeps its exact rules and bytes. Successors
never lower the floor or return to schema 1. `GrantPublication::validate_successor`
now takes the current `ResourceAuthority` instead of a retired list. Producers
send schema 2 only to recipients that decode it and mint fresh tokens above every
published floor. See [the grants contract](docs/spec/account/grants.md#resource-authority).
No tag is created; NSD producer and nsgw consumer adoption remain separate.
