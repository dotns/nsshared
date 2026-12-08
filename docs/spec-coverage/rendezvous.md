# rendezvous spec coverage

Specification-to-code table for `nsshared-rendezvous` (NS rendezvous service,
`/rendezvous/v1`: mailbox, registry and directory messages; re-exported as
`nsshared_proto::rendezvous`), and the description of the independent vector
generator `tools/vectors`.

## Notes

- **Docs pin.** Every reference is to docs commit `27a794d` (re-pinned on
  2026-10-11 from `957de97a79f7`); line ranges are those of that commit. Read a section with
  `git -C <docs checkout> show 27a794d:website/src/content/docs/<path>`.
- **Paths.** Code and test paths are relative to the repository root.
  `file.rs::name` names an item or a test function. Items of other crates are
  written with their module path (`nsshared_identity::record::RecordMarks`); their
  coverage is [quick-v2 spec coverage](quick-v2.md).
- **Renamed 2026-10-03.** The service path, subprotocol and actor context are
  `/rendezvous/v1`, `ns-rendezvous-v1` and `ns-rendezvous-actor-v1` (docs commit
  `8ec71f3`); since the 2026-10-11 re-pin the rows cite the renamed text. The
  `nsshared-wire` and `nsshared-rendezvous` crates were merged into
  `nsshared-proto`; pairing payloads moved to the ns app channel.
- **Scope.** `ns/rendezvous.md` §3-§7, §9.1 and §11, and the
  rendezvous-facing parts of `ns/quick-v2.md` (§2.3, §3.2, §7, §10.2, §12).
  Every other quick-v2 section is covered by [quick-v2 spec coverage](quick-v2.md). Removed on
  2026-10-03 because they are not shared between components: the region
  forwarding bodies 10-12 (relay-internal; last in tag `v0.1.0`) and the
  file-transfer mailbox mapping of §9.2 (an ns application).
- **Status values.** `implemented`; `out of scope: <owner>` for behaviour this
  pure library (no I/O, clocks, randomness, storage, timers or connection
  state; callers pass `now`, ids, digits, nonces and keys) leaves to a caller;
  `deferred: <reason>`. Owners: **nsgw relay** (the `/rendezvous/v1`
  broker, its storage, sweeps and rate limits, region forwarding and registry
  replication), **relay** (the same, after the 2026-10-03 removal),
  **nsplane client** (historical name of the node side), **ns** (the node-side
  rendezvous client and the app channel, including pairing and file transfer;
  docs `ns/app-channel.md`), **ns application** (file transfer).
- **Regenerate / verify.** Rows are maintained by hand against the pinned
  docs. To check that every referenced test and source file exists, run from
  the repository root:

  ```sh
  grep -oE 'crates/[a-z-]+/tests/[a-z_/]+\.rs::[a-z0-9_]+' docs/spec-coverage/rendezvous.md | sort -u |
    while IFS=: read -r file _ name; do
      grep -qE "fn ${name}\(" "${file}" || echo "missing ${file}::${name}"
    done
  grep -oE 'crates/[a-z-]+/src/[a-z_/]+\.rs' docs/spec-coverage/rendezvous.md | sort -u |
    while read -r file; do [ -f "${file}" ] || echo "missing ${file}"; done
  ```

  When the docs pin moves, diff the pinned sections
  (`git -C <docs> diff 27a794d <new> -- website/src/content/docs/ns/`)
  and update the affected rows and line ranges.

## V1 reply budget

> §3, §5.2–5.3, §6. Every JSON request and response, including its envelope, is at most 16,384 bytes on the wire. Measure the reply budget with compact JSON and unpadded base64url. `recv` acknowledges through `after` and returns all remaining messages visible to the requester. Admit a send only if its direction remains within 16 messages and the full recipient view fits. Admit a join only if the changed owner view fits and an open only if its `found` fits. Size refusal is `queue_full` for send and `capacity` for join/open, with no state change.

Here `E(n) = ceil(4n/3)` is the unpadded base64url length of `n` bytes.

For `k` queued messages, the admitted view costs `129 + sum(18 + decimal_digits(seq) + E(data_len)) + max(k−1,0)` bytes. Use shared envelope/item sizing constants. The default derived raw ceiling is **12,162 B**, from `floor(3 × (16384−129−39)/4)` for two or more items, with a single item separately capped at 8192. The exact formula governs admission. For example, 8190 B and 3972 B at seq 1–2 fill the reply exactly. Open owner views use `84 + sum(66 + E(intro_len)) + max(k−1,0)` for `k` waiting candidates. Waiting lists and queues occupy different stages.

## Durable mailbox replay

Start `phase::MailboxReplay` with the original open request, allocated ID and
digits, owner, and Unix timestamp. Apply each subsequent committed mailbox
request in order with its original actor and timestamp. The replay state uses
the original v1 limits, including 16 unacknowledged messages and 65,536 raw
unacknowledged bytes per direction. Historical receives apply their cursor
and lifetime effects without constructing a reply. The broker owns record and
allocation validation, history bounds, storage, and global limits.

Call `finish` with the broker's live reply budget, capped at 16,384 bytes.
A terminal history yields no mailbox. An intermediate or final oversized view
does not fail replay. `Mailbox::is_legacy_oversized` reports whether any current
owner, peer, candidate, or lookup view exceeds the bound. The status can clear
as acknowledgements or participant changes reduce those views.

- A live send applies `queue_full` to growth that would leave its recipient
  view over budget. The opposite direction can still send and receive within
  its own budget. An open whose lookup view would exceed the budget, or a
  join whose owner view would exceed it, returns `capacity`. A restored open
  mailbox also refuses joins with `capacity` while its lookup view is oversized.
- An oversized lookup view is absent from `lookup_view`. For a receive, the
  mailbox sizes the complete view after the proposed `after` acknowledgement.
  An already-known valid cursor that brings the view within budget commits
  normally and returns the complete remaining view. If the recipient's known
  cursor leaves the view over budget, the broker immediately returns a
  terminal `unknown_mailbox`, including for a long poll. The refusal carries
  no messages or sequence numbers and preserves the queue, acknowledgement
  state, and activity timestamp. Retrying with the same cursor cannot drain
  the queue. The NS mailbox client clears its saved cursor and returns the
  error without retrying. The confirm exchange reports expiration.
- Replay preserves absolute expiry, inactivity timestamps, closing grace,
  sequence counters, and cumulative limits. Undelivered messages can remain
  inaccessible until ordinary removal discards them. The mailbox is due for
  removal at its original expiry, at most 900 seconds after open, or earlier
  after 180 seconds of owner or admitted-peer inactivity or 30 seconds in
  closing. The broker sweeps due mailboxes every 10 seconds, so retained data
  is discarded by the next scheduled sweep after removal becomes due.

## Decisions

Transport decisions fixed for the crate scaffold (D1-D10), recorded in the
code docs of `crates/nsshared-rendezvous/src/transport.rs`, `crates/nsshared-rendezvous/src/auth.rs` and `crates/nsshared-rendezvous/src/message.rs`:

1. **D1 bytes.** Every byte string is unpadded base64url, decoded strictly
   (padding and non-zero trailing bits rejected).
   `crates/nsshared-rendezvous/src/transport.rs::decode_base64url`.
2. **D2 payload-less messages.** The `directory` operation and the `ok` result
   carry `"value": null`; both envelope keys are always present.
   `crates/nsshared-rendezvous/src/transport.rs::Request`, `crates/nsshared-rendezvous/src/transport.rs::Response`.
3. **D3 errors.** An error response is `{"result": "error", "value": "<code>"}`.
   `crates/nsshared-rendezvous/src/error.rs::ErrorCode`.
4. **D4 challenge.** The broker's first message is
   `{"result": "challenge", "value": {nonce, authority, capabilities}}`, not
   an answer to a request. `crates/nsshared-rendezvous/src/auth.rs::Challenge`.
5. **D5 lookup.** The `lookup` value is the 8 digits as a JSON string, leading
   zeros kept. `crates/nsshared-rendezvous/src/message.rs::Digits`.
6. **D6 node ID.** `lookup_node.node_id` is the 12 raw bytes in base64url
   (rendezvous §3 byte rule), not base32 text.
   `crates/nsshared-rendezvous/src/message.rs::LookupNodeRequest`.
7. **D7 records.** `publish.record` and `record.record` are canonical NodeRecord
   CBOR bytes; `published.expires` is u64 Unix seconds.
   `crates/nsshared-rendezvous/src/message.rs::PublishRequest`, `crates/nsshared-rendezvous/src/message.rs::RecordResult`.
8. **D8 integers.** JSON integers are parsed exactly as u64; floats and
   negatives are rejected. `crates/nsshared-rendezvous/src/message.rs`.
9. **D9 hello.** The signed message is `"ns-rendezvous-actor-v1\0" ‖ nonce ‖
   authority` UTF-8 bytes, with no length prefixes. `crates/nsshared-rendezvous/src/auth.rs::Hello`.
10. **D10 hello exemptions.** The rendezvous §4 word "lookup" in the
    no-`hello` list means `lookup_node` (§5.2 table); the mailbox `lookup`
    requires `hello`. `crates/nsshared-rendezvous/src/transport.rs::Operation::requires_hello`.

Encoding choice: JSON output is compact and follows the spec field order, so
the fixtures are stable (`crates/nsshared-rendezvous/tests/rendezvous/transport.rs::encodings_are_compact_and_in_spec_field_order`).

Decisions of the module tasks (R2-R5) and of the NodeRecord validity task (S1):

11. **Rejected set (R2).** Only rejected candidates enter the rejected-actor set
    (rendezvous §5.3 records rejected candidates); an evicted peer is not
    added. Clearing a queue on eviction keeps its sequence counter, so a stale
    `after` never acknowledges a later message. `crates/nsshared-rendezvous/src/phase.rs::Mailbox::reject`.
12. **Not responsible (R3).** A `publish` for a node ID outside this relay's
    lenient responsibility (among the first four HRW relays) is
    `invalid_message`: rendezvous §7 has no more specific code.
    `crates/nsshared-rendezvous/src/registry.rs::check_responsible`.
13. **Publish while conflicted (R3).** While a conflict is latched, a publish
    below a higher `gen` (a §3.3 refresh or an unchanged record) is also
    `conflict`; a rejected publish changes neither the record nor `dns`.
    `crates/nsshared-rendezvous/src/registry.rs::RegistryEntry::apply_publish`.
14. **Pairing name bound (R4).** `name` in Invite and Join is UTF-8 of at most
    64 bytes; quick-v2 §10.2 gives no bound. Encoded Invite and Join must fit
    the 4 KiB `intro` limit, pairing messages the 8 KiB `data` limit.
    `pairing.rs (v0.1.0)::MAX_NAME_BYTES`.
15. **Region bodies 10-12 (R5, Y1, Y2).** Types 10-12 are control-connection
    only (Y2); frames of types 10 and 11 on the control connection may reach
    20480 bytes, every other frame stays at 4096 (Y1). RENDEZVOUS_REQUEST is
    `[request_id u64, owner_epoch u64, client_addr [ip, port], challenge_nonce
    bytes32, actor bytes32 | null, request text]`, RENDEZVOUS_RESPONSE is
    `[request_id u64, owner_epoch u64, response text]` with owner-epoch
    fencing to `unavailable`, and REGISTRY_RECORD is `[record, dns bool,
    challenge_nonce bytes32, proof bytes64]`, applied on the receiver as a
    local `publish`. `hello` and `directory` are never forwarded. The full
    proposed quick-v2 §8.5 text is in the module docs of `region.rs (v0.1.0)`.
    Removed on 2026-10-03 with the module (relay-internal); last in tag
    `v0.1.0`.
16. **Service period (S1).** A NodeRecord with `expires - issued_at > 604800`
    is invalid (quick-v2 §3.2, bound from §3.1 and §12.3);
    `nsshared_proto::NodeRecord::decode` rejects it, so `registry::verify_publish`,
    the pairing payload decoders and REGISTRY_RECORD reject it too.

## ns/rendezvous.md

| Spec reference | Requirement | Code | Tests | Status |
| --- | --- | --- | --- | --- |
| ns/rendezvous.md §3 (29) | `wss://{authority}/rendezvous/v1`, subprotocol `ns-rendezvous-v1`; TLS as v1 | `crates/nsshared-rendezvous/src/transport.rs::PATH`, `crates/nsshared-rendezvous/src/transport.rs::SUBPROTOCOL` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::constants` | constants implemented; WebSocket and TLS: out of scope: nsgw relay, nsplane client |
| ns/rendezvous.md §3 (30) | One JSON message per text message, at most 16 KiB checked before parsing; byte strings unpadded base64url (D1) | `crates/nsshared-rendezvous/src/transport.rs::MAX_MESSAGE_BYTES`, `crates/nsshared-rendezvous/src/transport.rs::decode_request`, `crates/nsshared-rendezvous/src/transport.rs::decode_response`, `crates/nsshared-rendezvous/src/transport.rs::encode_base64url`, `crates/nsshared-rendezvous/src/transport.rs::decode_base64url`, `crates/nsshared-rendezvous/src/transport.rs::Base64Error` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::oversize_messages_are_rejected_before_parsing`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::byte_strings_are_strict_unpadded_base64url`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::rejected_messages_match_vectors` | implemented |
| ns/rendezvous.md §3 (31) | `{"operation", "value"}` requests and `{"result", "value"}` responses, snake_case names, unknown fields rejected (D2, D3, D8) | `crates/nsshared-rendezvous/src/transport.rs::Request`, `crates/nsshared-rendezvous/src/transport.rs::Response`, `crates/nsshared-rendezvous/src/transport.rs::Operation`, `crates/nsshared-rendezvous/src/transport.rs::encode_request`, `crates/nsshared-rendezvous/src/transport.rs::encode_response`, `crates/nsshared-rendezvous/src/transport.rs::UnknownName` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::every_request_round_trips`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::every_response_round_trips`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::encodings_are_compact_and_in_spec_field_order`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::envelope_keys_are_required_and_unknown_keys_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::payload_fields_are_required_and_unknown_fields_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::structs_are_objects_and_names_are_strings`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::out_of_range_values_are_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::valid_requests_match_vectors`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::valid_responses_match_vectors` | implemented; in-order processing, one response per request: out of scope: nsgw relay |
| ns/rendezvous.md §3 (32) | Broker sends `challenge {nonce, authority, capabilities}` first (D4); nonce not all zero; client disconnects on an unexpected authority | `crates/nsshared-rendezvous/src/auth.rs::Challenge` (`check_authority`), `crates/nsshared-rendezvous/src/auth.rs::AuthError::AuthorityMismatch`, `crates/nsshared-rendezvous/src/transport.rs::Response::Challenge` | `crates/nsshared-rendezvous/tests/rendezvous/auth.rs::challenge_authority_must_match`, `crates/nsshared-rendezvous/tests/rendezvous/auth.rs::challenge_decoding_validates_nonce_and_authority`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::valid_responses_match_vectors` | checks implemented; sending first and disconnecting: out of scope: nsgw relay, nsplane client |
| ns/rendezvous.md §3.1 (36) | One token set in directory entries, the `challenge` and the relay packet handshake reply | `crates/nsshared-rendezvous/src/directory.rs::RelayEntry::capabilities`, `crates/nsshared-rendezvous/src/auth.rs::Challenge` | `crates/nsshared-rendezvous/tests/rendezvous/capability.rs::challenge`, `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::entry_fields_and_relay_id` | implemented; relay packet reply: see nsshared-wire §8.2 rows |
| ns/rendezvous.md §3.1 (38-44) | Tokens `udp`, `wss`, `mailbox`, `region`, `registry` | `crates/nsshared-rendezvous/src/capability.rs::UDP`, `crates/nsshared-rendezvous/src/capability.rs::WSS`, `crates/nsshared-rendezvous/src/capability.rs::MAILBOX`, `crates/nsshared-rendezvous/src/capability.rs::REGION`, `crates/nsshared-rendezvous/src/capability.rs::REGISTRY` | `crates/nsshared-rendezvous/tests/rendezvous/capability.rs::known_tokens` | implemented |
| ns/rendezvous.md §3.1 (46) | `[a-z0-9.-]{1,32}`, at most 16, unknown tokens ignored | `crates/nsshared-rendezvous/src/capability.rs::Capability::parse`, `crates/nsshared-rendezvous/src/capability.rs::Capabilities` (`new`, `contains`), `crates/nsshared-rendezvous/src/capability.rs::MAX_CAPABILITY_BYTES`, `crates/nsshared-rendezvous/src/capability.rs::MAX_CAPABILITIES`, `crates/nsshared-rendezvous/src/capability.rs::CapabilityError` | `crates/nsshared-rendezvous/tests/rendezvous/capability.rs::token_syntax`, `crates/nsshared-rendezvous/tests/rendezvous/capability.rs::unknown_tokens_are_kept_and_ignored`, `crates/nsshared-rendezvous/tests/rendezvous/capability.rs::at_most_sixteen_tokens`, `crates/nsshared-rendezvous/tests/rendezvous/capability.rs::malformed_or_too_many_tokens_reject_the_message` | implemented |
| ns/rendezvous.md §3.1 (47) | Token vocabulary lives in nsshared, shared by relay and node | `crates/nsshared-rendezvous/src/capability.rs` | `crates/nsshared-rendezvous/tests/rendezvous/capability.rs::known_tokens` | implemented |
| ns/rendezvous.md §3.1 (48) | Capabilities never authorize; the connected announcement wins over the directory hint | none | none | out of scope: nsgw relay, nsplane client |
| ns/rendezvous.md §4 (52) | Every request except `directory`, `publish` and `lookup_node` runs as an actor after `hello` (D10) | `crates/nsshared-rendezvous/src/transport.rs::Operation::requires_hello` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::only_directory_publish_and_lookup_node_skip_hello` | implemented; refusing requests before `hello`: out of scope: nsgw relay |
| ns/rendezvous.md §4 (54-59) | `hello {actor, signature}`, signature over `"ns-rendezvous-actor-v1\0" ‖ nonce ‖ authority` (D9) | `crates/nsshared-rendezvous/src/auth.rs::Hello` (`sign`, `verify`), `crates/nsshared-rendezvous/src/auth.rs::ACTOR_CONTEXT`, `crates/nsshared-rendezvous/src/transport.rs::Request::Hello` | `crates/nsshared-rendezvous/tests/rendezvous/auth.rs::hello_signs_context_nonce_and_authority`, `crates/nsshared-rendezvous/tests/rendezvous/hello.rs::hello_signatures_match_vectors` | implemented |
| ns/rendezvous.md §4 (61) | Strict Ed25519 verification; one `hello` per connection; later requests belong to the actor | `crates/nsshared-rendezvous/src/auth.rs::Hello::verify`, `crates/nsshared-rendezvous/src/auth.rs::AuthError::InvalidSignature` (`invalid_actor`) | `crates/nsshared-rendezvous/tests/rendezvous/auth.rs::hello_rejects_wrong_nonce_authority_actor_and_signature`, `crates/nsshared-rendezvous/tests/rendezvous/hello.rs::rejected_hellos_match_vectors` | verification implemented; connection binding and the single `hello`: out of scope: nsgw relay |
| ns/rendezvous.md §4 (62) | Actor keys are fresh per mailbox and never a device identity | none | none | out of scope: nsplane client |
| ns/rendezvous.md §4 (63) | Reconnect on any member with a new challenge and the same actor; no `resume` | `crates/nsshared-rendezvous/src/phase.rs::Mailbox` (transitions take the actor, not a connection) | none | state model implemented; reconnecting: out of scope: nsplane client, nsgw relay |
| ns/rendezvous.md §5.1 (69-85) | Mailbox model: 16-byte id, `kind` `[a-z0-9-]{1,32}`, owner, admission, candidates 1-4 (1 for `first`), `expires <= now + 900`, 8 digits, intro, waiting, peer, rejects, two queues, stage | `crates/nsshared-rendezvous/src/phase.rs::Mailbox`, `crates/nsshared-rendezvous/src/phase.rs::Actor`, `crates/nsshared-rendezvous/src/message.rs::MailboxId`, `crates/nsshared-rendezvous/src/message.rs::Kind`, `crates/nsshared-rendezvous/src/message.rs::Admission`, `crates/nsshared-rendezvous/src/message.rs::Stage`, `crates/nsshared-rendezvous/src/message.rs::Digits` (`Hash` for a broker lookup index), `crates/nsshared-rendezvous/src/message.rs::Waiting`, `crates/nsshared-rendezvous/src/limits.rs::MAILBOX_ID_BYTES`, `crates/nsshared-rendezvous/src/limits.rs::DIGITS_LEN` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::open_validates_the_request`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::lookup_digits_and_kind_are_validated`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::expires_never_changes`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::digits_key_a_lookup_index_by_value` | implemented; generating ids and digits: out of scope: nsgw relay |
| ns/rendezvous.md §5.2 (89-102) | Request and result table: `directory`, `publish`, `lookup_node`, `hello`, `open`, `lookup` (D5), `join`, `admit`, `reject`, `send`, `recv`, `close` | `crates/nsshared-rendezvous/src/transport.rs::Request`, `crates/nsshared-rendezvous/src/transport.rs::Response`, `crates/nsshared-rendezvous/src/message.rs::OpenRequest`, `crates/nsshared-rendezvous/src/message.rs::JoinRequest`, `crates/nsshared-rendezvous/src/message.rs::AdmitRequest`, `crates/nsshared-rendezvous/src/message.rs::RejectRequest`, `crates/nsshared-rendezvous/src/message.rs::SendRequest`, `crates/nsshared-rendezvous/src/message.rs::RecvRequest`, `crates/nsshared-rendezvous/src/message.rs::CloseRequest`, `crates/nsshared-rendezvous/src/message.rs::Opened`, `crates/nsshared-rendezvous/src/message.rs::Found`, `crates/nsshared-rendezvous/src/message.rs::Sent`, `crates/nsshared-rendezvous/src/message.rs::MailboxView`, `crates/nsshared-rendezvous/src/message.rs::MailboxMessage` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::every_request_round_trips`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::every_response_round_trips`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::lookup_digits_and_kind_are_validated`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::valid_requests_match_vectors`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::valid_responses_match_vectors` | implemented |
| ns/rendezvous.md §5.2 (104) | `ttl` 1-900 s; `intro` at most 4 KiB, `data` at most 8 KiB | `crates/nsshared-rendezvous/src/limits.rs::MIN_TTL_SECONDS`, `crates/nsshared-rendezvous/src/limits.rs::MAX_TTL_SECONDS`, `crates/nsshared-rendezvous/src/limits.rs::MAX_INTRO_BYTES`, `crates/nsshared-rendezvous/src/limits.rs::MAX_DATA_BYTES`, `crates/nsshared-rendezvous/src/message.rs::OpenRequest`, `crates/nsshared-rendezvous/src/message.rs::SendRequest` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::out_of_range_values_are_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::open_validates_the_request`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::rejected_messages_match_vectors` | implemented |
| ns/rendezvous.md §5.2 (105) | `recv` returns `waiting` only to the owner and only messages to the requester with `seq > after`; `after` acknowledges and deletes | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::recv`, `crates/nsshared-rendezvous/src/message.rs::MailboxView` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::recv_views_by_role`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::closing_drains_then_removes_on_acknowledgement` | implemented |
| ns/rendezvous.md §5.2 (106) | `wait_ms` 0-20000; any change wakes a pending `recv` at once | `crates/nsshared-rendezvous/src/limits.rs::MAX_WAIT_MS`, `crates/nsshared-rendezvous/src/message.rs::RecvRequest`, `crates/nsshared-rendezvous/src/phase.rs::Outcome` (`wake`) | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::out_of_range_values_are_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::admit_makes_the_peer_and_drops_the_others` | validation and wake lists implemented; long-poll timing: out of scope: nsgw relay |
| ns/rendezvous.md §5.3 (112) | `open`: stage `open`, non-colliding 8 digits | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::open` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::open_validates_the_request` | implemented; digit allocation and retry: out of scope: nsgw relay |
| ns/rendezvous.md §5.3 (113) | `join` with `admission = owner`: added to `waiting`, `capacity` when full, owner cannot join | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::join` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::join_with_owner_admission`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::join_outside_open_is_wrong_stage` | implemented |
| ns/rendezvous.md §5.3 (114) | `join` with `admission = first`: becomes the peer, stage `admitted`, digits removed | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::join`, `crates/nsshared-rendezvous/src/phase.rs::IndexChange` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::join_with_first_admission` | implemented |
| ns/rendezvous.md §5.3 (115) | `admit`: candidate becomes the peer, stage `admitted`, digits and other candidates removed | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::admit` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::admit_makes_the_peer_and_drops_the_others` | implemented |
| ns/rendezvous.md §5.3 (116) | `reject` of a candidate removes it; the actor can never join again before expiry (decision 11) | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::reject`, `crates/nsshared-rendezvous/src/phase.rs::Mailbox::rejected` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::reject_records_a_candidate`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::rejected_set_is_bounded` | implemented |
| ns/rendezvous.md §5.3 (117) | `reject` of the peer: queues cleared, peer cleared, back to `open` with the same digits, `rejects + 1`, closed at 3 | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::reject`, `crates/nsshared-rendezvous/src/limits.rs::MAX_PEER_REJECTS` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::reject_evicts_the_peer_and_restores_the_digits`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::third_eviction_closes_the_mailbox`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::reject_of_a_closing_peer_is_wrong_stage` | implemented |
| ns/rendezvous.md §5.3 (118) | `send` only in `admitted`; `seq` per direction from 1 | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::send` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::send_is_admitted_only_and_counts_per_direction` | implemented |
| ns/rendezvous.md §5.3 (119) | Owner or peer `close`: stage `closing`, no new `send`, the other side drains; removed on acknowledgement, the other side's `close` or after 30 s | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::close`, `crates/nsshared-rendezvous/src/phase.rs::Mailbox::removal_due`, `crates/nsshared-rendezvous/src/limits.rs::CLOSING_GRACE_SECONDS` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::owner_close_of_an_open_mailbox_removes_it`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::closing_drains_then_removes_on_acknowledgement`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::closing_with_an_empty_queue_shows_closing_once`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::closing_removes_when_the_other_side_closes`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::closing_removes_after_the_grace_period` | implemented |
| ns/rendezvous.md §5.3 (120) | Candidate `close` removes only itself | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::close` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::candidate_close_removes_only_itself` | implemented |
| ns/rendezvous.md §5.3 (121) | Owner or peer inactive for 180 s removes the mailbox, checked every 10 s | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::removal_due`, `crates/nsshared-rendezvous/src/limits.rs::INACTIVITY_SECONDS`, `crates/nsshared-rendezvous/src/limits.rs::SWEEP_INTERVAL_SECONDS` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::inactivity_removes_the_mailbox` | rule implemented; sweeping: out of scope: nsgw relay |
| ns/rendezvous.md §5.3 (122) | Absolute expiry removes within 10 s; lifetime never above 15 minutes, not even across restarts | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::removal_due` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::absolute_expiry_removes_the_mailbox`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::expires_never_changes` | rule implemented; sweeping and restart handling: out of scope: nsgw relay |
| ns/rendezvous.md §5.3 (124) | Lookups, candidates and rejected guesses never extend a mailbox or invalidate others | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::lookup_view`, `crates/nsshared-rendezvous/src/phase.rs::Mailbox` (no transition changes `expires`) | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::expires_never_changes` | implemented |
| ns/rendezvous.md §5.3 (125) | Mailbox state in private storage, apart from the permanent safety marks | none | none | out of scope: nsgw relay |
| ns/rendezvous.md §5.3 (126) | One rendezvous owner per owner epoch in a region; members forward requests; pending `recv` held by the owner; a fence change answers `unavailable` (decision 15) | `crates/nsshared-rendezvous/src/error.rs::ErrorCode::retry_on_next_member` | `crates/nsshared-rendezvous/tests/rendezvous/error.rs::only_unavailable_moves_to_the_next_member` | client retry on `unavailable` implemented; forwarding bodies, owner election, fencing and holding `recv`: out of scope: relay (removed 2026-10-03) |
| ns/rendezvous.md §5.4 (132-142) | `Directory {version >= 1, relays}` (at most 576); `RelayEntry {id != 0, code, host, ips 1-4, port, capabilities}` | `crates/nsshared-rendezvous/src/directory.rs::Directory` (`new`), `crates/nsshared-rendezvous/src/directory.rs::RelayEntry` (`new`), `crates/nsshared-rendezvous/src/directory.rs::MAX_RELAYS`, `crates/nsshared-rendezvous/src/directory.rs::MAX_RELAY_IPS`, `crates/nsshared-rendezvous/src/directory.rs::CODE_LETTERS`, `crates/nsshared-rendezvous/src/directory.rs::DirectoryError` | `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::entry_fields_and_relay_id`, `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::entry_field_rules`, `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::directory_rules`, `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::at_most_576_relays`, `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::decoding_validates_every_rule` | implemented |
| ns/rendezvous.md §5.4 (144) | Relay identity is `host:port` | `crates/nsshared-rendezvous/src/directory.rs::RelayEntry::relay_id` | `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::entry_fields_and_relay_id` | implemented |
| ns/rendezvous.md §5.4 (145) | Connect to `ips` and `port`, SNI and certificate check with `host`, optional DNS refresh | none | none | out of scope: nsplane client |
| ns/rendezvous.md §5.4 (146) | `id`, `code`, `host` unique; ids and codes permanent; updates add entries or change `ips` / `capabilities` with a higher version; equal versions identical; short code letters per quick §4 | `crates/nsshared-rendezvous/src/directory.rs::Directory::new`, `crates/nsshared-rendezvous/src/directory.rs::check_update`, `crates/nsshared-rendezvous/src/directory.rs::CODE_LETTERS` | `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::directory_rules`, `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::update_rules` | implemented; unknown-prefix refresh: out of scope: nsplane client |
| Account Network directory projection | Higher versions may remove relays; an observed ID/code assignment remains reserved across removal and restart; equal versions are identical | `crates/nsshared-rendezvous/src/directory.rs::check_projected_update`, `crates/nsshared-rendezvous/src/directory.rs::ProjectionHistory` | `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::network_projection_may_remove_and_restore_its_original_relay`, `crates/nsshared-rendezvous/tests/rendezvous/directory.rs::network_projection_rejects_rollback_and_retired_code_reuse` | implemented; consumers persist history |
| ns/rendezvous.md §5.4 (147) | Built-in directory uses `*.relay.ns.io` names | none | none | out of scope: nsplane client |
| ns/rendezvous.md §6 (153-154) | 10000 stored mailboxes; 3 active mailboxes per actor | `crates/nsshared-rendezvous/src/phase.rs::check_stored_mailboxes`, `crates/nsshared-rendezvous/src/phase.rs::check_actor_mailboxes`, `crates/nsshared-rendezvous/src/phase.rs::check_stored_mailboxes_within`, `crates/nsshared-rendezvous/src/phase.rs::check_actor_mailboxes_within` (configured limits), `crates/nsshared-rendezvous/src/limits.rs::MAX_MAILBOXES`, `crates/nsshared-rendezvous/src/limits.rs::MAX_MAILBOXES_PER_ACTOR` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::broker_limits`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::broker_limits_within_a_configured_limit` | checks implemented; counting: out of scope: nsgw relay |
| ns/rendezvous.md §6 (155-157) | 4 candidates, 16 rejected actors, 3 peer rejects per mailbox | `crates/nsshared-rendezvous/src/limits.rs::MAX_CANDIDATES`, `crates/nsshared-rendezvous/src/limits.rs::MAX_REJECTED_ACTORS`, `crates/nsshared-rendezvous/src/limits.rs::MAX_PEER_REJECTS` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::join_with_owner_admission`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::rejected_set_is_bounded`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::third_eviction_closes_the_mailbox` | implemented |
| ns/rendezvous.md §6 (158) | `intro` / `data` 4 KiB / 8 KiB | see §5.2 (103) row | see §5.2 (103) row | implemented |
| ns/rendezvous.md §6 (159-160), updated by the [v1 reply budget](#v1-reply-budget) | Per direction 16 unacknowledged messages and a full recipient view within the encoded reply budget; per mailbox 256 messages / 512 KiB cumulative | `crates/nsshared-rendezvous/src/phase.rs::Mailbox::send`, `crates/nsshared-rendezvous/src/limits.rs::MAX_UNACKED_MESSAGES`, `crates/nsshared-rendezvous/src/limits.rs::MAX_MAILBOX_MESSAGES`, `crates/nsshared-rendezvous/src/limits.rs::MAX_MAILBOX_BYTES` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::unacknowledged_message_limit_per_direction`, `crates/nsshared-rendezvous/tests/rendezvous/reply_budget.rs::production_send_admits_an_exact_cap_and_refuses_cap_plus_one`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::cumulative_message_limit_per_mailbox`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::cumulative_byte_limit_per_mailbox` | implemented |
| ns/rendezvous.md §6 (161-162) | 64 MiB queued bytes globally; pending `recv` 1 per connection, 4096 globally | `crates/nsshared-rendezvous/src/phase.rs::check_queued_bytes`, `crates/nsshared-rendezvous/src/phase.rs::check_pending_recv`, `crates/nsshared-rendezvous/src/phase.rs::check_queued_bytes_within`, `crates/nsshared-rendezvous/src/phase.rs::check_pending_recv_within` (configured limits), `crates/nsshared-rendezvous/src/phase.rs::Mailbox::queued_bytes`, `crates/nsshared-rendezvous/src/limits.rs::MAX_QUEUED_BYTES`, `crates/nsshared-rendezvous/src/limits.rs::MAX_PENDING_RECV_PER_CONNECTION`, `crates/nsshared-rendezvous/src/limits.rs::MAX_PENDING_RECV` | `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::broker_limits`, `crates/nsshared-rendezvous/tests/rendezvous/phase.rs::broker_limits_within_a_configured_limit` | checks implemented; counting: out of scope: nsgw relay |
| ns/rendezvous.md §6 (163) | Message size 16 KiB | `crates/nsshared-rendezvous/src/limits.rs::MAX_MESSAGE_BYTES`, `crates/nsshared-rendezvous/src/transport.rs::MAX_MESSAGE_BYTES` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::oversize_messages_are_rejected_before_parsing` | implemented |
| ns/rendezvous.md §6 (164-166) | Lookup, open and per-connection request rates | `crates/nsshared-rendezvous/src/limits.rs::LOOKUPS_PER_IP_PER_MINUTE`, `crates/nsshared-rendezvous/src/limits.rs::LOOKUPS_PER_SECOND`, `crates/nsshared-rendezvous/src/limits.rs::OPENS_PER_IP_PER_MINUTE`, `crates/nsshared-rendezvous/src/limits.rs::OPENS_PER_SECOND`, `crates/nsshared-rendezvous/src/limits.rs::REQUESTS_PER_CONNECTION_PER_SECOND` | none | constants implemented (no direct test); enforcement: out of scope: nsgw relay |
| ns/rendezvous.md §6 (168) | Every limit is a relay configuration item; the table gives production defaults | `crates/nsshared-rendezvous/src/limits.rs` (module docs) | none | defaults implemented; configuration: out of scope: nsgw relay |
| ns/rendezvous.md §7 (172) | Exactly 15 error codes | `crates/nsshared-rendezvous/src/error.rs::ErrorCode` (`ALL`, `as_str`, `FromStr`), `crates/nsshared-rendezvous/src/error.rs::UnknownErrorCode` | `crates/nsshared-rendezvous/tests/rendezvous/error.rs::exactly_the_fifteen_codes` | implemented |
| V1 durable replay | `unknown_mailbox` covers an absent or expired mailbox and is the terminal receive refusal when a restored view still exceeds budget after the recipient's known acknowledgement. The refusal leaves the stored state intact. | `crates/nsshared-rendezvous/src/error.rs::ErrorCode`, `crates/nsshared-rendezvous/src/phase.rs::Mailbox::recv` | `crates/nsshared-rendezvous/tests/rendezvous/legacy_replay.rs::legacy_oversize_stays_hidden_until_sweep`, `crates/nsshared-rendezvous/tests/rendezvous/legacy_replay.rs::legacy_oversized_history_keeps_the_other_direction_usable` | implemented |
| ns/rendezvous.md §7 (174) | Errors never carry digits, payloads or untrusted input; only transport failures and `unavailable` move to the next region member | `crates/nsshared-rendezvous/src/error.rs::ErrorCode` (a code is the whole error), `crates/nsshared-rendezvous/src/error.rs::ErrorCode::retry_on_next_member` | `crates/nsshared-rendezvous/tests/rendezvous/error.rs::only_unavailable_moves_to_the_next_member` | implemented; retrying: out of scope: nsplane client |
| ns/rendezvous.md §9 (182-191) | Pairing on the mailbox: `open {admission: owner, candidates: 4, intro: Invite}`, `join {intro: Join}`, ACCEPT and COMPLETE through `send` | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/rendezvous.md §9 (182-191) | v1 `Hello`, `SealedToken` and pairing tokens removed | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/rendezvous.md §9 (182-191) | File transfer: `open {admission: first, candidates: 1, intro: CPace Ya}`; CPace, `TransferHello`, `reject` on a wrong password | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/rendezvous.md §11 (201) | Path and subprotocol `/rendezvous/v1`, `ns-rendezvous-v1` | see §3 (28) row | see §3 (28) row | implemented |
| ns/rendezvous.md §11 (202) | One `hello` per connection with an ephemeral actor key instead of per-request proofs | see §4 rows | see §4 rows | implemented |
| ns/rendezvous.md §11 (203-205) | Application-neutral operations, two acknowledged queues, `recv` long poll instead of v1 invite / select / deliver / poll | see §5.2 and §5.3 rows | see §5.2 and §5.3 rows | implemented |
| ns/rendezvous.md §11 (206) | Byte strings as base64url instead of JSON arrays | see §3 (29) row | see §3 (29) row | implemented |
| ns/rendezvous.md §11 (207-208) | Capability announcements; directory `host`, `ips`, `port`, `capabilities` | see §3.1 and §5.4 rows | see §3.1 and §5.4 rows | implemented |

## ns/quick-v2.md

| Spec reference | Requirement | Code | Tests | Status |
| --- | --- | --- | --- | --- |
| ns/quick-v2.md §2.3 (69, 71, 73-79) | Demo identity seeds `SHA-256(label)` | none in this crate; the generator derives every seed the same way (`tools/vectors/nsvec/derive.py`) | none in this crate | implemented in nsshared-wire (see its §2.3 row) and in the generator |
| ns/quick-v2.md §3.2 (105, 107) | Records are valid only with a service period of at most 604800 s (decision 16); relays do not answer with expired records | `nsshared_proto::NodeRecord::decode` through `crates/nsshared-rendezvous/src/registry.rs::verify_publish`, `crates/nsshared-rendezvous/src/registry.rs::RegistryEntry::apply_publish` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::service_period_above_seven_days_is_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::invalid_or_expired_records_are_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/registry.rs::rejected_publishes_match_vectors` | implemented; region parts removed 2026-10-03 (relay-owned); ns-owned parts moved to ns 2026-10-03 |
| ns/quick-v2.md §7.1 (186) | Registry domain = directory entries announcing `registry`, or the single configured relay | `crates/nsshared-rendezvous/src/registry.rs::registry_domain`, `crates/nsshared-rendezvous/src/registry.rs::single_relay_domain` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::registry_domain_keeps_only_registry_entries`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::small_domains` | implemented |
| ns/quick-v2.md §7.1 (187) | HRW weight `BLAKE2s(out = 8, key = "ns-registry-shard-v2")(node_id ‖ id_be16)`, descending, ties by `id` ascending, first two | `crates/nsshared-rendezvous/src/registry.rs::shard_weight`, `crates/nsshared-rendezvous/src/registry.rs::shard_order`, `crates/nsshared-rendezvous/src/registry.rs::shard_relays`, `crates/nsshared-rendezvous/src/registry.rs::SHARD_LABEL` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::shard_weight_is_keyed_blake2s_of_node_id_and_be16_id`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::shard_order_sorts_by_weight_descending`, `crates/nsshared-rendezvous/tests/rendezvous/registry.rs::shard_order_matches_vectors` | implemented |
| ns/quick-v2.md §7.1 (188) | A directory change moves few shards; republish after it; lookups ask the first two, then the third and fourth | `crates/nsshared-rendezvous/src/registry.rs::lookup_relays` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::adding_one_entry_moves_only_shards_that_now_include_it`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::small_domains` | ordering implemented; republishing and lookup order: out of scope: nsplane client |
| ns/quick-v2.md §7.1 (189) | Region shard relays replicate records in REGISTRY_RECORD under §3.3 (decision 15) | none | none | out of scope: relay (removed 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §7.2 (193, 195-198) | `publish {record, dns, proof}` → `published {expires}`, `lookup_node {node_id}` → `record {record}` or `null`, no `hello` (D6, D7) | `crates/nsshared-rendezvous/src/message.rs::PublishRequest`, `crates/nsshared-rendezvous/src/message.rs::Published`, `crates/nsshared-rendezvous/src/message.rs::LookupNodeRequest`, `crates/nsshared-rendezvous/src/message.rs::RecordResult`, `crates/nsshared-rendezvous/src/transport.rs::Operation::requires_hello` | `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::every_request_round_trips`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::every_response_round_trips`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::only_directory_publish_and_lookup_node_skip_hello`, `crates/nsshared-rendezvous/tests/rendezvous/mailbox.rs::valid_requests_match_vectors` | implemented; offering them only with `registry`: out of scope: nsgw relay |
| ns/quick-v2.md §7.2 (200-201) | `dns` is `"none"` (default, also when omitted), `"address"` or `"record"`; `dns_u8` is 0, 1 or 2 | `crates/nsshared-rendezvous/src/message.rs::DnsPublication` (`as_u8`, `publishes_address`, `publishes_record`), `crates/nsshared-rendezvous/src/message.rs::PublishRequest` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::dns_publication_levels`, `crates/nsshared-rendezvous/tests/rendezvous/transport.rs::publish_dns_level_is_a_string_and_defaults_to_none`, `crates/nsshared-rendezvous/tests/rendezvous/registry.rs::publish_proofs_match_vectors` | implemented (2026-10-04); publishing the AAAA / TXT: out of scope: the registry operator's authoritative DNS |
| ns/quick-v2.md §7.2 (201) | `proof = Ed25519_I("ns/registry-publish/v2" ‖ nonce ‖ authority ‖ SHA-256(record) ‖ dns_u8)` | `crates/nsshared-rendezvous/src/registry.rs::publish_proof_message`, `crates/nsshared-rendezvous/src/registry.rs::create_publish_proof`, `crates/nsshared-rendezvous/src/registry.rs::publish_request`, `crates/nsshared-rendezvous/src/registry.rs::PUBLISH_CONTEXT` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::proof_message_layout`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::proof_round_trip`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::proof_fails_for_any_changed_input`, `crates/nsshared-rendezvous/tests/rendezvous/registry.rs::publish_proofs_match_vectors` | implemented |
| ns/quick-v2.md §7.2 (202) | Relay checks validity, expiry, proof and lenient responsibility, then §3.3; `conflict` or `invalid_message` (decisions 12, 13) | `crates/nsshared-rendezvous/src/registry.rs::verify_publish`, `crates/nsshared-rendezvous/src/registry.rs::VerifiedPublish`, `crates/nsshared-rendezvous/src/registry.rs::is_responsible`, `crates/nsshared-rendezvous/src/registry.rs::check_responsible`, `crates/nsshared-rendezvous/src/registry.rs::RegistryEntry::apply_publish` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::any_flipped_record_byte_is_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::invalid_or_expired_records_are_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::first_publish_is_accepted`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::higher_generation_is_accepted_and_lower_rejected`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::same_generation_refresh_replaces_the_record`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::conflict_latches_until_a_higher_generation`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::apply_rejects_foreign_or_expired_publishes`, `crates/nsshared-rendezvous/tests/rendezvous/registry.rs::rejected_publishes_match_vectors` | implemented |
| ns/quick-v2.md §7.2 (204-205) | Tiers tracked per revision `(gen, issued_at)`: a larger revision replaces, an equal one adds (two tiers latch a publication conflict, no DNS), a smaller one changes nothing; no DNS while the record conflict is latched | `crates/nsshared-rendezvous/src/registry.rs::RegistryEntry` (`apply_publish`, `dns`, `is_publish_conflicted`, `publish_revision`) | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::tier_changes_need_a_larger_revision`, `crates/nsshared-rendezvous/tests/rendezvous/registry_state_rules.rs::merge_takes_the_larger_revision_and_unions_equal_ones` | implemented (2026-10-07) |
| ns/quick-v2.md §7.6 (231-244) | `RegistryState = [1, RecordState, pub_gen, pub_issued_at, tiers]` export, validated restore, member merge (deleted states are empty) | `crates/nsshared-rendezvous/src/registry.rs::RegistryEntry` (`encode`, `decode`, `merge`), `crates/nsshared-rendezvous/src/registry.rs::RegistryStateError` | `crates/nsshared-rendezvous/tests/rendezvous/registry_state_rules.rs::member_merge_is_commutative_associative_and_idempotent`, `crates/nsshared-rendezvous/tests/rendezvous/registry_state_rules.rs::decode_refutations`, `crates/nsshared-rendezvous/tests/rendezvous/registry_state.rs::merges_match_vectors_both_ways` | implemented (2026-10-07) |
| ns/quick-v2.md §7.2 (206) | `lookup_node`: full 12-byte ID, unexpired records only, `conflict` while latched, no enumeration | `crates/nsshared-rendezvous/src/registry.rs::lookup`, `crates/nsshared-rendezvous/src/message.rs::LookupNodeRequest` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::lookup_semantics` | implemented |
| ns/quick-v2.md §7.2 (207) | Records deleted within 10 s after `expires` | `crates/nsshared-rendezvous/src/registry.rs::RegistryEntry::deletion_due`, `crates/nsshared-rendezvous/src/registry.rs::DELETION_GRACE_SECONDS` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::deletion_grace`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::deleted_state_accepts_a_fresh_record` | rule implemented; deleting: out of scope: nsgw relay |
| ns/quick-v2.md §7.3 (211-216) | When nodes publish and look up | none | none | out of scope: nsplane client |
| ns/quick-v2.md §7.4 (220-224) | 10⁷ records, `capacity` when full; publish and `lookup_node` rates | `crates/nsshared-rendezvous/src/registry.rs::MAX_RECORDS`, `crates/nsshared-rendezvous/src/registry.rs::PUBLISHES_PER_IP_PER_MINUTE`, `crates/nsshared-rendezvous/src/registry.rs::PUBLISH_INTERVAL_PER_IDENTITY_SECONDS`, `crates/nsshared-rendezvous/src/registry.rs::PUBLISHES_PER_SECOND`, `crates/nsshared-rendezvous/src/registry.rs::LOOKUP_NODES_PER_IP_PER_MINUTE`, `crates/nsshared-rendezvous/src/registry.rs::LOOKUP_NODES_PER_SECOND` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::constants_match_the_spec` | constants implemented; enforcement: out of scope: nsgw relay |
| ns/quick-v2.md §7.5 (228) | Clients check `BLAKE2s-96(I) = node ID`, validity and expiry of a lookup result | `crates/nsshared-rendezvous/src/registry.rs::verify_lookup_result`, `crates/nsshared-rendezvous/src/registry.rs::LookupError` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::client_verifies_lookup_results` | implemented |
| ns/quick-v2.md §8.5 (315) | RENDEZVOUS_REQUEST / RENDEZVOUS_RESPONSE bodies (control only, up to 20480 bytes) and REGISTRY_RECORD body (control only, 4096) (decision 15) | none | none | out of scope: relay (removed 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Invite `[ver = 2, record_a, e_a, authority, expires, name, sig_a]`, signed under `ns/pairing-invite/v2` (decision 14) | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Join `[ver = 2, record_b, e_b, mailbox_id, invite_hash, name, sig_b]`, signed under `ns/pairing-join/v2` | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Message `[ver = 2, type, body]`: ACCEPT `[join_hash, sig]` under `ns/pairing-accept/v2`, COMPLETE `[]` | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | `invite_hash` / `join_hash` = SHA-256 of the complete encodings | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | `psk = HKDF-SHA256(X25519(e_a, e_b), info = "ns/pairing-psk/v2" ‖ I_a ‖ I_b ‖ invite_hash ‖ join_hash)`; all-zero DH rejected; ephemerals fresh per pairing | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Step 1: `open {kind: "pairing", admission: owner, candidates: 4, ttl, intro: Invite}`, `ttl` default 600, at most 900 | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Step 2: joiner checks signature, record, signer = `record_a.I`, `authority` = dialed relay, `now < expires`; `Removed` and address-group checks | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Step 3: `join {id, intro: Join}` | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Step 4: inviter checks signature, record, `mailbox_id`, `invite_hash`; `admit` one, `reject` the rest, send ACCEPT | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | Steps 5-7: install after ACCEPT, prepare within 5 s, COMPLETE and `close` | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §10.2 (364-372) | The relay cannot forge Invite, Join or ACCEPT | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §12.1 (454) | Canonical CBOR mailbox payloads and region bodies; non-canonical input and trailing bytes rejected before signatures | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |
| ns/quick-v2.md §12.2 (458) | Pure Ed25519 with strict verification | `crates/nsshared-rendezvous/src/crypto.rs` (`verify_strict`) | `crates/nsshared-rendezvous/tests/rendezvous/auth.rs::hello_rejects_wrong_nonce_authority_actor_and_signature`, `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::proof_fails_for_any_changed_input` | implemented; ns-owned parts moved to ns 2026-10-03 |
| ns/quick-v2.md §12.2 (463, 467) | Contexts `ns/registry-publish/v2`, `ns/pairing-invite/v2`, `ns/pairing-join/v2`, `ns/pairing-accept/v2`, `ns/pairing-psk/v2` | `crates/nsshared-rendezvous/src/registry.rs::PUBLISH_CONTEXT` | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::constants_match_the_spec`, `crates/nsshared-rendezvous/tests/rendezvous/registry.rs::publish_proofs_match_vectors` | implemented; ns-owned parts moved to ns 2026-10-03 |
| ns/quick-v2.md §12.3 (474) | Record service period at most 604800 s (decision 16) | see §3.2 row | see §3.2 row | implemented |
| ns/quick-v2.md §12.3 (482) | Registry shard replicas 2, lookups ask at most 4 | `crates/nsshared-rendezvous/src/registry.rs::shard_relays`, `crates/nsshared-rendezvous/src/registry.rs::lookup_relays` (`nsshared_proto::constants::REGISTRY_SHARD_REPLICAS`, `nsshared_proto::constants::REGISTRY_LOOKUP_MAX`) | `crates/nsshared-rendezvous/tests/rendezvous/registry_rules.rs::small_domains`, `crates/nsshared-rendezvous/tests/rendezvous/registry.rs::shard_order_matches_vectors` | implemented |
| ns/quick-v2.md §12.3 (483) | Pairing mailbox TTL default 600 s, at most 900 s | none | none | out of scope: ns (moved 2026-10-03; last in tag `v0.1.0`) |

## Vectors

`tools/vectors` is an independent conformance vector generator for both
crates. It implements the specification text with the Python standard library
only (pure Ed25519 with strict verification, X25519, SHA-256, keyed BLAKE2s,
HKDF-SHA256 and the canonical CBOR subset of quick-v2 §12.1) and never builds,
calls or reads the output of the Rust crates, so the fixtures cross-check the
implementation.

- **Layout.** `tools/vectors/generate.py` is the entry point;
  `tools/vectors/nsvec` holds the primitives, `nsvec/selftest.py` (every
  primitive is checked against RFC 8032, RFC 7748, RFC 5869 and RFC 8949
  vectors before any fixture is written) and `nsvec/producers/<crate>/...`, one
  module per fixture file with `CRATE`, `GROUP`, `TITLE`, `SPEC`, `EXTERNAL` and
  `vectors()`.
- **Fixtures.** Each producer writes `crates/<CRATE>/tests/vectors/<GROUP>.vec`,
  read by the test module of the same path. `nsshared-rendezvous`: `hello`,
  `registry`, `registry-state` and `mailbox`, consumed by
  `crates/nsshared-rendezvous/tests/rendezvous/{hello,registry,registry_state,mailbox}.rs`
  through `crates/nsshared-testkit/src/vectors.rs`.
- **Format.** A `.vec` file starts with `#` header lines naming the title, the
  generator, the specification in this repository and the sections of the
  external docs at their pin. Vectors are separated by one
  blank line; each line is `key = value`, with bytes as lowercase hex,
  integers in decimal and text verbatim to the end of the line. Every vector
  starts with `name = ...`; negative vectors carry `expect = reject` and
  `reason = ...`. Fixtures are generated, never edited by hand.
- **Commands.** `just vectors` runs the self-test and rewrites every fixture.
  `just vectors-check` runs the self-test and fails on any missing, extra or
  differing fixture; it is part of `just qa`.
