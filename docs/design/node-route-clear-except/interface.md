# Node route clear-except interface

A Node can remove orphaned route selections left by older clients after an
Exit provider switch. One command ends every active selection of its exact
current signed source except an optional selection ID. The operation covers
all route selections of that source, including Exit and explicit Subnet
selections.

## Shared contract

Use `NODE_ROUTE_CLEAR_EXCEPT` (`node.route.clear-except.v1`) on the confidential
control endpoint. NSD and ns adopt this operation together and require support
for it. The command decoder refuses unknown action tags.

Construct the command with `RouteCommand::clear_except(binding, request_id,
keep)`. The canonical CBOR command is
`[1, bstr(SignedSourceBinding), request_id, keep_slot, [2]]`. The keep slot is
16 bytes and contains the selection ID to preserve, or 16 zero bytes for
`None`. Zero remains invalid in the Select and exact Clear ID slot. The request
ID is nonzero and unique within the exact signed source across all route
actions. A keep ID matches any active generation under that exact source.
If there is no keep ID or the ID matches no active row, the command ends
all active rows of that source. The command succeeds when there are no rows
to end.

Use the existing route carrier verification and nonce observation. The request
signer must be both the recipient and the Node named by the NSD-signed binding.
The envelope names NSD as recipient and binds the operation and exact command
bytes. NSD signs the response for that Node using the same operation and
attempt nonce. Each retry uses a fresh nonce and timestamp with the identical
command, including its request ID and keep slot.

The immutable receipt embeds the full command, with `selection_generation = 0`
and `outcome = RouteOutcome::ClearedExcept` (wire value 3). Every successful sweep,
including a no-op, has this receipt. Zero allocates no selection generation.
The receipt records completion of the sweep and carries no assertion that the
kept selection existed, that it still exists or that routing was applied.
A replay returns the original bytes with `replayed = true` and performs no
mutation, including after source replacement or a later select. Reusing a
committed request ID with different command bytes under the same signed source
returns `RouteError::Conflict`.

## NSD transaction

Mount the new method on the ordinary Node path in `envelope/control_reports`
and `envelope/node_routes`, with the existing enrollment admission, signature
checks and nonce recording. Require the exact operation/action match.
In `node_route_selection::execute_inner`, take the same Network and source
locks as Select and exact Clear. Look up the original receipt by canonical
signed binding and request ID. Authenticate replays and return them before any
write. For a new command, recheck current source custody inside the transaction
and apply `RouteDecision::ClearExcept { keep }`. It requires source authority
and has no provider or route-use admission dependency.

Load active rows with `load_current(conn, &key, Some(&binding))`, where
`binding` is the canonical exact signed binding. The stable coordination key
alone also covers other source generations. Verify stored command and source
custody for eligible rows, and check exact signed binding equality before any
end. Skip the kept ID. Call `end_selection` for each remaining exact active row
inside the same transaction. This preserves its Exit custody and payer retire
path and the ordinary Subnet continuity path. An error on any row rolls back
every end, all associated custody changes and the new receipt. Other Nodes,
profiles, source generations, inactive rows and the kept row are outside the
write set. Leave machine-retirement evidence to the separate machine lifecycle
path.

Store the receipt in the existing immutable receipt table in the same
transaction. A previously ended row stays in history and the Select allocator
still advances from retained generations. Wake affected publication projection
through the existing post-commit path when a new sweep changes rows. A
sweep and any Select are distinct transactions serialized under the same
source lock. A Select committed before a sweep is included in its snapshot
unless its ID is kept. A Select committed afterward follows normal admission
and allocates its own generation.

Use HTTP 403 with the exact body `Node route selection resource conflict`
for a Select rejected by the same-resource/different-ID guard. This identifies
the collision separately from the HTTP 409 pending-application refusals and the
generic request-ID content-conflict refusal.

## ns recovery

Run recovery after authenticating the current membership and source. On startup
or recovery when local custody may disagree with NSD (for example after upgrading
from an affected client), keep the exact-source selection ID ns still intends
to retain. Use `None` when it intends to retain none. Resolve any pending select
with an ambiguous result by replaying its exact command first, then choose the
keep ID from resolved local intent. A receipt for an old source is never a keep
ID for the new source. Account for other locally desired selections under the
same source, since only one ID can survive. Reconcile desired routes through
normal Select/admission if needed.

Classify the exact resource-collision refusal on the authenticated NSD
transport before the permanent-refusal handler changes local state.
After a Select gets that definitive refusal once, pause the pending Select
and issue one sweep before retrying it. Preserve the previously
recorded active ID for this source if still desired. Give the sweep its own
request ID and durable pending state alongside the frozen Select. Once the
sweep receipt is verified under the same current source, retry the original
Select with the same immutable bytes and a fresh carrier attempt. The
definitive resource rejection stored no Select receipt. Surface a second
collision through normal error handling. A request-ID collision, generic
refusal, pending application or ambiguous transport failure does not trigger
a sweep.

Serialize recovery with existing route intent and transmission gates. Resolve
or replay a sent sweep before transmitting a later Select for the same source.
On restart, resume the exact persisted sweep instead of generating a new
request ID. Keep its receipt separate from the committed Select or exact Clear
that drives local routing. Scope recovery state to the exact source and
recheck current authority before sending and accepting each response.

If any attempt may have committed, resolve it under the same source before
advancing the local queue. Advance after verifying the signed sweep receipt.

## Integration checks

Exercise two active choices of one source with a kept ID, with no keep ID and
with an unknown keep ID. Include a different Node and a superseded binding
with the same stable coordination key. Verify rollback of both selection
state and payer custody when any end fails. After a sweep and a later Select,
replay the sweep and verify the later generation survives with the original
sweep receipt returned. Exercise the client's restart between sweep commit
and response, and the typed resource collision.
