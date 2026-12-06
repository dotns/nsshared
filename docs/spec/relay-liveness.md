# NSR2 relay liveness

This extension allocates types 9 through 11 in the NSR2 relay protocol
(Quick v2 §8). The existing NSR2 header and types 1 through 8 keep their
wire formats. The header remains 29 bytes, consisting of ASCII `NSR2`, the
type byte and two raw 12-byte slots in source and destination order. The
relay slot is all zeroes. A client slot is its nonzero Node ID.

## Wire format

| Type | Direction and slots | Body | Whole NSR2 packet limit |
| --- | --- | --- | --- |
| 9 `GOING_AWAY` | Relay to client, zero source and client destination. Confirmed UDP only. | `[incarnation, mac]` | 73 bytes |
| 10 `DATA_PROBE` | Client to relay, client source and zero destination. | `[incarnation, probe_seq, mode, mac]` | 83 bytes |
| 11 `DATA_ECHO` | Relay to the requesting client, zero source and client destination. | `[incarnation, probe_seq, result, mac]` | 83 bytes |

Each body is one definite-length canonical CBOR array of exactly the stated
arity, with no trailing bytes. `incarnation` and `probe_seq` are unsigned
64-bit integers encoded in their shortest CBOR form. `mac` is a CBOR byte
string of exactly 32 bytes. `mode` and `result` are single-byte CBOR unsigned
integers. Reject values outside these assignments:

| Field | Value | Meaning |
| --- | --- | --- |
| `mode` | 0 | Probe a confirmed attachment. |
| `mode` | 1 | Probe a tentative attachment. |
| `result` | 0 | Confirmed DATA path traversal. Satisfies mode 0 only. |
| `result` | 1 | Tentative DATA path traversal. Satisfies mode 1 only. |
| `result` | 2 | Authenticated indeterminate result for a known probe-service admission failure on a still-eligible attachment. Correlates with either mode and provides no positive proof. |

A `DATA_ECHO` copies the request's incarnation and sequence exactly. Every
result occupies one byte, so a canonical echo is the same size as the
canonical probe. Emit at most one echo per request, with its NSR2 size no
greater than the request's. There is no payload or destination selector.

## Authentication and attachment

Compute the full HMAC-SHA256 under the established session key `sk`:

```text
mac = HMAC-SHA256(sk, context || CBOR([h'4e535232', type, src, dst, U]))
```

The context is the raw ASCII `ns/relay-ctl/v2` for `DATA_PROBE` and
`ns/relay-reply/v2` for `GOING_AWAY` and `DATA_ECHO`. The CBOR transcript uses
the shortest unsigned encoding of the type, the header slots as 12-byte
strings, and the nested array `U` containing exactly the body fields preceding
`mac` in order. Verify the complete tag in constant time.

Use the existing X25519/HKDF-SHA256 session key. Its HKDF info is
`"ns/relay-session/v2" || client_slot || incarnation_be64 || node_ephemeral ||
relay_ephemeral || SHA-256(canonical signed REGISTER body)`. The signed
REGISTER includes the relay identifier. Each member uses its own session keys.
At reception verify the exact current or tentative attachment's slots,
incarnation and key. Match the actual UDP remote IP and port and local socket or
association, or the exact WSS connection. The transport binding is a receiver
check against attachment state. The transcript carries the slots and
incarnation. Recheck attachment, authority, expiry, boot and replacement fences
at enqueue and send. Retire liveness state on replacement, rebinding or loss.

The UDP provisional handshake proves possession of the negotiated key. A
party that can replace the handshake can impersonate the relay. WSS also
authenticates the server via TLS.

## Sequence and results

Use a dedicated sequence per attachment, independent of PRESENCE, REFLECT
and REVOKE. Start at 1 and use a fresh, strictly increasing sequence for each
new probe. Zero is invalid in both probe and echo. An attachment must stop
issuing probes when its sequence is exhausted. Maintain at most one
outstanding sample per attachment. The relay drops stale or duplicate
sequences using the attachment's accepted high-water mark. Accept an echo
only while its matching sample is outstanding and unexpired. Discard a
positive result for the other mode.

A positive echo requires traversal of the shared local DATA forwarding path
back to the same attachment. A tentative echo uses a provisional local
return route. Publication and normal DATA admission still require a
successful PRESENCE exchange. A client qualifying tentative UDP while
healthy WSS is serving requires positive result 1 before sending the first
PRESENCE. The echo updates only DATA evidence and grants no lease, custody
or readiness.

When temporary capture or usage pressure alone blocks a valid probe on a
still-current, otherwise eligible attachment, the relay sends a correlated
result 2 through a bounded diagnostic output reserved independently of the
blocked admission path. The relay may use the same output for other known
probe-service admission failures on otherwise eligible attachments. Invalid,
stale, unauthorized or unnegotiated probes receive no echo.

An authenticated result 2 that matches an outstanding, unexpired probe
consumes the sample without counting it as a missed traversal. Preserve the
last positive DATA proof and defer the next episode with backoff. Repeated
indeterminate outcomes from isolated capture or usage pressure on a live
attachment must not trigger reselection. For a tentative UDP trial, end the
trial before the first PRESENCE and keep healthy WSS serving.

If no diagnostic arrives by the sample deadline, silence remains ambiguous.
A STATUS for a liveness probe or echo cannot complete a sample or trigger
generic status-driven recovery.

A relay that emits `GOING_AWAY` must irreversibly drain the named confirmed
UDP attachment. A client accepts the authenticated notice once while that
attachment is current and live, then retires the attachment. Copies are
idempotent. The notice has no acknowledgement and extends no session lifetime.

## Negotiation and legacy peers

The serving relay advertises independent `udp-drain-v1` and `data-echo-v1`
tokens in the MACed provisional REGISTERED (`ack_seq = 0`) on the exact
registration and carrier where each feature is enabled. Advertise
`udp-drain-v1` only on UDP. The positive PRESENCE acknowledgement still
has an empty capability list. Pin the tokens to that registration. Discovery
or cached hints do not authorize either feature.

A client may send a probe only after learning `data-echo-v1` from that
registration. The request opts the client into the corresponding echo. A relay
may send `GOING_AWAY` to eligible confirmed UDP sessions for which it advertised
`udp-drain-v1`. Legacy clients discard unknown kinds without a state change or a
reply. The decoder reports unknown kinds to its caller. On UDP, a legacy relay
may return the rate-limited UnsupportedType STATUS (5) for an unknown request
from a registered source. On WSS, relayd rc.9 and rc.12 close the connection
with protocol error (1002) on an unknown kind before dispatch to the relay
core. Exact-registration negotiation keeps conforming clients from sending
DATA_PROBE to either legacy carrier because their provisional REGISTERED
does not advertise `data-echo-v1`. With no negotiated capability, a new
client keeps the existing presence and transport-close behavior and keeps
healthy WSS serving when a tentative UDP candidate cannot prove traversal.

## Accounting

Types 9–11, including their responses and retransmissions, create zero
participant usage events, usage epoch keys or billable bytes. They bypass
participant attribution and use dedicated bounded protocol budgets. The
exemption applies only to the validated liveness kinds with fixed
attachment-local behavior. All ordinary type-6 DATA, including
self-addressed DATA, keeps its existing attribution, metering, rate limits,
output admission and forwarding counters.
