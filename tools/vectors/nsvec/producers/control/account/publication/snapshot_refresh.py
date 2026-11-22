"""Independent signed Snapshot refresh hint payloads and SSE events."""
import base64
import hashlib

from nsvec import cbor, ed25519
from nsvec.producers.control.account.control import envelope as bootstrap_envelope
from nsvec.signing import carrier as signed_carrier

CRATE = "nsshared-control"
GROUP = "account/publication/snapshot-refresh"
TITLE = "Signed Snapshot refresh hints"
SPEC = "docs/spec/account/publication.md"
EXTERNAL = None

BINDING = b"ns.account.source-binding.v1\0"
OPERATION = "config.snapshot.refresh"
EVENT = "config-snapshot-refresh.v1"
REALM = "030C1G60R30C1G60R30C1G60R3"
OTHER_REALM = "09144GJ289144GJ289144GJ289"


def vectors():
    subscriber_seed, issuer_seed = bytes([1]) * 32, bytes([2]) * 32
    subscriber = ed25519.public_key(subscriber_seed)
    issuer = ed25519.public_key(issuer_seed)
    boot = bytes([3]) * 16
    binding = signed_carrier(issuer_seed, [1, issuer, subscriber, REALM, "nodes",
                                           "explicit-gateway-profile", subscriber,
                                           bytes([10]) * 16, 1, 1], BINDING)
    other_binding = signed_carrier(issuer_seed, [1, issuer, subscriber, REALM, "nodes",
                                                 "explicit-gateway-profile", subscriber,
                                                 bytes([11]) * 16, 1, 2], BINDING)
    digest = hashlib.sha256(binding).digest()
    subscription = cbor.encode([1, subscriber, [[issuer, subscriber, REALM, "nodes"]],
                                ["snapshot_refresh_v1"], [], boot, 2, None, None])
    base = [1, boot, 2, REALM, "nodes", digest, 5]
    out = []

    def payload(name, value, accepted=True, raw=None):
        out.append([("name", name), ("mode", "payload"),
                    ("bytes", cbor.encode(value) if raw is None else raw),
                    ("decision", "accepted" if accepted else "refused")])

    payload("populated", base)
    payload("max-fields", [1, boot, 2**32 - 1, REALM, "s" * 256, digest, 2**64 - 1])
    for name, index, value in [
        ("unknown-version", 0, 2), ("zero-nonce", 1, bytes(16)), ("short-nonce", 1, bytes(15)),
        ("zero-attempt", 2, 0), ("overflow-attempt", 2, 2**32),
        ("noncanonical-realm", 3, REALM.lower()), ("empty-realm", 3, ""),
        ("empty-scope", 4, ""), ("whitespace-scope", 4, "nodes a"), ("control-scope", 4, "nodes\n"),
        ("long-scope", 4, "s" * 257), ("short-digest", 5, digest[:31]), ("zero-sequence", 6, 0),
    ]:
        changed = list(base)
        changed[index] = value
        payload(name, changed, False)
    payload("unknown-field", base + [0], False)
    payload("missing-field", base[:-1], False)
    raw = cbor.encode(base)
    payload("nonminimal", None, False, raw[:1] + b"\x18\x01" + raw[2:])
    payload("trailing", None, False, raw + b"\0")
    payload("oversized-bytes", None, False, bytes(513))

    def envelope(value, *, seed=issuer_seed, direction=1, recipient=subscriber,
                 operation=OPERATION, unix=100, nonce=bytes([4]) * 16, corrupt=False):
        signer = ed25519.public_key(seed)
        body = value if isinstance(value, bytes) else cbor.encode(value)
        content = cbor.encode([1, direction, signer, recipient, operation, unix, nonce, body])
        domain = bootstrap_envelope.RESPONSE if direction else bootstrap_envelope.REQUEST
        signature = ed25519.sign(seed, domain + content)
        if corrupt:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        return cbor.encode([content, signature])

    def b64(raw):
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

    def event(name, data, error=None, event_name=EVENT, last=None):
        fields = [("name", name), ("mode", "event"), ("event", event_name), ("data", data),
                  ("subscription", subscription), ("binding", binding),
                  ("issuer", issuer), ("pin", bootstrap_envelope.pin(issuer)),
                  ("decision", "accepted" if error is None else "refused")]
        if error is not None:
            fields.append(("error", error))
        if last is not None:
            fields.append(("last_sequence", str(last)))
        out.append(fields)

    accepted = envelope(base)
    event("event", b64(accepted))
    event("event-after-older", b64(accepted), last=4)
    event("event-duplicate-sequence", b64(accepted), "stale", last=5)
    event("event-older-sequence", b64(accepted), "stale", last=6)
    event("event-wrong-name", b64(accepted), "encoding", event_name="config-envelope.v1")
    event("event-padded", b64(accepted) + "=" * (-len(b64(accepted)) % 4) + "==", "encoding")
    data = b64(accepted)
    assert len(data) % 4 in (2, 3)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    event("event-noncanonical-bits", data[:-1] + alphabet[alphabet.index(data[-1]) ^ 1], "encoding")
    event("event-standard-character", "+" + data[1:], "encoding")
    event("event-oversized", "A" * 1025, "encoding")
    event("event-unsigned-payload", b64(raw), "envelope")
    event("event-bad-signature", b64(envelope(base, corrupt=True)), "envelope")
    event("event-untrusted-signer", b64(envelope(base, seed=subscriber_seed)), "envelope")
    event("event-request-direction", b64(envelope(base, direction=0)), "envelope")
    event("event-wrong-operation", b64(envelope(base, operation="config.snapshot")), "envelope")
    event("event-wrong-recipient", b64(envelope(base, recipient=issuer)), "envelope")
    event("event-missing-recipient", b64(envelope(base, recipient=None)), "recipient")
    event("event-clock-skew", b64(envelope(base, unix=161)), "envelope")
    event("event-zero-nonce", b64(envelope(base, nonce=bytes(16))), "contract")
    event("event-malformed-payload", b64(envelope(base + [0])), "contract")
    for name, index, value, error in [
        ("wrong-boot", 1, bytes([9]) * 16, "attempt"),
        ("old-attempt", 2, 1, "attempt"),
        ("wrong-scope", 4, "edge", "scope"),
        ("wrong-realm", 3, OTHER_REALM, "scope"),
        ("wrong-binding", 5, hashlib.sha256(other_binding).digest(), "binding"),
    ]:
        changed = list(base)
        changed[index] = value
        event("event-" + name, b64(envelope(changed)), error)
    return out
