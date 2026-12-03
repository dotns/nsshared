"""Independent once-per-stream attestation forms for Node heartbeats and refusals."""
from nsvec import cbor, ed25519
from nsvec.producers.control.account.control import envelope

CRATE = "nsshared-control"
GROUP = "account/control/stream-attestation"
TITLE = "Once-per-stream runtime attestation"
SPEC = "docs/spec/account/control.md"
EXTERNAL = None


def vectors():
    scope = [bytes([3]) * 16, bytes([4]) * 16]
    fence = [bytes([5]) * 16, 6, 7]
    request_id = bytes([8]) * 16
    nonce = bytes([9]) * 16
    node = ed25519.public_key(bytes([1]) * 32)
    authority = ed25519.public_key(bytes([2]) * 32)
    heartbeat = cbor.encode([1, request_id, 123, ["192.0.2.1"], 9])
    reference = [bytes([10]) * 16, 11]
    out = []

    def request(name, value, error="none"):
        out.append([("name", name), ("kind", "heartbeat"), ("bytes", cbor.encode(value)),
                    ("error", error)])

    # The eighth position carries the reference; the three observation slots
    # before it keep their meaning and may each be null.
    request("attested", [1, scope, fence, heartbeat, None, None, None, reference])
    request("attested-with-udp", [1, scope, fence, heartbeat, True, None, None, reference])
    request("attested-with-rtt", [1, scope, fence, heartbeat, None, None, [], reference])
    request("attested-null", [1, scope, fence, heartbeat, None, None, None, None], "cbor")
    request("attested-null-with-udp", [1, scope, fence, heartbeat, True, None, None, None], "cbor")
    request("attested-zero-bind-id", [1, scope, fence, heartbeat, None, None, None,
                                      [bytes(16), 11]], "field")
    request("attested-zero-sequence", [1, scope, fence, heartbeat, None, None, None,
                                       [reference[0], 0]], "field")
    request("attested-short-bind-id", [1, scope, fence, heartbeat, None, None, None,
                                       [bytes([10]) * 15, 11]], "cbor")
    request("attested-one-item", [1, scope, fence, heartbeat, None, None, None,
                                  [reference[0]]], "cbor")
    request("attested-three-items", [1, scope, fence, heartbeat, None, None, None,
                                     reference + [1]], "cbor")
    request("attested-nine-items", [1, scope, fence, heartbeat, None, None, None,
                                    reference, None], "cbor")

    def refusal(name, operation, code, reason, accepted, status=409):
        value = [1, operation, scope, fence, request_id, code, reason]
        out.append([("name", name), ("kind", "refusal"), ("bytes", cbor.encode(value)),
                    ("expect", "accept" if accepted else "reject"), ("operation", operation),
                    ("code", code), ("reason", reason), ("status", status)])
        if accepted:
            content = cbor.encode([1, 1, authority, node, operation, 100, nonce,
                                   cbor.encode(value)])
            out.append([("name", name + "-envelope"), ("kind", "refusal-envelope"),
                        ("bytes", cbor.encode([content, ed25519.sign(
                            bytes([2]) * 32, envelope.RESPONSE + content)])),
                        ("pin", envelope.pin(authority)), ("subject", node),
                        ("authority", authority), ("nonce", nonce),
                        ("operation", operation), ("status", status)])

    for reason in ["stream_not_attested", "attestation_stale"]:
        refusal("heartbeat-" + reason, "node.heartbeat", "attestation_required", reason, True)
        # Posture never carries a reference, so it never receives this code.
        refusal("posture-" + reason, "node.posture", "attestation_required", reason, False)
    for code, reason in [("attestation_required", "lease_elapsed"),
                         ("attestation_required", "authority_changed"),
                         ("runtime_rebind_required", "stream_not_attested"),
                         ("authority_revoked", "attestation_stale"),
                         ("stream_attestation_required", "stream_not_attested"),
                         ("attestation_required", "unknown")]:
        refusal(code + "-" + reason, "node.heartbeat", code, reason, False)
    return out
