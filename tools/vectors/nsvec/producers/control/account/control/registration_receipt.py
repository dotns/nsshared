"""Independent signed M6 registration history exchanges and negotiation."""
import hashlib

from nsvec import cbor, ed25519
from nsvec.producers.control.account.control import envelope

CRATE = "nsshared-control"
GROUP = "account/control/registration-receipt"
TITLE = "Signed historical registration receipt exchange"
SPEC = "docs/spec/account/control.md"
EXTERNAL = None

OP = "machine.registration_receipt.v2"
PROFILE = "explicit-gateway-profile"
KEYS = {i: ed25519.public_key(bytes([i]) * 32) for i in (1, 2, 3)}
NSD = bytes([4]) * 16
NETWORK = bytes([3]) * 16
SCOPE = [NSD, NETWORK]
REALM = "030C1G60R30C1G60R30C1G60R3"
OWNER = bytes([6]) * 16
LOCAL = [OWNER, [1, NETWORK, OWNER]]
DIRECTORY = [OWNER, [0, bytes([7]) * 16]]
OLD_BINDING = [1, KEYS[1], bytes([5]) * 32, 1]
NEW_BINDING = [2, KEYS[3], bytes([9]) * 32, 1]
ORIGINAL_CONDITION = [bytes([8]) * 16, bytes([9]) * 16, bytes([10]) * 16]


def signed(seed, domain, content):
    return cbor.encode([content, ed25519.sign(bytes([seed]) * 32, domain + content)])


def carrier(direction, seed, recipient, payload, time, nonce, op=OP):
    content = cbor.encode([1, direction, KEYS[seed], recipient, op, time, nonce, payload])
    return signed(seed, (envelope.REQUEST, envelope.RESPONSE)[direction], content)


def registration(binding, capabilities, decision, operation, lifecycle=None,
                 source_changes=()):
    enrollment = cbor.encode([1, binding, capabilities])
    request = cbor.encode([1, SCOPE, enrollment, PROFILE, b"provisioned", lifecycle])
    query = [1, bytes([operation]) * 16, SCOPE, hashlib.sha256(request).digest()]
    identity = binding[1]
    source = [1, KEYS[2], identity, REALM, "nodes", PROFILE, identity,
              bytes([operation if decision == 2 else 11]) * 16, 2, 4 if decision == 2 else 3]
    for index, value in source_changes:
        source[index] = value
    acceptance = cbor.encode([1, SCOPE, enrollment, PROFILE, decision,
                              signed(2, b"ns.account.source-binding.v1\0", cbor.encode(source))])
    attachment = cbor.encode([1, cbor.encode(query), acceptance])
    return request, query, attachment, acceptance


def vectors():
    original = registration(OLD_BINDING, ["node.control"], 0, 11)
    updated = registration(OLD_BINDING, ["gateway_public_edge.v1", "node.control"], 1, 12)
    lifecycle = cbor.encode([1, 0, OLD_BINDING, NEW_BINDING, bytes([26]) * 16, bytes([27]) * 16])
    replacement = registration(NEW_BINDING, ["node.control"], 2, 13, lifecycle)
    updated_condition = [ORIGINAL_CONDITION[0], bytes([15]) * 16, ORIGINAL_CONDITION[2]]
    replaced_condition = [bytes([16]) * 16, bytes([17]) * 16, bytes([18]) * 16]
    out = []

    def emit(name, planned=original, seed=1, nonce_byte=20, checked=501, now=None,
             result="current", mode="retained", expected_kind=1, expected_id="g-original",
             request_change=None, response_change=None, **overrides):
        request, query, attachment, acceptance = planned
        nonce = bytes([nonce_byte]) * 16
        now = checked if now is None else now
        request_payload = cbor.encode([1, cbor.encode(query)])
        response_payload = [1, attachment, ORIGINAL_CONDITION, DIRECTORY, result != "revoked",
                            500, checked, 500 + 30 * 86400, 1, "g-original"]
        for index, value in overrides.get("fields", []):
            response_payload[index] = value
        if request_change is not None:
            request_payload = request_change(query)
        request_bytes = carrier(
            0, overrides.get("request_seed", seed), overrides.get("request_to", KEYS[2]),
            request_payload, now, overrides.get("request_nonce", nonce),
            overrides.get("request_op", OP),
        )
        response_payload = cbor.encode(response_payload)
        if response_change is not None:
            response_payload = response_change(response_payload)
        response_bytes = carrier(
            1, overrides.get("response_seed", 2), overrides.get("response_to", KEYS[seed]),
            response_payload, overrides.get("signed_at", now), overrides.get("response_nonce", nonce),
            overrides.get("response_op", OP),
        )
        if overrides.get("bad_signature"):
            response_bytes = response_bytes[:-1] + bytes([response_bytes[-1] ^ 1])
        values = [("name", name), ("kind", "exchange"), ("result", result),
                  ("now", now), ("request", request_bytes), ("response", response_bytes),
                  ("registration", request), ("operation", query[1]), ("mode", mode),
                  ("expected_kind", expected_kind), ("expected_id", expected_id or "-"),
                  ("nsd", NSD), ("issuer_pin", envelope.pin(KEYS[2])),
                  ("installation_pin", envelope.pin(KEYS[seed]))]
        if mode == "retained":
            values.append(("acceptance", acceptance))
        out.append(values)

    emit("fresh", mode="initial", expected_id=None)
    emit("retained", nonce_byte=21, checked=1900)
    emit("lost-response", nonce_byte=22, checked=1901, mode="initial", expected_id=None)
    emit("capability-update", planned=updated, checked=1902, mode="transition",
         fields=[(2, updated_condition)])
    emit("identity-replacement", planned=replacement, seed=3, checked=1903, mode="transition",
         expected_id=None, fields=[(2, replaced_condition), (9, "g-successor")])
    emit("connector", expected_kind=0, expected_id="n-original",
         fields=[(8, 0), (9, "n-original")])
    emit("connector-for-gateway", fields=[(8, 0)], result="response-refused")
    emit("gateway-for-connector", expected_kind=0, result="response-refused")
    emit("wrong-public-machine-id", fields=[(9, "g-other")], result="response-refused")
    emit("blank-public-machine-id", expected_id=None, fields=[(9, "   ")], result="response-refused")
    emit("empty-public-machine-id", expected_id=None, fields=[(9, "")], result="response-refused")
    emit("unknown-machine-kind", fields=[(8, 2)], result="response-refused")
    for name, change in [
        ("replacement-reused-contribution", (7, bytes([11]) * 16)),
        ("replacement-old-epoch", (8, 1)),
        ("replacement-old-generation", (9, 2)),
        ("replacement-wrong-scope", (4, "egress")),
        ("replacement-wrong-recipient", (2, KEYS[1])),
        ("replacement-wrong-source-node", (6, KEYS[1])),
    ]:
        changed = registration(NEW_BINDING, ["node.control"], 2, 13, lifecycle, [change])
        emit(name, planned=changed, seed=3, mode="transition", expected_id=None,
             fields=[(2, replaced_condition), (9, "g-successor")], result="response-refused")
    emit("replacement-wrong-decision",
         planned=registration(NEW_BINDING, ["node.control"], 1, 13, lifecycle),
         seed=3, mode="transition", expected_id=None, result="response-refused")
    emit("update-old-generation",
         planned=registration(OLD_BINDING, ["gateway_public_edge.v1", "node.control"], 1, 12,
                              source_changes=[(9, 2)]),
         mode="transition", result="response-refused")
    emit("local-history", checked=1904, fields=[(3, LOCAL)])
    emit("revoked", nonce_byte=23, checked=1905, result="revoked")
    emit("just-before-expiry", now=1999, checked=1999, fields=[(7, 2000)])
    emit("at-expiry", now=2000, checked=1999, fields=[(7, 2000)], result="response-refused")
    emit("checked-before-consumption", checked=499, result="response-refused")
    emit("expiry-at-check", fields=[(7, 501)], result="response-refused")
    emit("clock-separation-boundary", checked=501, signed_at=621, now=621)
    emit("clock-separation-exceeded", checked=501, signed_at=622, now=622,
         result="response-refused")
    emit("carrier-clock", checked=501, signed_at=440, result="response-refused")
    emit("zero-condition", fields=[(2, [bytes(16), *ORIGINAL_CONDITION[1:]])],
         result="response-refused")
    emit("local-account-network", fields=[(3, [OWNER, [1, NSD, OWNER]])],
         result="response-refused")
    emit("local-account-user", fields=[(3, [OWNER, [1, NETWORK, NSD]])],
         result="response-refused")
    emit("directory-account-zero", fields=[(3, [OWNER, [0, bytes(16)]])],
         result="response-refused")
    emit("missing-attachment", fields=[(1, None)], result="response-refused")
    emit("wrong-operation", fields=[(1, updated[2])], result="response-refused")
    emit("wrong-acceptance", fields=[(1, cbor.encode([1, cbor.encode(original[1]), updated[3]]))],
         result="response-refused")
    emit("wrong-peer-key",
         fields=[(1, cbor.encode([1, cbor.encode(original[1]), registration(
             [1, KEYS[1], bytes([9]) * 32, 1], ["node.control"], 0, 11)[3]]))],
         result="response-refused")
    content, signature = cbor.decode(cbor.decode(original[3])[-1])
    changed_source = cbor.encode([content, bytes([signature[0] ^ 1]) + signature[1:]])
    changed_acceptance = cbor.encode([*cbor.decode(original[3])[:-1], changed_source])
    emit("bad-original-source-signature",
         fields=[(1, cbor.encode([1, cbor.encode(original[1]), changed_acceptance]))],
         result="response-refused")
    alternate_source = cbor.decode(content)
    alternate_source[7] = bytes([28]) * 16
    alternate_acceptance = cbor.encode([*cbor.decode(original[3])[:-1],
        signed(2, b"ns.account.source-binding.v1\0", cbor.encode(alternate_source))])
    emit("not-the-retained-acceptance",
         fields=[(1, cbor.encode([1, cbor.encode(original[1]), alternate_acceptance]))],
         result="response-refused")
    emit("request-replay", result="request-refused")
    emit("response-replay", result="response-refused")
    emit("wrong-reply-nonce", response_nonce=bytes([50]) * 16, result="response-refused")
    emit("wrong-issuer", response_seed=3, result="response-refused")
    emit("wrong-installation-recipient", response_to=KEYS[3], result="response-refused")
    emit("absent-installation-recipient", response_to=None, result="response-refused")
    emit("bad-carrier-signature", bad_signature=True, result="response-refused")
    emit("legacy-reply-method", response_op="machine.registration_receipt.v1",
         result="response-refused")
    emit("wrong-response-version", fields=[(0, 2)], result="response-refused")
    emit("trailing-response", response_change=lambda raw: raw + b"\0", result="response-refused")
    emit("wrong-request-signer", request_seed=3, result="request-refused")
    emit("wrong-nsd-recipient", request_to=KEYS[3], result="request-refused")
    emit("absent-nsd-recipient", request_to=None, result="request-refused")
    emit("zero-nonce", request_nonce=bytes(16), result="request-refused")
    emit("legacy-request-method", request_op="machine.registration_receipt.v1",
         result="request-refused")
    emit("wrong-nsd-id", request_change=lambda q: cbor.encode([1, cbor.encode(
         [1, q[1], [NETWORK, NETWORK], q[3]])]), result="request-refused")
    emit("wrong-request-version", request_change=lambda q: cbor.encode([2, cbor.encode(q)]),
         result="request-refused")
    emit("noncanonical-query", request_change=lambda q: cbor.encode(
         [1, b"\x84\x18\x01" + cbor.encode(q)[2:]]), result="request-refused")
    emit("wrong-request-digest", request_change=lambda q: cbor.encode(
         [1, cbor.encode([*q[:3], bytes(32)])]), result="response-refused")

    origin = "https://control.example/"
    pin = envelope.pin(KEYS[2])
    discovery = cbor.encode([1, 1, origin, [1], [[0, origin]], None, [], [pin]])
    for name, capabilities in [("legacy-info", []), ("shared-info", [OP])]:
        info = cbor.encode([1, discovery, "example", "provider", "1.0", [], capabilities])
        out.append([("name", name), ("kind", "info"), ("pin", pin),
                    ("bytes", carrier(1, 2, KEYS[1], info, 501, bytes([20]) * 16, "info.get"))])
    return out
