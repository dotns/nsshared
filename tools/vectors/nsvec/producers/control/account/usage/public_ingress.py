"""Independent clientless public usage and signed billing history vectors."""
import copy
import hashlib
from nsvec import cbor, ed25519

CRATE = "nsshared-control"
GROUP = "account/usage/public-ingress"
TITLE = "Clientless public ingress billing contract"
SPEC = "docs/spec/account/public-ingress-billing.md"
EXTERNAL = None
PROFILE = "l8-public-ingress-v1"
CAPABILITY = "public_ingress_usage_v1"
REALM = "030C1G60R30C1G60R30C1G60R3"


def vectors():
    issuer = ed25519.public_key(bytes([2])*32)
    gateway = ed25519.public_key(bytes([1])*32)
    backend = ed25519.public_key(bytes([4])*32)
    network, org = bytes([3])*16, bytes([5])*16
    source = [1, issuer, gateway, REALM, "edge", "explicit-gateway-profile",
              backend, bytes([8])*16, 1, 1]
    resource = cbor.encode([bytes([6])*16, network, bytes([7])*16])
    policy = cbor.encode([1, network, [], []])
    headers = cbor.encode([1, False, None, None, None, None, False])
    options = [0, None, None, [None]*11, None, None, None, []]
    route = ["route-a", "web.example", [], [], resource, backend, 0, 443, 8080,
             policy, headers, [], options]
    auth = cbor.encode([1, network, [], [], [], []])
    edge = [1, 7, REALM, "edge", [[network, auth, [route]]]]
    commitment = hashlib.sha256(b"ns.usage.public-ingress-route.v1\0" +
                               cbor.encode([1, cbor.encode(source), network, cbor.encode(route)])).digest()
    binding = [cbor.encode(source), resource, network, "route-a", 0, gateway,
               backend, commitment, bytes([9])*16, [org, network]]
    quantity = [1, 1, 0, bytes([10])*16, 1234, None]
    row = [resource, network, "route-a", 0, gateway, backend, 4,
           bytes([9])*16, [org, network], quantity]
    out = []

    def emit(name, kind, value, expect="accept", raw=None, **fields):
        out.append([("name", name), ("kind", kind),
                    ("bytes", cbor.encode(value) if raw is None else raw),
                    ("expect", expect), *fields.items()])

    def report(rows, kind=2, profile=PROFILE):
        fields = [1, 9, kind, gateway, bytes([10])*16, profile, 1, [100, 200], 0, 1, rows]
        digest = hashlib.sha256(b"ns.account.usage.part.v1\0" + cbor.encode(fields)).digest()
        return fields[:10] + [digest, rows]

    def publication(bindings, revision=1):
        return [1, 7, issuer, gateway, revision, bindings]

    def signed(value, domain):
        content = cbor.encode(value)
        return cbor.encode([content, ed25519.sign(bytes([2])*32, domain + content)])

    emit("source", "source", source)
    emit("edge", "edge", edge)
    emit("binding", "binding", binding)
    emit("complete", "publication", publication([binding]))
    emit("empty-withdrawal", "publication", publication([]))
    emit("row", "row", row)
    for name, protocol, direction, amount, loss in [
        ("http-request", 0, 0, 1234, None), ("http-final-error", 0, 1, 41, [0]),
        ("tcp-partial", 6, 0, 50, None), ("tcp-return", 6, 1, 27, [12]),
        ("udp-timeout-after-send", 17, 0, 100, None), ("udp-reply", 17, 1, 80, None),
        ("zero-body", 0, 0, 0, None), ("u64-max", 17, 0, 2**64-1, None),
    ]:
        changed = copy.deepcopy(row)
        changed[3] = protocol
        changed[9][2], changed[9][4], changed[9][5] = direction, amount, loss
        emit(name, "report", report([changed]), old="reject")
    base_report = report([row])
    emit("empty-probe", "report", report([]), old="reject")
    emit("ack", "answer", [1, gateway, bytes([10])*16, PROFILE, 1, 0, base_report[10], [0, 1]], old="reject")
    emit("catalogue", "catalogue", [1, gateway, ["l8-completed-io-v1", PROFILE, "l8-relay-data-v1"]], old="reject")
    emit("public-only-catalogue", "catalogue", [1, gateway, [PROFILE]], old="reject")
    emit("retention", "retention", [1, 9, 2, issuer, gateway, 1, 1,
         [[bytes([10])*16, PROFILE, 1, 0, base_report[10]]]], old="reject")
    emit("aggregation-key", "key", [1, cbor.encode(binding), 1, 0])
    for label, index, value in [
        ("resource", 0, cbor.encode([bytes([6])*16, network, bytes([11])*16])),
        ("route-network", 1, bytes([11])*16), ("route-id", 2, "route-b"),
        ("protocol", 3, 6), ("gateway", 4, issuer), ("backend", 5, issuer),
        ("incarnation", 7, bytes([11])*16), ("organization", 8, [bytes([11])*16, network]),
    ]:
        changed = copy.deepcopy(row)
        changed[index] = value
        emit("history-" + label, "history", changed, "reject")
    emit("history-original", "history", row)
    for label, index, value in [("operation", 6, 0), ("protocol", 3, 1),
                                ("empty-route", 2, ""), ("zero-incarnation", 7, bytes(16)),
                                ("personal-payer", 8, [gateway, network]),
                                ("zero-org", 8, [bytes(16), network]),
                                ("payer-network", 8, [org, bytes([11])*16])]:
        changed = copy.deepcopy(row)
        changed[index] = value
        emit("row-" + label, "row", changed, "reject")
    for label, index, value in [("boundary", 1, 0), ("direction", 2, 2),
                                ("reporter-width", 3, bytes(15)), ("loss", 5, 0)]:
        changed = copy.deepcopy(row)
        changed[9][index] = value
        emit("quantity-" + label, "row", changed, "reject")
    for label, index, value in [("source", 0, cbor.encode(source[:2] + [backend] + source[3:])),
                                ("network", 2, bytes([11])*16), ("zero-incarnation", 8, bytes(16)),
                                ("zero-payer", 9, [bytes(16), network])]:
        changed = copy.deepcopy(binding)
        changed[index] = value
        emit("binding-" + label, "binding", changed, "reject")
    emit("duplicate-bindings", "publication", publication([binding, binding]), "reject")
    changed = copy.deepcopy(binding)
    changed[3] = "route-0"
    changed[8] = bytes([11])*16
    emit("unsorted-bindings", "publication", publication([binding, changed]), "reject")
    for label, index, value in [("kind", 2, 0), ("profile", 5, "l8-completed-io-v1"),
                                ("reporter", 3, backend), ("incarnation", 4, bytes([11])*16)]:
        changed = copy.deepcopy(base_report)
        changed[index] = value
        preimage = changed[:10] + [changed[11]]
        changed[10] = hashlib.sha256(b"ns.account.usage.part.v1\0" + cbor.encode(preimage)).digest()
        emit("report-" + label, "report", changed, "reject")
    replacement = copy.deepcopy(binding)
    replacement_source = copy.deepcopy(source)
    replacement_source[-1] += 1
    replacement[0] = cbor.encode(replacement_source)
    emit("lifetime-source-reuse", "lifetime", replacement, "reject")
    replacement = copy.deepcopy(binding)
    replacement[9][0] = bytes([11])*16
    emit("lifetime-payer-reuse", "lifetime", replacement, "reject")
    replacement = copy.deepcopy(binding)
    replacement[7] = bytes([11])*32
    emit("lifetime-route-reuse", "lifetime", replacement, "reject")
    emit("lifetime-identical", "lifetime", binding)
    signed_source = signed(source, b"ns.account.source-binding.v1\0")
    delivery = cbor.encode([0, bytes([12])*16, 1])
    foreign_source_binding = copy.deepcopy(binding)
    foreign_source_binding[0] = cbor.encode(replacement_source)
    for label, payload, version, channel, outcome, expect in [
        ("signed-source-mismatch", publication([foreign_source_binding]), 1, 0, 0, "reject"),
        ("signed-complete", publication([binding]), 1, 0, 0, "accept"),
        ("signed-empty", publication([]), 1, 0, 0, "accept"),
        ("signed-refresh", publication([binding], 2), 2, 0, 0, "accept"),
        ("signed-wrong-revision", publication([binding]), 2, 0, 0, "reject"),
        ("signed-wrong-channel", publication([binding]), 1, 1, 0, "reject"),
        ("signed-failed-positive", publication([binding]), 1, 0, 1, "reject"),
    ]:
        event = signed([1, issuer, gateway, REALM, "edge", 7, "public-ingress-billing",
                        channel, True, version, 100, 200, outcome, cbor.encode(payload)],
                       b"ns.account.publication.v1\0")
        wire = signed([1, signed_source, delivery, event], b"ns.account.source-publication.v1\0")
        emit(label, "signed", None, expect, raw=wire, event=event,
             old="unknown-kind" if expect == "accept" else "reject")
    for kind, value in [("row", row), ("binding", binding), ("publication", publication([binding])),
                         ("report", base_report)]:
        raw = cbor.encode(value)
        for label, bad in [("trailing", raw+b"\0"), ("truncated", raw[:-1]),
                           ("extended", cbor.encode(value+[0])),
                           ("nonminimal-array", bytes([0x98, len(value)])+raw[1:])]:
            emit(kind+"-"+label, kind, None, "reject", raw=bad)
    return out
