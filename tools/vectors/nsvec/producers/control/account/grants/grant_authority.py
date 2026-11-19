"""Independent service grant, payer, retirement and Node authority cases."""

import copy
import hashlib
import json

from nsvec import cbor
from nsvec.ed25519 import public_key
from nsvec.producers.control.account.subnet.selection import mapped, prefix, route_json, selected

CRATE = "nsshared-control"
GROUP = "account/grants/grant-authority"
TITLE = "Service grants and Node L3 authority"
SPEC = "docs/spec/account/grants.md"
MAX_IDENTITIES = 8192
EXTERNAL = None


def vectors():
    a, b = [public_key(bytes([i]) * 32) for i in (1, 2)]
    nsd, realm, subject = [bytes([i]) * 16 for i in (21, 22, 23)]
    resource = cbor.encode([nsd, realm, bytes([24]) * 16])
    second = cbor.encode([nsd, realm, bytes([25]) * 16])
    token, fresh = bytes([31]) * 16, bytes([32]) * 16
    payer = [realm, subject]
    egress = [resource, b, a, [payer], token, 10000, [0, "backend", "service.example", 6, 443, [7]]]
    real = prefix("10.0.0.0/8")
    route = [resource, real, mapped(real), a, b, [prefix("10.1.0.0/16")],
             [prefix("10.2.0.0/16")], [1, [real]]]
    subnet = [1, 4, nsd, realm, b, 1, [route]]
    exit_grant = egress[:6] + [[1, cbor.encode(subnet)]]
    binding = [resource, b, token, [payer], [0, 6]]
    claim, other = [resource, b, token, [0, 6]], [second, b, token, [1]]
    policy = [1, a, b, 1, [[realm, sorted([a, b])]], [[realm, a, b, 6, 443, 443]]]
    keys = sorted([[a, bytes([41]) * 32], [b, bytes([42]) * 32]])
    out = []

    def emit(name, kind, value, decision="accept", raw=None, **extra):
        fields = [("name", name), ("kind", kind), ("bytes", cbor.encode(value) if raw is None else raw), ("decision", decision)]
        fields.extend(extra.items())
        out.append(fields)

    def grants(entry, family=3, revision=1):
        return [1, family, a, a, revision, [entry]]

    def authority(active, retired=(), revision=1):
        return [1, 6, a, a, revision, active, list(retired)]

    expected = json.dumps(dict(resource=[x.hex() for x in cbor.decode(resource)],
                               client=b.hex(), provider=a.hex(), payer_realm=realm.hex(),
                               payer_subject=subject.hex(), incarnation=token.hex(),
                               expiry=10000), separators=(",", ":"))
    emit("egress", "grants", grants(egress), context=expected,
         details=json.dumps(egress[6][1:], separators=(",", ":")))
    emit("exit", "grants", grants(exit_grant, 4), context=expected,
         route=json.dumps(route_json(route), separators=(",", ":")),
         output=json.dumps(selected(route), separators=(",", ":")))
    emit("egress-empty", "grants", [1, 3, a, a, 2, []])
    emit("exit-empty", "grants", [1, 4, a, a, 2, []])
    emit("payer", "payer", [1, 5, a, a, 1, [binding]])
    emit("payer-exit", "payer", [1, 5, a, a, 1, [[resource, b, token, [payer], [1]]]])
    emit("payer-empty", "payer", [1, 5, a, a, 2, []])
    for name, family, entry in [("egress", 3, egress), ("exit", 4, exit_grant)]:
        renewed = copy.deepcopy(entry)
        renewed[4] = fresh
        emit(name + "-fresh-regrant", "grants", grants(renewed, family, 3))
    for name, payers, decision in [("missing-payer", [], "missing-payer"),
                                   ("ambiguous-payer", [payer, payer], "ambiguous-payer"),
                                   ("cross-realm-payer", [payer, [nsd, subject]], "ambiguous-payer"),
                                   ("text-subject", [[realm, "01ABC"]], "encoding"),
                                   ("identity-subject", [[realm, a]], "encoding"),
                                   ("short-subject", [[realm, subject[:-1]]], "encoding")]:
        for family, original in [(3, egress), (4, exit_grant)]:
            changed = copy.deepcopy(original)
            changed[3] = payers
            emit(f"{family}-{name}", "grants", grants(changed, family), decision)
        changed = copy.deepcopy(binding)
        changed[3] = payers
        emit("payer-" + name, "payer", [1, 5, a, a, 1, [changed]], decision)
    for name, index, value, decision in [("zero-expiry", 5, 0, "field"),
                                         ("wrong-provider", 2, b, "scope"),
                                         ("wrong-family", 6, [0, "backend", "service.example", 17, 53, None], "encoding")]:
        changed = copy.deepcopy(exit_grant)
        changed[index] = value
        emit(name, "grants", grants(changed, 4), decision)
    changed = copy.deepcopy(egress)
    changed[6][3] = 1
    emit("unknown-protocol", "grants", grants(changed), "field")
    changed = copy.deepcopy(egress)
    changed[6][4] = 0
    emit("zero-port", "grants", grants(changed), "field")
    emit("duplicate-grant", "grants", [1, 3, a, a, 1, [egress, egress]], "ordering")
    emit("initial-exit-authority", "withdrawal", authority([[resource, b, token, [1]], other]))
    emit("fresh-exit-authority", "withdrawal", authority([[resource, b, fresh, [1]], other], [[resource, token]], 3))
    emit("initial-authority", "withdrawal", authority([claim, other]))
    emit("selective-withdrawal", "withdrawal", authority([other], [[resource, token]], 2))
    emit("fresh-regrant", "withdrawal", authority([[resource, b, fresh, [0, 6]], other], [[resource, token]], 3))
    emit("retired-regrant", "withdrawal", authority([claim, other], [[resource, token]], 3), "retired-incarnation")
    emit("authority-empty", "withdrawal", authority([], [[resource, token], [second, token]], 4))
    emit("node-authority", "l3-authority", [1, keys, cbor.encode(policy)])
    changed = copy.deepcopy(policy)
    changed[5] = []
    emit("missing-policy-denies", "l3-authority", [1, keys, cbor.encode(changed)])
    changed = copy.deepcopy(policy)
    changed[4] = []
    emit("missing-membership", "l3-authority", [1, keys, cbor.encode(changed)], "policy")
    emit("missing-binding", "l3-authority", [1, keys[:1], cbor.encode(policy)], "binding")
    emit("missing-policy-field", "l3-authority", [1, keys, cbor.encode(policy[:-1])], "policy")
    changed = copy.deepcopy(keys)
    changed[1][1] = changed[0][1]
    emit("duplicate-key", "l3-authority", [1, changed, cbor.encode(policy)], "binding")
    changed = copy.deepcopy(keys)
    changed[0][1] = bytes(32)
    emit("zero-key", "l3-authority", [1, changed, cbor.encode(policy)], "binding")
    changed = copy.deepcopy(policy)
    namespace = bytes([26]) * 16
    changed[4].append([namespace, sorted([a, b])])
    changed[5].append([namespace, a, b, 17, 53, 53])
    emit("two-namespaces", "l3-authority", [1, keys, cbor.encode(changed)])
    changed[3] = 2
    changed[4] = changed[4][1:]
    changed[5] = changed[5][1:]
    emit("selective-namespace-withdrawal", "l3-authority", [1, keys, cbor.encode(changed)])
    for name, kind, value in [("egress", "grants", grants(egress)),
                               ("exit", "grants", grants(exit_grant, 4)),
                               ("payer", "payer", [1, 5, a, a, 1, [binding]]),
                               ("withdrawal", "withdrawal", authority([claim, other])),
                               ("l3", "l3-authority", [1, keys, cbor.encode(policy)])]:
        raw = cbor.encode(value)
        emit(name + "-trailing", kind, value, "encoding", raw=raw + b"\0")
        emit(name + "-truncated", kind, value, "encoding", raw=raw[:-1])
        emit(name + "-nonminimal-schema", kind, value, "encoding", raw=raw[:1] + b"\x18\x01" + raw[2:])
        emit(name + "-missing", kind, value, "encoding", raw=b"\x80")
        if kind in ("grants", "payer"):
            subject_bytes = b"\x50" + subject
            emit(name + "-tagged-subject", kind, value, "encoding", raw=raw.replace(subject_bytes, b"\xc2" + subject_bytes))
            emit(name + "-nonminimal-subject", kind, value, "encoding", raw=raw.replace(subject_bytes, b"\x58\x10" + subject))
    # Protocol-qualified independent lifetimes and monotonic deadline renewal.
    udp = copy.deepcopy(egress)
    udp[4] = bytes([30]) * 16
    udp[6][3] = 17
    dual = [1, 3, a, a, 1, [egress, udp]]
    emit("protocol-initial", "grants", dual)
    renewed = copy.deepcopy(dual)
    renewed[4] = 2
    for entry in renewed[5]:
        entry[5] = 20000
    emit("protocol-renewed", "grants", renewed)
    emit("protocol-payers", "payer", [1, 5, a, a, 1,
         [[resource, b, g[4], g[3], [0, g[6][3]]] for g in dual[5]]])
    claims = [[resource, b, g[4], [0, g[6][3]]] for g in dual[5]]
    emit("protocol-authority", "withdrawal", authority(claims))
    emit("protocol-withdrawn", "grants", [1, 3, a, a, 3, [renewed[5][1]]])
    emit("protocol-withdrawn-authority", "withdrawal", authority(claims[1:], [[resource, token]], 3))
    regrant = copy.deepcopy(renewed)
    regrant[4] = 4
    regrant[5][0][4] = fresh
    retired_regrant = copy.deepcopy(renewed)
    retired_regrant[4] = 4
    emit("protocol-retired-regrant", "grants", retired_regrant)
    emit("protocol-retired-authority", "withdrawal", authority(claims, [[resource, token]], 4), "retired-incarnation")
    emit("protocol-regrant", "grants", regrant)
    emit("protocol-regrant-payers", "payer", [1, 5, a, a, 4,
         [[resource, b, g[4], g[3], [0, g[6][3]]] for g in regrant[5]]])
    emit("protocol-regrant-authority", "withdrawal", authority(
         [[resource, b, fresh, [0, 6]], claims[1]], [[resource, token]], 4))
    for name, index, value in [("earlier-deadline", 5, 9999),
                                ("changed-payer", 3, [[nsd, subject]]),
                                ("changed-details", 6, [0, "other", "service.example", 6, 443, [7]])]:
        changed = copy.deepcopy(renewed)
        changed[5][0][index] = value
        emit("protocol-" + name, "grants", changed)
    exit_renewed = grants(copy.deepcopy(exit_grant), 4, 2)
    exit_renewed[5][0][5] = 20000
    emit("protocol-exit-renewed", "grants", exit_renewed)
    emit("old-payer-tuple", "payer", [1, 5, a, a, 1, [binding[:-1]]], "encoding")
    emit("old-active-tuple", "withdrawal", authority([claim[:-1]]), "encoding")
    for discriminator in [[0], [0, 1], [1, 6], [2]]:
        changed = copy.deepcopy(binding)
        changed[4] = discriminator
        emit("invalid-discriminator-" + str(discriminator), "payer", [1, 5, a, a, 1, [changed]], "field")
    # Schema 2 retirement floor. `previous` names the predecessor snapshot and
    # `successor` the expected ResourceAuthority::validate_successor outcome.
    floor = bytes([31]) * 15 + bytes([32])
    stale, zero = bytes([30]) * 16, bytes(16)
    regranted = [resource, b, fresh, [0, 6]]

    def floored(active, retired=(), revision=2, value=floor):
        return [2, 6, a, a, revision, value, active, list(retired)]

    for name, value, previous, successor in [
        ("floor-authority", floored([claim, other]), "initial-authority", "accept"),
        ("floor-withdrawal", floored([other], revision=3), "floor-authority", "accept"),
        ("floor-from-schema-1", floored([other]), "initial-authority", "accept"),
        ("floor-regrant", floored([regranted, other], revision=4), "floor-withdrawal", "accept"),
        ("floor-explicit-retired", floored([other], [[resource, fresh]], 5), "floor-regrant", "accept"),
        ("floor-advance", floored([other], revision=6, value=fresh), "floor-explicit-retired", "accept"),
        ("floor-dropped-history", floored([other], revision=6), "floor-explicit-retired", "history"),
        ("floor-regression", floored([claim, other], revision=3, value=stale), "floor-authority", "history"),
        ("floor-revival", floored([claim, other], revision=4), "floor-withdrawal", "retired-incarnation"),
        ("floor-stale-token", floored([[resource, b, stale, [0, 6]], other], revision=4),
         "floor-withdrawal", "retired-incarnation"),
        ("floor-zero", floored([claim, other], value=zero), "initial-authority", "accept"),
        ("floor-schema-downgrade", authority([claim, other], revision=3), "floor-zero", "history"),
    ]:
        emit(name, "withdrawal", value, previous=previous, successor=successor)
    for name, value, decision in [
        ("floor-retired-at-floor", floored([other], [[resource, floor]]), "ordering"),
        ("floor-retired-below-floor", floored([other], [[resource, token]]), "ordering"),
        ("floor-unsorted-retired", floored([], [[second, fresh], [resource, fresh]]), "ordering"),
        ("floor-active-retired", floored([regranted, other], [[resource, fresh]]), "retired-incarnation"),
        ("floor-short", floored([other], value=floor[:-1]), "encoding"),
        ("floor-text", floored([other], value=floor.hex()), "encoding"),
        ("floor-missing", [2, 6, a, a, 2, [other], []], "encoding"),
        ("floor-in-schema-1", [1, 6, a, a, 2, floor, [other], []], "encoding"),
        ("floor-unknown-schema", [3, 6, a, a, 2, floor, [other], []], "field"),
    ]:
        emit(name, "withdrawal", value, decision)
    raw = cbor.encode(floored([claim, other]))
    emit("floor-nonminimal-schema", "withdrawal", None, "encoding", raw=raw[:1] + b"\x18\x02" + raw[2:])
    emit("floor-trailing", "withdrawal", None, "encoding", raw=raw + b"\0")
    third = cbor.encode([nsd, realm, bytes([26]) * 16])

    def successor(name, value, previous, outcome):
        emit(name, "withdrawal", value, previous=previous, successor=outcome)

    # N1: a schema 1 recipient at the 8,192-entry bound migrates to schema 2.
    # Tokens are ULID-shaped: 48-bit millisecond time, then 80 deterministic bits.
    def ulid(millis, seed):
        return millis.to_bytes(6, "big") + hashlib.sha256(seed).digest()[:10]

    start = 1_762_675_200_000
    history = [ulid(start + i * 10_000, b"n1-%d" % i) for i in range(MAX_IDENTITIES + 1)]
    owners = [resource if i % 2 == 0 else second for i in range(len(history))]
    old_live = ulid(start - 1_000, b"n1-old-live")
    new_live = ulid(start + len(history) * 10_000, b"n1-new-live")
    newest = ulid(start + (len(history) + 1) * 10_000, b"n1-fresh")
    live = [[resource, b, old_live, [0, 6]], [second, b, new_live, [1]]]

    def entries(selected):
        return sorted([owners[i], history[i]] for i in selected)

    full = range(MAX_IDENTITIES)
    top, middle = history[MAX_IDENTITIES - 1], history[MAX_IDENTITIES // 2 - 1]
    emit("n1-history", "withdrawal", authority(live, entries(full), 10))
    emit("n1-history-over-limit", "withdrawal",
         authority(live, entries(range(MAX_IDENTITIES + 1)), 10), "encoding")
    successor("n1-collapse", floored(live, revision=11, value=top), "n1-history", "accept")
    successor("n1-partial", floored(live, entries(range(MAX_IDENTITIES // 2, MAX_IDENTITIES)), 11, middle),
              "n1-history", "accept")
    successor("n1-premature", floored(live, revision=11, value=middle), "n1-history", "history")
    successor("n1-collapse-withdraw", floored(live[1:], revision=11, value=top), "n1-history", "accept")
    successor("n1-fresh", floored(live + [[third, b, newest, [0, 6]]], revision=12, value=top),
              "n1-collapse", "accept")
    successor("n1-revival", floored([live[0], [resource, b, history[0], [0, 17]], live[1]], revision=12, value=top),
              "n1-collapse", "retired-incarnation")
    # N2: the floor equals active tokens.
    above = bytes([31]) * 15 + bytes([32])
    successor("n2-floor-at-active", floored([claim, other], value=token), "initial-authority", "accept")
    successor("n2-removed-at-floor", floored([other], revision=3, value=token), "n2-floor-at-active", "accept")
    successor("n2-new-at-floor", floored([other, [third, b, token, [0, 6]]], revision=4, value=token),
              "n2-removed-at-floor", "retired-incarnation")
    successor("n2-new-above-floor", floored([other, [third, b, above, [0, 6]]], revision=4, value=token),
              "n2-removed-at-floor", "accept")
    emit("n2-retired-at-floor", "withdrawal", floored([other], [[resource, token]], 3, token), "ordering")
    # N3: a zero floor covers no token, including the all-zero token.
    one = bytes(15) + b"\x01"
    emit("n3-schema-1-zero-token", "withdrawal", authority([claim, other], [[resource, zero]], 2))
    successor("n3-zero-floor-zero-token", floored([claim, other], [[resource, zero]], value=zero),
              "initial-authority", "accept")
    successor("n3-zero-token-collapsed", floored([claim, other], revision=3, value=one),
              "n3-zero-floor-zero-token", "accept")
    successor("n3-zero-token-dropped", floored([claim, other], revision=3, value=zero),
              "n3-zero-floor-zero-token", "history")
    zero_claim = [third, b, zero, [0, 6]]
    successor("n3-zero-token-active", floored([claim, other, zero_claim], value=zero),
              "initial-authority", "accept")
    successor("n3-zero-token-kept", floored([claim, other, zero_claim], revision=3, value=one),
              "n3-zero-token-active", "accept")
    emit("n3-zero-token-covered", "withdrawal", floored([claim, other], [[resource, zero]], value=one), "ordering")
    # N4: refusal precedence when several rules fail.
    for name, value, decision in [
        ("n4-unknown-schema-short", [3, 6, a, a, 2, [other], []], "field"),
        ("n4-unknown-schema-long", [3, 6, a, a, 2, floor, [other], [], []], "encoding"),
        ("n4-schema-zero", [0, 6, a, a, 2, [other], []], "field"),
        ("n4-arity-before-family", [2, 7, a, a, 2, [other], []], "encoding"),
        ("n4-revision-before-ordering", floored([other], [[resource, token]], 0), "field"),
        ("n4-ordering-before-retired", floored([regranted, other], [[resource, token], [resource, fresh]]), "ordering"),
        ("n4-reused-before-retired", floored([regranted, [resource, b, fresh, [0, 17]], other], [[resource, fresh]]),
         "reused-incarnation"),
    ]:
        emit(name, "withdrawal", value, decision)
    fresh2 = bytes([33]) * 16
    pair = [regranted, [second, b, fresh2, [1]]]
    successor("n4-pair", floored(pair), "initial-authority", "accept")
    successor("n4-scope-before-history", floored([claim, other], value=stale), "floor-authority", "scope")
    successor("n4-floor-before-retired", floored([claim, other], revision=4, value=stale), "floor-withdrawal", "history")
    successor("n4-downgrade-before-reused", authority([[resource, b, token, [1]], other], revision=3),
              "floor-zero", "history")
    successor("n4-removed-before-retired", floored([other, [third, b, stale, [0, 6]]], revision=5),
              "floor-regrant", "history")
    successor("n4-reused-before-removed", floored([[resource, b, fresh, [0, 17]]], revision=3), "n4-pair", "reused-incarnation")
    successor("n4-removed-before-reused", floored([[second, b, fresh2, [0, 6]]], revision=3), "n4-pair", "history")
    return out
