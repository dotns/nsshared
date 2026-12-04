"""Independent long Service lease renewal forms carried by Node heartbeats.

The nine-item `NodeHeartbeatRequest`, the five-item `NodeHeartbeatResponse`,
their correlation and the `Unrenew` rule, the item code classification and the
publisher proof digest, as specified in control.md "Lease renewal in the
heartbeat". No Rust output is read.
"""
import copy
import hashlib
from nsvec import cbor

CRATE = "nsshared-control"
GROUP = "account/control/lease-renewal"
TITLE = "Long Service lease renewal in the Node heartbeat"
SPEC = "docs/spec/account/control.md"
EXTERNAL = None

LONG_MAX_LEASE_MS = 120000
MAX_GROUPS = 64
MAX_GROUP_ITEMS = 256
MAX_ITEMS = 1024

NSD = bytes([3]) * 16
HOME = bytes([4]) * 16
FENCE = [bytes([5]) * 16, 6, 7]
REQUEST_ID = bytes([8]) * 16
SCOPE = [NSD, HOME]
HEARTBEAT = cbor.encode([1, REQUEST_ID, 123, ["192.0.2.1"], 9])
HEARTBEAT_RESPONSE = cbor.encode([1, REQUEST_ID, ["service_lease_long.v1"]])
REFERENCE = [bytes([10]) * 16, 11]
INTENT = bytes([0x30]) * 32
SNAPSHOT = bytes([14]) * 32
PROOF = bytes([0x31]) * 32
INCARNATION = [bytes([0x61]) * 16, 2]

# The Service-specific refusal codes of a renewal item, with their lease
# refusal action from the "Lease refusal actions" table.
ITEM_REFUSALS = {
    "stale-session": "rebind-if-attributable",
    "stale-snapshot": "fence",
    "stale-listener": "fence",
    "stale-proposal": "fence",
    "state-inconsistent": "fence",
    "port-unavailable": "fence",
    "lease-expired": "fence",
}
# The other M6 lease refusal codes of a typed lease.result. They concern facts
# the whole heartbeat shares, or other operations, and are never item codes.
REQUEST_LEVEL = [
    "invalid-floor-cidr", "invalid-floor-binding", "invalid-floor-order",
    "default-exit-unsupported", "floor-limit", "unsupported-version", "unsupported-field",
    "invalid-encoding", "unauthorized", "stale-runtime", "stale-epoch", "stale-report",
    "stale-refresh", "enforcement-not-applied", "runtime-recovery-required", "digest-conflict",
    "port-pool-exhausted", "allocation-exhausted", "recovery-required", "apply-failed",
    "storage-unavailable", "counter-exhausted",
]
# Codes that are never item codes: heartbeat-level outcomes, codes of other
# reply forms, and unknown text.
NOT_ITEM_CODES = [
    "stream-not-attested", "stream-attestation-stale", "attestation_required",
    "runtime_rebind_required", "authority-unavailable", "scope-mismatch", "OK", "renewed",
    "unknown", "",
]


def network(n):
    """Network n; contribution Networks sort after the home Network."""
    return HOME if n == 0 else bytes([0x50 + n]) * 16


def service_id(n):
    return n.to_bytes(16, "big")


def grant(n):
    return (0x4000 + n).to_bytes(16, "big")


def service_ref(n, net=HOME, nsd=NSD):
    """The ServiceRef as its canonical M6 bytes, as in other account tuples."""
    return cbor.encode([nsd, net, service_id(n)])


def lease_ref(n, net=HOME, revision=1, nsd=NSD):
    return [service_ref(n, net, nsd), revision, INTENT]


def consumer(n, net=HOME):
    return [lease_ref(n, net), grant(n)]


def publisher(n, net=HOME):
    return [lease_ref(n, net), PROOF, grant(n)]


def group(consumers, publishers=(), net=HOME, session=12, revision=13):
    return [net, session, revision, SNAPSHOT, list(consumers), list(publishers)]


def section(groups, seq=21, bound=LONG_MAX_LEASE_MS):
    return [seq, bound, list(groups)]


def request(renewal, udp=None, pair=None, rtt=None, reference=None):
    return [1, SCOPE, FENCE, HEARTBEAT, udp, pair, rtt, reference, renewal]


def ok(n, net=HOME, remaining=LONG_MAX_LEASE_MS, incarnation=True):
    return [service_ref(n, net), "ok", remaining, grant(n), INCARNATION if incarnation else None]


def ok_publisher(n, net=HOME, remaining=LONG_MAX_LEASE_MS):
    return [service_ref(n, net), "ok", remaining, grant(n), None]


def coded(n, code, net=HOME):
    return [service_ref(n, net), code, 0, None, None]


def result_group(consumers, publishers=(), net=HOME):
    return [net, list(consumers), list(publishers)]


def result(groups, seq=21):
    return [seq, list(groups)]


def response(renewal_result):
    return [1, SCOPE, FENCE, HEARTBEAT_RESPONSE, renewal_result]


LEGACY_RESPONSE = [1, SCOPE, FENCE, HEARTBEAT_RESPONSE]
LEGACY_REQUEST = [1, SCOPE, FENCE, HEARTBEAT]


def vectors():
    out = []

    def req(name, value, error="none"):
        out.append([("name", "request-" + name), ("kind", "request"), ("bytes", cbor.encode(value)),
                    ("error", error)])

    def resp(name, value, error="none"):
        out.append([("name", "response-" + name), ("kind", "response"), ("bytes", cbor.encode(value)),
                    ("error", error)])

    def receipt(name, request_value, response_value, expect):
        out.append([("name", "receipt-" + name), ("kind", "receipt"),
                    ("request", cbor.encode(request_value)),
                    ("bytes", cbor.encode(response_value)), ("expect", expect)])

    # Requests: every valid shape. Positions 5 to 8 may be null.
    one = section([group([consumer(1)])])
    req("consumer", request(one))
    req("consumer-attested", request(one, udp=True, reference=REFERENCE))
    req("consumer-with-rtt", request(one, rtt=[]))
    req("publisher", request(section([group([], [publisher(1)])])))
    req("consumer-and-publisher",
        request(section([group([consumer(1), consumer(2)], [publisher(3)])])))
    req("two-networks", request(section([group([consumer(1)]),
                                         group([consumer(1, network(1))], net=network(1))])))
    req("renewal-seq-max", request(section([group([consumer(1)])], seq=cbor.U64_MAX)))
    req("groups-at-bound", request(section(
        [group([consumer(1, network(n))], net=network(n)) for n in range(MAX_GROUPS)])))
    req("consumers-at-bound", request(section(
        [group([consumer(n) for n in range(1, MAX_GROUP_ITEMS + 1)])])))
    req("publishers-at-bound", request(section(
        [group([], [publisher(n) for n in range(1, MAX_GROUP_ITEMS + 1)])])))
    full = [group([consumer(n, network(g)) for n in range(1, MAX_GROUP_ITEMS + 1)],
                  net=network(g)) for g in range(MAX_ITEMS // MAX_GROUP_ITEMS)]
    req("items-at-bound", request(section(full)))

    # Requests: the form itself.
    req("null-section", request(None), "cbor")
    req("null-section-attested", request(None, reference=REFERENCE), "cbor")
    req("ten-items", request(one) + [None], "cbor")
    req("section-two-items", request([21, [group([consumer(1)])]]), "cbor")
    req("section-four-items", request(one + [None]), "cbor")
    req("renewal-seq-zero", request(section([group([consumer(1)])], seq=0)), "field")
    for name, bound, error in [("legacy", 30000, "field"), ("above-long", 120001, "field"),
                               ("below-long", 119999, "field"), ("null", None, "cbor")]:
        req("lease-bound-" + name, request(section([group([consumer(1)])], bound=bound)), error)
    req("attestation-zero-bind-id", request(one, reference=[bytes(16), 11]), "field")

    # Requests: bounds, checked before allocation.
    req("no-groups", request(section([])), "field")
    req("groups-over-bound", request(section(
        [group([consumer(1, network(n))], net=network(n)) for n in range(MAX_GROUPS + 1)])), "cbor")
    req("consumers-over-bound", request(section(
        [group([consumer(n) for n in range(1, MAX_GROUP_ITEMS + 2)])])), "cbor")
    req("publishers-over-bound", request(section(
        [group([], [publisher(n) for n in range(1, MAX_GROUP_ITEMS + 2)])])), "cbor")
    req("items-over-bound", request(section(
        full + [group([consumer(1, network(9))], net=network(9))])), "cbor")
    over = copy.deepcopy(full)
    over[-1][5] = [publisher(1, network(3))]
    req("items-over-bound-in-publishers", request(section(over)), "cbor")

    # Requests: order, missing, extra and swapped items.
    two = [group([consumer(1)]), group([consumer(1, network(1))], net=network(1))]
    req("groups-unsorted", request(section(list(reversed(two)))), "field")
    req("groups-duplicate", request(section([two[0], two[0]])), "field")
    req("group-empty", request(section([group([])])), "field")
    req("session-zero", request(section([group([consumer(1)], session=0)])), "field")
    req("snapshot-revision-zero", request(section([group([consumer(1)], revision=0)])), "field")
    req("consumers-unsorted", request(section([group([consumer(2), consumer(1)])])), "field")
    req("consumers-duplicate", request(section([group([consumer(1), consumer(1)])])), "field")
    req("publishers-unsorted",
        request(section([group([], [publisher(2), publisher(1)])])), "field")
    req("publishers-duplicate",
        request(section([group([], [publisher(1), publisher(1)])])), "field")
    req("service-other-network",
        request(section([group([consumer(1, network(1))])])), "field")
    req("service-other-nsd",
        request(section([group([[lease_ref(1, nsd=bytes([9]) * 16), grant(1)]])])), "field")
    req("listener-revision-zero",
        request(section([group([[lease_ref(1, revision=0), grant(1)]])])), "field")
    req("grant-zero", request(section([group([[lease_ref(1), bytes(16)]])])), "field")
    req("publisher-grant-zero",
        request(section([group([], [[lease_ref(1), PROOF, bytes(16)]])])), "field")
    req("grant-short", request(section([group([[lease_ref(1), grant(1)[:15]]])])), "cbor")
    req("consumer-missing-grant", request(section([group([[lease_ref(1)]])])), "cbor")
    req("consumer-extra-item", request(section([group([consumer(1) + [PROOF]])])), "cbor")
    req("consumer-swapped", request(section([group([[grant(1), lease_ref(1)]])])), "cbor")
    req("consumer-as-publisher", request(section([group([], [consumer(1)])])), "cbor")
    req("publisher-as-consumer", request(section([group([publisher(1)])])), "cbor")
    req("publisher-missing-digest",
        request(section([group([], [[lease_ref(1), grant(1)]])])), "cbor")
    req("publisher-swapped",
        request(section([group([], [[lease_ref(1), grant(1), PROOF]])])), "cbor")
    req("service-ref-array",
        request(section([group([[[[NSD, HOME, service_id(1)], 1, INTENT], grant(1)]])])), "cbor")
    req("group-missing-publishers",
        request(section([[HOME, 12, 13, SNAPSHOT, [consumer(1)]]])), "cbor")

    # Responses: every item code and field rule.
    resp("ok-consumer", response(result([result_group([ok(1)])])))
    resp("ok-consumer-min", response(result([result_group([ok(1, remaining=1)])])))
    resp("ok-publisher", response(result([result_group([], [ok_publisher(1)])])))
    resp("acquire-consumer", response(result([result_group([coded(1, "acquire")])])))
    resp("acquire-publisher", response(result([result_group([], [coded(1, "acquire")])])))
    resp("reproof-publisher", response(result([result_group([], [coded(1, "reproof")])])))
    resp("publisher-not-ready-consumer",
         response(result([result_group([coded(1, "publisher-not-ready")])])))
    for code in ITEM_REFUSALS:
        resp("refused-consumer-" + code, response(result([result_group([coded(1, code)])])))
        resp("refused-publisher-" + code, response(result([result_group([], [coded(1, code)])])))
    for code in REQUEST_LEVEL:
        resp("request-level-consumer-" + code,
             response(result([result_group([coded(1, code)])])), "field")
        resp("request-level-publisher-" + code,
             response(result([result_group([], [coded(1, code)])])), "field")
    resp("two-groups", response(result([result_group([ok(1)]),
                                        result_group([ok(1, network(1))], net=network(1))])))
    resp("ok-remaining-zero", response(result([result_group([ok(1, remaining=0)])])), "field")
    resp("ok-above-ceiling", response(result([result_group([ok(1, remaining=120001)])])), "field")
    resp("ok-publisher-above-ceiling",
         response(result([result_group([], [ok_publisher(1, remaining=120001)])])), "field")
    no_grant = ok(1)
    no_grant[3] = None
    resp("ok-without-grant", response(result([result_group([no_grant])])), "field")
    zero_grant = ok(1)
    zero_grant[3] = bytes(16)
    resp("ok-zero-grant", response(result([result_group([zero_grant])])), "field")
    resp("ok-consumer-without-incarnation",
         response(result([result_group([ok(1, incarnation=False)])])), "field")
    with_incarnation = ok_publisher(1)
    with_incarnation[4] = INCARNATION
    resp("ok-publisher-with-incarnation",
         response(result([result_group([], [with_incarnation])])), "field")
    zero_generation = ok(1)
    zero_generation[4] = [INCARNATION[0], 0]
    resp("ok-incarnation-zero-generation",
         response(result([result_group([zero_generation])])), "field")
    zero_runtime = ok(1)
    zero_runtime[4] = [bytes(16), 2]
    resp("ok-incarnation-zero-runtime", response(result([result_group([zero_runtime])])), "field")
    for code in ["stale-snapshot", "acquire"]:
        for position, value, label in [(2, 1, "remaining"), (3, grant(1), "grant"),
                                       (4, INCARNATION, "incarnation")]:
            item = coded(1, code)
            item[position] = value
            resp(f"{code}-with-{label}", response(result([result_group([item])])), "field")
    resp("reproof-consumer", response(result([result_group([coded(1, "reproof")])])), "field")
    resp("publisher-not-ready-publisher",
         response(result([result_group([], [coded(1, "publisher-not-ready")])])), "field")
    for code in NOT_ITEM_CODES:
        resp("item-code-" + (code or "empty"),
             response(result([result_group([coded(1, code)])])), "field")
    resp("null-result", response(None), "cbor")
    resp("six-items", response(result([result_group([ok(1)])])) + [None], "cbor")
    resp("result-seq-zero", response(result([result_group([ok(1)])], seq=0)), "field")
    resp("result-no-groups", response(result([])), "field")
    resp("result-groups-over-bound", response(result(
        [result_group([ok(1, network(n))], net=network(n)) for n in range(MAX_GROUPS + 1)])), "cbor")
    resp("result-items-over-bound", response(result(
        [result_group([ok(n, network(g)) for n in range(1, MAX_GROUP_ITEMS + 1)], net=network(g))
         for g in range(MAX_ITEMS // MAX_GROUP_ITEMS)] +
        [result_group([ok(1, network(9))], net=network(9))])), "cbor")
    resp("item-missing-incarnation", response(result([result_group([ok(1)[:4]])])), "cbor")
    resp("item-swapped", response(result([result_group([[ "ok", service_ref(1), 1, grant(1),
                                                          INCARNATION]])])), "cbor")

    # Correlation with the retained request, and the Unrenew rule.
    pending = request(section([
        group([consumer(1), consumer(2)], [publisher(3)]),
        group([consumer(1, network(1))], net=network(1)),
    ]))
    good = [result_group([ok(1), coded(2, "acquire")], [ok_publisher(3)]),
            result_group([coded(1, "stale-session", network(1))], net=network(1))]
    receipt("match", pending, response(result(good)), "accept")
    receipt("match-reproof", pending, response(result(
        [result_group([coded(1, "lease-expired"), ok(2, remaining=1)],
                      [coded(3, "reproof")]), good[1]])), "accept")
    receipt("legacy", LEGACY_REQUEST, LEGACY_RESPONSE, "accept")
    receipt("legacy-attested", LEGACY_REQUEST[:3] + [HEARTBEAT, None, None, None, REFERENCE],
            LEGACY_RESPONSE, "accept")
    receipt("result-without-section", LEGACY_REQUEST, response(result(good)), "refuse")
    receipt("section-without-result", pending, LEGACY_RESPONSE, "unrenew")
    receipt("null-result", pending, response(None), "unrenew")
    receipt("renewal-seq-mismatch", pending, response(result(good, seq=22)), "unrenew")
    receipt("group-missing", pending, response(result(good[:1])), "unrenew")
    receipt("group-extra", pending, response(result(
        good + [result_group([ok(1, network(2))], net=network(2))])), "unrenew")
    receipt("groups-swapped", pending, response(result(list(reversed(good)))), "unrenew")
    other_network = copy.deepcopy(good)
    other_network[1][0] = network(2)
    receipt("group-network-mismatch", pending, response(result(other_network)), "unrenew")
    for name, consumers, publishers in [
            ("consumer-missing", good[0][1][:1], good[0][2]),
            ("consumer-extra", good[0][1] + [ok(4)], good[0][2]),
            ("consumers-swapped", list(reversed(good[0][1])), good[0][2]),
            ("consumer-service-mismatch", [ok(5), good[0][1][1]], good[0][2]),
            ("publisher-missing", good[0][1], []),
            ("publisher-as-consumer", good[0][1] + [ok(3)], []),
            ("publisher-service-mismatch", good[0][1], [ok_publisher(4)]),
            ("grant-mismatch", [[service_ref(1), "ok", 1000, grant(9), INCARNATION],
                                good[0][1][1]], good[0][2]),
            ("publisher-grant-mismatch", good[0][1],
             [[service_ref(3), "ok", 1000, grant(9), None]]),
            ("ceiling-breach", [ok(1, remaining=120001), good[0][1][1]], good[0][2]),
            ("unknown-code", [coded(1, "renewed"), good[0][1][1]], good[0][2]),
            ("reproof-for-consumer", [coded(1, "reproof"), good[0][1][1]], good[0][2]),
    ]:
        receipt(name, pending, response(result([result_group(consumers, publishers),
                                                good[1]])), "unrenew")
    for name, position, value in [("scope-mismatch", 1, [NSD, network(1)]),
                                  ("fence-mismatch", 2, [FENCE[0], 6, 8]),
                                  ("request-id-mismatch", 3,
                                   cbor.encode([1, bytes([9]) * 16, ["service_lease_long.v1"]]))]:
        changed = response(result(good))
        changed[position] = value
        receipt(name, pending, changed, "refuse")
        legacy = list(LEGACY_RESPONSE)
        legacy[position] = value
        receipt(name + "-without-result", pending, legacy, "refuse")
    receipt("six-items", pending, response(result(good)) + [None], "refuse")

    # Item code classification for consumer and publisher lists.
    def code(text, role, action):
        out.append([("name", f"code-{role}-{text}"), ("kind", "code"), ("code", text),
                    ("role", role), ("action", action)])

    for role in ["consumer", "publisher"]:
        code("ok", role, "renewed")
        code("acquire", role, "acquire")
        code("reproof", role, "reproof" if role == "publisher" else "invalid")
        code("publisher-not-ready", role, "fence" if role == "consumer" else "invalid")
        for text, action in ITEM_REFUSALS.items():
            code(text, role, action)
        for text in REQUEST_LEVEL:
            code(text, role, "invalid")
        # The empty code is covered by a response vector; fixture text is never empty.
        for text in filter(None, NOT_ITEM_CODES):
            code(text, role, "invalid")

    # The safety net: a lease issued for over 30 s renews in the heartbeat, and
    # its net is due below min(60 s, issued - min(issued / 2, 30 s) - 15 s).
    for issued in [0, 1, 10000, 30000, 30001, 31000, 40000, 45000, 50000, 60000, 75000, 90000,
                   104999, 105000, 119999, 120000]:
        if issued > 30000:
            bound = min(60000, max(0, issued - min(issued // 2, 30000) - 15000))
        else:
            bound = None
        out.append([("name", f"safety-net-{issued}"), ("kind", "safety-net"),
                    ("issued", issued), ("member", "yes" if bound is not None else "no"),
                    ("bound", "none" if bound is None else bound)])

    # The publisher proof digest: SHA-256 of the canonical lease.refresh body.
    ref = [NSD, HOME, service_id(3)]
    body = dict(service_ref=ref, listener_revision=1, intent_digest=INTENT, allocation_round=1,
                proposal_seq=1, proposal_id=bytes([12]) * 16, port=40001, refresh_seq=5,
                snapshot_revision=13, snapshot_digest=SNAPSHOT,
                enforcement_policy_digest=bytes([15]) * 32, max_lease_ms=LONG_MAX_LEASE_MS)
    for name, changes in [("long", {}), ("attested", dict(stream_attestation=REFERENCE))]:
        value = dict(body, **changes)
        message = dict(schema=1, kind="lease.refresh", nsd_id=NSD, network_id=HOME,
                       subject_identity=bytes([1]) * 32, runtime_generation=1,
                       runtime_id=bytes([6]) * 16, authority_epoch=2, request_id=bytes([7]) * 16,
                       session_seq=12, body=value)
        out.append([("name", "proof-" + name), ("kind", "proof"),
                    ("message", cbor.encode_value(message)),
                    ("digest", hashlib.sha256(cbor.encode_value(value)).digest())])
    return out
