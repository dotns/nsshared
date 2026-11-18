"""Consumer-only v2 bytes and signed mocks from the frozen contract, never Rust output."""
import copy
import json
from pathlib import Path

from nsvec import cbor, ed25519
from nsvec.signing import carrier
from nsvec.producers.control.account.subnet import selection

CRATE = "nsshared-testkit"
GROUP = "subnet-routes-v2/shared-vectors"
FORMAT = "json"
DOMAIN = b"ns.account.publication.v1\0"
BINDING = b"ns.account.source-binding.v1\0"
SOURCE = b"ns.account.source-publication.v1\0"


def realm(raw):
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    value = int.from_bytes(raw, "big")
    return "".join(alphabet[(value >> shift) & 31] for shift in range(125, -1, -5))


def document():
    doc = json.loads(Path(__file__).with_name("consumer_cases.json").read_text())
    seed = bytes.fromhex(doc["baseline"]["signing_seed_hex"]["nsd"])
    actors = {name: ed25519.public_key(bytes.fromhex(value))
              for name, value in doc["baseline"]["signing_seed_hex"].items()}
    actors["gateway_g"] = ed25519.public_key(bytes([0x66]) * 32)
    nsd = bytes.fromhex(doc["baseline"]["nsd_id_hex"])
    network = bytes.fromhex(doc["baseline"]["network_a_hex"])
    client, issuer = actors["consumer_c"], actors["nsd"]
    pending = cbor.encode([1, bytes([0x10])*16, 1, bytes([6])*16])
    source_fields = [1, issuer, client, realm(network), "nodes", "explicit-gateway-profile",
                     client, bytes([10])*16, 1, 1]
    source = carrier(seed, source_fields, BINDING)

    def route(identifier, provider="provider_p", real="10.77.3.0/24", mapping="fd64:1::a4d:300/120", default=False):
        prefix = selection.prefix(real)
        return [cbor.encode([nsd, network, bytes([identifier])*16]), prefix,
                selection.prefix(mapping), actors[provider], client, [], [],
                [0, []] if default else [1, [prefix]]]

    r42 = route(42)
    r43 = route(43, "provider_q", mapping="fd64:2::a4d:300/120")
    gateway = route(44, "gateway_g", mapping="fd64:3::a4d:300/120")
    default = route(44, "gateway_g", real="0.0.0.0/0", mapping="fd64:3::/96", default=True)

    def payload(entries, version=2, revision=7):
        return [version, 4, nsd, network, client, revision, entries]

    automatic = payload([[1, r42]])
    mocks = []

    def emit(name, value, accept=True, *, version=7, now=150, prior=0, changes=None,
             raw=None, tamper=False, accepted_source=None, accepted_pending=None,
             membership_nsd=nsd, membership_network=network, expected_issuer=issuer,
             expected_recipient=client):
        raw = cbor.encode(value) if raw is None else raw
        fields = [1, issuer, client, realm(network), "nodes", 4, "subnet-routes", 1,
                  True, version, 100, 200, 0, raw]
        for index, changed in (changes or {}).items():
            fields[index] = changed
        inner = carrier(seed, fields, DOMAIN)
        if tamper:
            content, signature = cbor.decode(inner)
            changed = cbor.decode(content)
            changed[13] = cbor.encode(payload([[1, r42]]))
            inner = cbor.encode([cbor.encode(changed), signature])
        outer = carrier(seed, [1, source, pending, inner], SOURCE)
        mocks.append(dict(name=name, payload_hex=fields[13].hex(), publication_hex=inner.hex(),
                          source_publication_hex=outer.hex(), source_hex=(accepted_source or source).hex(),
                          pending_hex=(accepted_pending or pending).hex(), issuer_hex=expected_issuer.hex(),
                          recipient_hex=expected_recipient.hex(), nsd_id_hex=membership_nsd.hex(),
                          network_id_hex=membership_network.hex(), now_seconds=now, prior_version=prior,
                          expect="accept" if accept else "reject"))

    emit("ordinary", automatic)
    emit("gateway-explicit", payload([[1, r42], [0, gateway]]))
    emit("gateway-default", payload([[1, r42], [0, default]]))
    emit("two-automatic", payload([[1, r42], [1, r43], [0, gateway]]))
    emit("omit-r42", payload([[1, r43]], revision=8), version=8, prior=7)
    emit("empty-v2", payload([], revision=8), version=8, prior=7)
    emit("empty-v1", payload([], version=1, revision=8), version=8, prior=7)
    emit("empty-outer", automatic, raw=b"", version=8, prior=7)
    emit("legacy", payload([r42, gateway], version=1))
    emit("newer-v1", payload([r42], version=1, revision=8), version=8, prior=7)
    emit("tag-downgrade", payload([[0, r42]], revision=8), version=8, prior=7)
    emit("delayed-v2", automatic, False, prior=8)
    emit("before-expiry", automatic, now=199)
    emit("expired", automatic, False, now=200)
    emit("signature-tag-tamper", payload([[0, r42]]), False, tamper=True)
    emit("wrong-issuer", automatic, False, expected_issuer=actors["provider_p"])
    emit("wrong-recipient", automatic, False, expected_recipient=actors["provider_p"])
    emit("wrong-network", automatic, False, membership_network=bytes([5])*16)
    emit("wrong-nsd", automatic, False, membership_nsd=bytes([5])*16)
    successor = copy.deepcopy(source_fields)
    successor[7] = bytes([11])*16
    emit("wrong-source", automatic, False, accepted_source=carrier(seed, successor, BINDING))
    emit("wrong-pending", automatic, False,
         accepted_pending=cbor.encode([1, bytes([0x10])*16, 1, bytes([7])*16]))
    for name, changes in [("partial", {8: False}), ("wrong-scope", {4: "egress"}),
                          ("wrong-envelope-network", {3: realm(bytes([5])*16)}),
                          ("wrong-revision", {9: 8})]:
        emit(name, automatic, False, changes=changes)

    codecs = []

    def codec(name, value, accept=True, raw=None):
        raw = cbor.encode(value) if raw is None else raw
        codecs.append(dict(name=name, payload_hex=raw.hex(), expect="accept" if accept else "reject"))
        return raw

    # AC20 imports the independent existing subnet-explicit seed, not mounted M42.
    original = next(dict(v) for v in selection.vectors() if dict(v)["name"] == "subnet-explicit")
    legacy = cbor.decode(original["canonical"])
    codec("legacy-explicit", legacy)
    for tag, label in [(0, "selection-required"), (1, "ordinary-automatic")]:
        value = copy.deepcopy(legacy)
        value[0], value[6] = 2, [[tag, value[6][0]]]
        codec(label, value)
    codec("mixed-ordered", payload([[1, r42], [0, gateway]]))
    codec("empty-v2", payload([]))
    codec("empty-v1", payload([], version=1))
    codec("route-count-boundary", payload([[1, route(i)] for i in range(256)]))
    bad = []
    for name, index, value in [("unknown-schema", 0, 3), ("unknown-family", 1, 5),
                                ("zero-revision", 5, 0),
                                ("route-count-limit", 6, [[1, r42]]*257),
                                ("duplicate-resource", 6, [[1, r42], [0, r42]]),
                                ("unsorted-resource", 6, [[1, r43], [1, r42]]),
                                ("unknown-tag", 6, [[2, r42]]),
                                ("missing-tag", 6, [[r42]]),
                                ("extra-entry-field", 6, [[1, r42, 0]]),
                                ("route-bstr", 6, [[1, cbor.encode(r42)]]),
                                ("automatic-default", 6, [[1, default]])]:
        value2 = copy.deepcopy(automatic)
        value2[index] = value
        bad.append((name, value2, None))
    for name, index, value in [("partial-selection", 7, [1, [selection.prefix("10.77.3.0/25")]]),
                                ("empty-selection", 7, [1, []]),
                                ("wrong-client", 4, actors["provider_p"]),
                                ("wrong-provider", 3, bytes([2])+bytes(31)),
                                ("wrong-resource-scope", 0, cbor.encode([network, network, bytes([42])*16])),
                                ("wrong-mapping", 2, selection.prefix("fd64:1::a4d:400/120")),
                                ("misaligned-prefix", 1, [4, bytes([10,77,3,1]),24]),
                                ("extra-route-field", None, None)]:
        value2 = copy.deepcopy(automatic)
        if index is None:
            value2[6][0][1].append(0)
        else:
            value2[6][0][1][index] = value
        bad.append((name, value2, None))
    ipv6 = route(42, real="2001:db8::/32", mapping="2001:db8::/32")
    bad.append(("automatic-ipv6", payload([[1, ipv6]]), None))
    raw = cbor.encode(automatic)
    for name, changed in [("nonminimal-schema", raw[:1]+b"\x18\x02"+raw[2:]),
                          ("nonminimal-tag", raw.replace(b"\x81\x82\x01\x88", b"\x81\x82\x18\x01\x88", 1)),
                          ("trailing-byte", raw+b"\0"), ("truncated", raw[:-1]),
                          ("wrong-array-length", b"\x86"+raw[1:])]:
        bad.append((name, automatic, changed))
    for name, value, raw in bad:
        encoded = codec(name, value, False, raw)
        emit("malformed-"+name, value, False, raw=encoded)

    # All old v1 field refusals remain refusals when wrapped inline in v2.
    for row in selection.vectors():
        row = dict(row)
        if row["expect"] != "reject":
            continue
        try:
            value = cbor.decode(row["bytes"])
        except (cbor.CborError, TypeError):
            continue
        if isinstance(value, list) and len(value) == 7 and value[:2] == [1, 4]:
            value[0], value[6] = 2, [[0, r] for r in value[6]]
            codec("inherited-"+row["name"], value, False)

    references = [
        ["ordinary"], ["gateway-explicit"], ["gateway-default"], ["gateway-explicit"],
        ["ordinary"], ["gateway-explicit"], ["empty-v2", "ordinary", "two-automatic"],
        ["empty-v2"], ["two-automatic", "omit-r42"], ["empty-v2", "empty-v1", "empty-outer"],
        ["before-expiry", "expired"], ["ordinary", "expired", "wrong-source"], ["legacy"],
        ["legacy"], ["newer-v1", "tag-downgrade", "delayed-v2"],
        ["signature-tag-tamper", "malformed-unknown-tag", "malformed-unknown-schema"],
        ["wrong-issuer", "wrong-recipient", "wrong-network", "wrong-source", "wrong-pending",
         "partial", "malformed-duplicate-resource", "delayed-v2"],
        ["two-automatic"], ["ordinary", "omit-r42", "two-automatic"],
        ["ordinary", "malformed-automatic-default"], ["legacy", "ordinary", "newer-v1"],
        ["ordinary", "empty-v2"], ["malformed-duplicate-resource", "malformed-wrong-resource-scope"]]
    cases = [case for case in doc["cases"] if case["id"].startswith("AC")]
    assert len(cases) == len(references) == 23
    for case, names in zip(cases, references):
        case["wire_vectors"] = names
        case["qualification"] = "shared-codec-and-signed-mock-only; product lifecycle assertions require mounted consumers"
    doc["consumer_capture"]["codec_actors"] = {k: v.hex() for k,v in actors.items()}
    doc["consumer_capture"]["codec_resource_ids"] = {"R42": "2a"*16, "R43": "2b"*16, "RG": "2c"*16}
    doc["consumer_capture"]["gateway_signing_seed_hex"] = "66"*32
    doc["consumer_capture"]["fixture_boundary"] = "Literal ServiceRefs are codec fixtures only, never mounted allocations."
    doc["consumer_codec_vectors"] = codecs
    doc["consumer_publication_vectors"] = mocks
    return doc
