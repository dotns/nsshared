"""Independent stage-one custody transcripts for consumer mocks and codec tests."""
import base64
import copy
import hashlib
import json
from nsvec import cbor, ed25519

CRATE = "nsshared-testkit"
GROUP = "relay-custody"
TITLE = "Relay custody request, receipt, outcomes and fresh-nonce retry transcript"
SPEC = "interface.md"
EXTERNAL = None
OPERATION = "node.relay.custody.report.v1"
REALM = "030C1G60R30C1G60R30C1G60R3"


def digest(domain, value):
    return hashlib.sha256(domain.encode() + b"\0" + value).digest()


def signed(seed, domain, fields):
    raw = cbor.encode(fields)
    return cbor.encode([raw, ed25519.sign(bytes([seed])*32, domain + raw)])


def envelope(payload, response=False, nonce=16):
    seed, recipient = (2, 1) if response else (1, 2)
    fields = [1, int(response), ed25519.public_key(bytes([seed])*32),
              ed25519.public_key(bytes([recipient])*32), OPERATION, 100,
              bytes([nonce])*16, payload]
    domain = b"ns.account.call.response.v1\0" if response else b"ns.account.call.request.v1\0"
    return signed(seed, domain, fields)


def request(body):
    return cbor.encode(body + [digest("ns.node.relay.custody.report.v1", cbor.encode(body))])


def vectors():
    root, authority, derived, participant = [ed25519.public_key(bytes([i])*32) for i in (1, 2, 3, 4)]
    network = bytes([3])*16
    source = signed(2, b"ns.account.source-binding.v1\0", [1, authority, root, REALM,
                    "nodes", "explicit-gateway-profile", root, bytes([10])*16, 11, 12])
    proof_fields = [1, network, root, derived]
    proof = cbor.encode(proof_fields + [ed25519.sign(bytes([1])*32,
                         b"ns/account-network-identity-proof/v1" + cbor.encode(proof_fields))])
    record_fields = [2, derived, bytes([5])*32, 7, 100, 1000,
                     ["relay1.example:443", "relay2.example:443"]]
    record = cbor.encode(record_fields + [ed25519.sign(bytes([3])*32,
                         b"ns/node-record/v2" + cbor.encode(record_fields))])
    network_fields = [1, network, record]
    record = cbor.encode(network_fields + [ed25519.sign(bytes([3])*32,
                        b"ns/account-network-node-record/v1" + cbor.encode(network_fields))])
    bindings = [signed(2, b"ns.account.directory-binding.v1\0", [1, authority, i,
                participant, [REALM], i+20, 100000, expiry])
                for i, expiry in [(1, 700000), (2, 600000)]]
    payload = json.dumps({"schema_version": 2, "directory": {"version": 9, "relays": [
        {"id": i, "code": code, "host": f"relay{i}.example", "ips": [f"192.0.2.{i}"],
         "port": 443, "capabilities": ["registry", "udp", "wss"]}
        for i, code in [(1, "AA"), (2, "AB")]]},
        "bindings": [base64.urlsafe_b64encode(b).rstrip(b"=").decode() for b in bindings]},
        separators=(",", ":")).encode()
    publication = signed(2, b"ns.account.publication.v1\0", [1, authority, root, REALM,
        "nodes", 8, "directory", 1, True, 9, 100, 800, 0, payload])
    directory = cbor.encode([1, 9, digest("ns.node.relay.custody.directory.v1", publication), bindings])
    body = [1, [network, network], [1, root, bytes([5])*32, 2],
            [bytes([i])*16 for i in (6, 7, 8)], source, [bytes([9])*16, 13, 14],
            proof, record, directory, None]
    raw = request(body)
    request_digest = digest("ns.node.relay.custody.report.v1", cbor.encode(body))
    evidence_digest = digest("ns.node.relay.custody.evidence.v1",
                             cbor.encode([1, source, proof, record, directory]))
    accepted = cbor.encode([1, request_digest, bytes([17])*16, 1, evidence_digest, 600000, 100000])
    response = cbor.encode([1, 0, request_digest, accepted])
    out = [[("name", "committed"), ("request", raw), ("publication", publication),
            ("accepted", accepted), ("response", response), ("request_digest", request_digest),
            ("evidence_digest", evidence_digest), ("root", root), ("authority", authority),
            ("derived", derived), ("participant", participant), ("deadline", 600000),
            ("request_envelope", envelope(raw)), ("response_envelope", envelope(response, True)),
            ("retry_request_envelope", envelope(raw, nonce=18)),
            ("retry_response_envelope", envelope(response, True, nonce=18))]]
    for reason in range(1, 17):
        outcome = 1 if reason <= 2 else 2 if reason <= 7 else 3
        status = {1:202, 2:202, 3:422, 4:422, 5:409, 6:403, 7:403, 8:400,
                  9:403, 10:409, 11:409, 12:409, 13:409, 14:429, 15:503, 16:400}[reason]
        raw_response = cbor.encode([1, outcome, request_digest, [reason, [bytes([17])*16, 1]]])
        out.append([("name", f"reason-{reason}"), ("kind", "response"),
                    ("bytes", raw_response), ("http", status), ("outcome", outcome),
                    ("envelope", envelope(raw_response, True))])
    for name, malformed in [("trailing", raw+b"\0"), ("nonminimal", raw[:1]+b"\x18\x01"+raw[2:]),
                             ("missing-digest", cbor.encode(body)), ("version", request([2]+body[1:]))]:
        out.append([("name", name), ("kind", "request-reject"), ("bytes", malformed)])
    for name, index, value in [("zero-scope", 1, [bytes(16), network]),
                                ("wrong-network", 1, [network, bytes([4])*16]),
                                ("wrong-root", 2, [1, authority, bytes([5])*32, 2]),
                                ("wrong-wg", 2, [1, root, bytes([6])*32, 2]),
                                ("zero-runtime", 5, [bytes(16), 13, 14]),
                                ("zero-revision", 9, [bytes([17])*16, 0]),
                                ("zero-custody", 9, [bytes(16), 1])]:
        changed = copy.deepcopy(body)
        changed[index] = value
        out.append([("name", name), ("kind", "request-reject"), ("bytes", request(changed))])
    for index, name in [(6, "proof-signature"), (7, "record-signature")]:
        changed = copy.deepcopy(body)
        changed[index] = changed[index][:-1] + bytes([changed[index][-1] ^ 1])
        out.append([("name", name), ("kind", "request-reject"), ("bytes", request(changed))])
    return out
