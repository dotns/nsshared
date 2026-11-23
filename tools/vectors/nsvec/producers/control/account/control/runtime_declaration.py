"""Independent signed runtime binds and bind-scoped declarations."""
import hashlib

from nsvec import cbor, ed25519
from nsvec.producers.control.account.control import envelope

CRATE = "nsshared-control"
GROUP = "account/control/runtime-declaration"
TITLE = "Bind-scoped runtime declarations"
SPEC = "docs/spec/account/control.md"
EXTERNAL = None


def vectors():
    def ident(value):
        return bytes([value]) * 16

    node_seed, authority_seed = bytes([1]) * 32, bytes([2]) * 32
    node = ed25519.public_key(node_seed)
    authority = ed25519.public_key(authority_seed)
    scope = [ident(3), ident(3)]
    fence = [ident(9), 13, 14]
    source = cbor.encode([1, authority, node, "030C1G60R30C1G60R30C1G60R3",
                          "nodes", "explicit-gateway-profile", node, ident(10), 11, 12])
    signed_source = cbor.encode([source, ed25519.sign(
        authority_seed, b"ns.account.source-binding.v1\0" + source)])
    bind = dict(schema=1, kind="runtime.bind.v2", nsd_id=scope[0], network_id=scope[1],
                subject_identity=node, runtime_generation=fence[1], runtime_id=fence[0],
                authority_epoch=None, request_id=ident(18), session_seq=None,
                body=dict(recovery=False, observed_generation=None, observed_runtime_id=None,
                          owner_recovery=False))

    def signed(payload, operation, nonce, sent_at, response=False):
        signer, recipient = (authority, node) if response else (node, authority)
        seed, domain = ((authority_seed, envelope.RESPONSE) if response
                        else (node_seed, envelope.REQUEST))
        content = cbor.encode([1, int(response), signer, recipient, operation, sent_at,
                               ident(nonce), payload])
        return cbor.encode([content, ed25519.sign(seed, domain + content)])

    def bind_pair(label, bind_id, nonce, sent_at):
        reply = dict(bind, kind="runtime.bind.result.v2", authority_epoch=fence[2],
                     body=dict(authority_epoch=fence[2], bind_id=bind_id))
        return [(label + "_request", signed(cbor.encode_value(bind), "service.control.v1", nonce, sent_at)),
                (label + "_reply", signed(cbor.encode_value(reply), "service.control.v1", nonce, sent_at, True))]

    def legacy_declaration(seq, *, long=True):
        capabilities = ["service_control.v1", "service_snapshot.v3"]
        if long:
            capabilities.insert(1, "service_lease_long.v1")
        return cbor.encode([1, scope, [1, node, bytes([5]) * 32, 2],
                            [ident(6), ident(7), ident(8)], signed_source, fence, seq, capabilities])

    operation = "node.runtime.declare.v2"
    old_bind_id, new_bind_id = ident(19), ident(20)
    earlier = cbor.encode([2, legacy_declaration(15), old_bind_id])
    delayed = cbor.encode([2, legacy_declaration(16), old_bind_id])
    current = cbor.encode([2, legacy_declaration(16), new_bind_id])
    digest = hashlib.sha256(b"ns.node.runtime.declaration.v2\0" + current).digest()
    receipt = signed(cbor.encode([1, 16, digest]), operation, 26, 140, True)
    def declaration(seq, nonce, sent_at, *, long=True):
        payload = cbor.encode([2, legacy_declaration(seq, long=long), old_bind_id])
        return signed(payload, operation, nonce, sent_at)

    return [
        [("name", "same-fence-lapsed-rebind"),
         *bind_pair("initial", old_bind_id, 21, 100),
         *bind_pair("live_retry", old_bind_id, 22, 105),
         *bind_pair("replacement", new_bind_id, 23, 140),
         ("earlier_declaration", signed(earlier, operation, 24, 110)),
         ("delayed_declaration", signed(delayed, operation, 25, 125)),
         ("current_declaration", signed(current, operation, 26, 140)),
         ("receipt", receipt)],
        [("name", "same-bind-withdrawal"),
         *bind_pair("initial", old_bind_id, 32, 100),
         ("enable", declaration(30, 33, 101)),
         ("withdraw", declaration(32, 34, 104, long=False)),
         ("late_enable", declaration(31, 35, 103)),
         ("same_sequence_conflict", declaration(32, 36, 104)),
         ("retry_withdraw", declaration(32, 37, 106, long=False))],
        *[
            [("name", name), ("malformed", signed(raw, operation, 27, 140))]
            for name, raw in [
                ("wrong-version", cbor.encode([1, legacy_declaration(16), new_bind_id])),
                ("missing-bind-id", cbor.encode([2, legacy_declaration(16)])),
                ("zero-bind-id", cbor.encode([2, legacy_declaration(16), bytes(16)])),
                ("short-bind-id", cbor.encode([2, legacy_declaration(16), bytes(15)])),
                ("null-bind-id", cbor.encode([2, legacy_declaration(16), None])),
                ("legacy-payload-in-v2", legacy_declaration(16)),
                ("trailing-bytes", current + b"\0"),
            ]
        ],
    ]
