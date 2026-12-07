"""Independent participant history framing and original signed projections."""
from nsvec import cbor, ed25519

CRATE = "nsshared-control"
GROUP = "account/relay/history"
TITLE = "Version-1 participant history inventory"
SPEC = "docs/spec/account/relay.md"
EXTERNAL = None


def vectors():
    issuer_seed = bytes([1]) * 32
    recipient_seed = bytes([2]) * 32
    issuer = ed25519.public_key(issuer_seed)
    recipient = ed25519.public_key(recipient_seed)
    participant = bytes([3]) * 16
    nonce = bytes([6]) * 16
    out = []

    def u64(value):
        return value.to_bytes(8, "big")

    def prefix(generation=3, cursor=0, version=1, correlation=nonce):
        return issuer + recipient + correlation + bytes([version]) + u64(generation) + u64(cursor)

    def snapshot(head=30, publication=40, custody=participant):
        return custody + u64(head) + u64(publication)

    def origin(i=issuer, k=recipient, p=participant, g=1, enrolled=1500):
        return i + k + p + u64(g) + u64(enrolled)

    def projection(epoch, issue=1000, seed=issuer_seed, k=recipient, version=None, corrupt=False):
        i = ed25519.public_key(seed)
        content = cbor.encode([2, i, k, epoch if version is None else version,
                               epoch, issue, issue + 86_400_000, [[k, 0]]])
        sig = ed25519.sign(seed, b"ns.account.roster.v1\0" + content)
        if corrupt:
            sig = bytes([sig[0] ^ 1]) + sig[1:]
        return cbor.encode([content, sig])

    def item(epoch=3, gen=1, issue=1000, start=500, end=1200, signed=None):
        if signed is None:
            signed = projection(epoch)
        return (b"".join(map(u64, (epoch, gen, issue, start, end)))
                + len(signed).to_bytes(4, "big") + signed)

    def page(items=(), complete=True, head=None, src=None, attestation=None, count=None):
        flags = int(complete) | (2 if attestation is not None else 0)
        return ((prefix() if src is None else src) + (snapshot() if head is None else head)
                + bytes([flags]) + (attestation or b"")
                + (len(items) if count is None else count).to_bytes(2, "big") + b"".join(items))

    def emit(name, kind, body, decision="accepted", **fields):
        wire = (len(body) + 1).to_bytes(4, "big") + bytes([kind]) + body
        out.append([("name", name), ("bytes", wire), ("decision", decision), *fields.items()])

    emit("open", 13, prefix())
    emit("continue", 13, prefix(cursor=3) + snapshot())
    emit("complete-empty", 14, page())
    emit("partial", 14, page([item()], complete=False), replay="accepted")
    emit("complete-mixed-generations", 14, page([item(9, 2), item(30, 3)], src=prefix(cursor=3)),
         replay="accepted")
    emit("origin-first-enrollment", 14, page([item()], src=prefix(generation=1), attestation=origin()),
         replay="accepted", origin_instance=1500)
    emit("origin-later-page", 14, page([item(9)], src=prefix(generation=1, cursor=3), attestation=origin()),
         replay="accepted", origin_instance=1500)
    emit("origin-different-enrollment", 14, page(src=prefix(generation=1), attestation=origin(enrolled=1600)),
         origin_instance=1600, pinned_instance=1500)
    for name, body in [
        ("version", prefix(version=2)), ("zero-generation", prefix(generation=0)),
        ("zero-nonce", prefix(correlation=bytes(16))), ("open-cursor", prefix(cursor=3)),
        ("missing-head", prefix(cursor=3) + participant), ("zero-cursor", prefix() + snapshot()),
        ("cursor-at-head", prefix(cursor=30) + snapshot()),
        ("zero-participant", prefix(cursor=3) + snapshot(custody=bytes(16))),
        ("zero-epoch", prefix(cursor=3) + snapshot(head=0)),
        ("zero-publication", prefix(cursor=3) + snapshot(publication=0)),
    ]:
        emit("request-" + name, 13, body, "refused")
    for name, body in [
        ("version", page(src=prefix(version=2))),
        ("zero-generation", page(src=prefix(generation=0))),
        ("count", page(count=8193)), ("truncated-item", page([item()])[:-1]),
        ("trailing", page() + b"\0"), ("flags", prefix() + snapshot() + b"\x80\0\0"),
        ("order", page([item(9), item(3)])), ("duplicate", page([item(), item()])),
        ("zero-epoch", page([item(0)])), ("at-cursor", page([item()], src=prefix(cursor=3))),
        ("above-head", page([item(31)])), ("cursor-at-head", page(src=prefix(cursor=30))),
        ("empty-partial", page(complete=False)),
        ("partial-at-head", page([item(30)], complete=False)),
        ("zero-item-generation", page([item(gen=0)])),
        ("future-item-generation", page([item(gen=4)])),
        ("before-validity", page([item(start=1001)])),
        ("at-validity-end", page([item(end=1000)])),
        ("empty-projection", page([item(signed=b"")])),
        ("origin-generation-changed", page(attestation=origin())),
        ("origin-wrong-generation", page(src=prefix(generation=1), attestation=origin(g=2))),
        ("origin-wrong-issuer", page(src=prefix(generation=1), attestation=origin(i=recipient))),
        ("origin-wrong-key", page(src=prefix(generation=1), attestation=origin(k=issuer))),
        ("origin-wrong-participant", page(src=prefix(generation=1), attestation=origin(p=nonce))),
        ("origin-zero-instance", page(src=prefix(generation=1), attestation=origin(enrolled=0))),
    ]:
        emit("page-" + name, 14, body, "refused")

    for name, value in [
        ("issue", item(issue=1001)), ("epoch", item(signed=projection(4))),
        ("publication", item(signed=projection(3, version=41))),
        ("issuer", item(signed=projection(3, seed=recipient_seed))),
        ("recipient", item(signed=projection(3, k=issuer))),
        ("signature", item(signed=projection(3, corrupt=True))),
        ("malformed", item(signed=b"\0")),
    ]:
        emit("replay-" + name, 14, page([value]), replay="refused")
    return out
