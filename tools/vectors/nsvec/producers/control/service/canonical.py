"""Independent M6 canonical maps, digests and refusals of the service contract."""

import hashlib

from nsvec import cbor

CRATE = "nsshared-control"
GROUP = "service/canonical"
FORMAT = "json"


def service_digest(domain, value):
    """SHA-256 of `domain`, a zero separator and the canonical value."""
    return hashlib.sha256(domain.encode("ascii") + b"\x00" + cbor.encode_value(value)).hexdigest()


def document():
    nsd = bytes(range(16))
    network = bytes(range(16, 32))
    service = bytes(range(32, 48))
    publisher = bytes(range(32))
    policy = bytes([0x5A]) * 32
    backend = ["ipv4", bytes([127, 0, 0, 1])]
    declaration = {
        "declaration_key": "alpha",
        "display_name": "Alpha",
        "description": None,
        "enabled": True,
        "protocols": ["tcp", "udp"],
        "backend_host": backend,
        "backend_port": 8080,
        "port_mode": "auto",
        "requested_port": None,
    }
    report = {
        "scope": [publisher, nsd, network],
        "strict_mode": True,
        "declarations": [declaration],
    }
    listener = {
        "service_ref": [nsd, network, service],
        "publisher_identity": publisher,
        "listener_revision": 1,
        "port": 8080,
        "protocols": ["tcp", "udp"],
        "backend_host": backend,
        "backend_port": 8080,
        "enforcement_policy_version": 1,
        "enforcement_policy_digest": policy,
    }
    changed_name = {**declaration, "display_name": "Renamed"}
    changed_backend = {**listener, "backend_port": 8081}
    live_nsd = bytes([1]) * 16
    live_network = bytes([2]) * 16
    live_service = bytes([1]) * 16
    live_ref = [live_nsd, live_network, live_service]
    live_publisher = bytes([3]) * 32
    live_intent = {
        "service_ref": live_ref,
        "publisher_identity": live_publisher,
        "listener_revision": 1,
        "port": 8080,
        "protocols": ["tcp", "udp"],
        "backend_host": backend,
        "backend_port": 8080,
        "enforcement_policy_version": 1,
        "enforcement_policy_digest": bytes([4]) * 32,
    }
    live_digest = bytes.fromhex(service_digest("ns.service.listener.v1", live_intent))
    live_proposal = {
        "service_ref": live_ref,
        "listener_revision": 1,
        "intent_digest": live_digest,
        "allocation_round": 1,
        "proposal_seq": 1,
        "proposal_id": bytes([5]) * 16,
        "port": 8080,
    }
    live_snapshot = {
        "scope": [live_publisher, live_nsd, live_network],
        "schema": 2,
        "snapshot_revision": 1,
        "resources": [{
            "service_ref": live_ref,
            "service_label": "web",
            "publisher_identity": live_publisher,
            "listener_revision": 1,
            "intent_digest": live_digest,
            "port": 8080,
            "protocols": ["tcp", "udp"],
            "node6": bytes([6]) * 16,
        }],
        "routes": [{
            "service_ref": live_ref,
            "destination_identity": live_publisher,
            "destination_node6": bytes([6]) * 16,
            "port": 8080,
        }],
        "grants": [{
            "service_ref": live_ref,
            "consumer_identity": bytes([7]) * 32,
            "allowed_protocols": ["tcp", "udp"],
            "policy_version": 1,
            "policy_digest": bytes([4]) * 32,
        }],
        "listeners": [{"intent": cbor.encode_value(live_intent), "proposal": live_proposal}],
        "withdrawals": [{"service_ref": [live_nsd, live_network, bytes([2]) * 16], "listener_revision": 1}],
    }
    error_envelope = {
        "schema": 1,
        "kind": "error",
        "nsd_id": live_nsd,
        "network_id": live_network,
        "subject_identity": live_publisher,
        "runtime_generation": 1,
        "runtime_id": bytes([8]) * 16,
        "authority_epoch": 1,
        "request_id": bytes([9]) * 16,
        "session_seq": None,
    }
    error_bodies = [
        ("authority-unavailable", {"code": "authority-unavailable"}, True),
        ("scope-mismatch", {"code": "scope-mismatch"}, True),
        ("publisher-not-ready", {"code": "publisher-not-ready"}, True),
        ("unknown-code", {"code": "unknown-refusal"}, False),
        ("wrong-code-type", {"code": 1}, False),
        ("missing-code", {}, False),
        ("extra-field", {"code": "scope-mismatch", "redirect": "other"}, False),
        ("wrong-body-type", ["scope-mismatch"], False),
    ]
    legacy_snapshot = {
        key: ([{**resource, "vip": None} for resource in value] if key == "resources" else value)
        for key, value in live_snapshot.items() if key != "schema"
    }
    legacy_empty = {
        "scope": [publisher, nsd, network], "snapshot_revision": 1,
        "resources": [], "routes": [], "listeners": [], "grants": [], "withdrawals": [],
    }
    legacy_digest = service_digest("ns.service.snapshot.v1", legacy_snapshot)
    legacy_message = {
        **error_envelope, "kind": "snapshot.push", "session_seq": 1,
        "body": {
            "snapshot_revision": 1,
            "snapshot_digest": bytes.fromhex(legacy_digest),
            "content": cbor.encode_value(legacy_snapshot),
        },
    }
    publisher_incarnation = {"runtime_id": bytes([10]) * 16, "generation": 2}
    consumer_route = {
        **live_snapshot["routes"][0],
        "publisher_state": "ready",
        "publisher_incarnation": publisher_incarnation,
    }
    consumer_snapshot = {
        **live_snapshot,
        "schema": 3,
        "scope": [bytes([7]) * 32, live_nsd, live_network],
        "routes": [consumer_route],
        "listeners": [],
    }
    waiting_snapshot = {
        **consumer_snapshot,
        "routes": [{**consumer_route, "publisher_state": "waiting-successor"}],
    }
    successor_snapshot = {
        **consumer_snapshot,
        "routes": [{
            **consumer_route,
            "publisher_incarnation": {"runtime_id": bytes([11]) * 16, "generation": 3},
        }],
    }
    empty_snapshot = {**legacy_empty, "schema": 3}
    publisher_result = {
        "service_ref": live_ref,
        "listener_revision": 1,
        "intent_digest": live_digest,
        "grant_id": bytes([11]) * 16,
        "refresh_seq": 1,
        "consumer_seq": None,
        "remaining_ms": 28000,
        "result": "ok",
        "snapshot_revision": None,
        "snapshot_digest": None,
    }
    consumer_result = {
        **publisher_result,
        "refresh_seq": None,
        "consumer_seq": 1,
        "snapshot_revision": 1,
        "snapshot_digest": bytes.fromhex(service_digest("ns.service.snapshot.v3", consumer_snapshot)),
        "publisher_incarnation": publisher_incarnation,
    }
    result_envelope = {**error_envelope, "kind": "lease.result", "session_seq": 1}
    # A publisher-not-ready refusal may carry the consumer's complete successor
    # head as the exact snapshot.push body, scoped to the refused subject.
    successor_head = {**waiting_snapshot, "snapshot_revision": 2, "routes": [{
        **waiting_snapshot["routes"][0],
        "publisher_incarnation": {"runtime_id": bytes([11]) * 16, "generation": 3},
    }]}

    def push_body(snapshot, digest=None):
        return {
            "snapshot_revision": snapshot["snapshot_revision"],
            "snapshot_digest": digest or bytes.fromhex(service_digest("ns.service.snapshot.v3", snapshot)),
            "content": cbor.encode_value(snapshot),
        }

    consumer_envelope = {**error_envelope, "subject_identity": bytes([7]) * 32}
    successor = push_body(successor_head)
    successor_bodies = [
        ("publisher-not-ready-successor", consumer_envelope,
         {"code": "publisher-not-ready", "successor": successor}, True),
        ("successor-other-code", consumer_envelope,
         {"code": "scope-mismatch", "successor": successor}, False),
        ("successor-null", consumer_envelope,
         {"code": "publisher-not-ready", "successor": None}, False),
        ("successor-other-target", error_envelope,
         {"code": "publisher-not-ready", "successor": successor}, False),
        ("successor-other-network", {**consumer_envelope, "network_id": bytes([5]) * 16},
         {"code": "publisher-not-ready", "successor": successor}, False),
        ("successor-digest-conflict", consumer_envelope,
         {"code": "publisher-not-ready", "successor": push_body(successor_head, bytes([9]) * 32)}, False),
        ("successor-revision-conflict", consumer_envelope,
         {"code": "publisher-not-ready", "successor": {**successor, "snapshot_revision": 3}}, False),
        ("successor-extra-field", consumer_envelope,
         {"code": "publisher-not-ready", "successor": successor, "redirect": "other"}, False),
        ("successor-with-session", {**consumer_envelope, "session_seq": 1},
         {"code": "publisher-not-ready", "successor": successor}, False),
    ]
    return {
        **{
            f"snapshot_v3_{name}_{suffix}": encoded
            for name, value in [
                ("empty", empty_snapshot),
                ("ready", consumer_snapshot),
                ("waiting", waiting_snapshot),
                ("successor", successor_snapshot),
            ]
            for suffix, encoded in [
                ("cbor", cbor.encode_value(value).hex()),
                ("sha256", service_digest("ns.service.snapshot.v3", value)),
            ]
        },
        "consumer_result_cbor": cbor.encode_value({
            **result_envelope, "subject_identity": bytes([7]) * 32, "body": consumer_result,
        }).hex(),
        "publisher_result_cbor": cbor.encode_value({**result_envelope, "body": publisher_result}).hex(),
        "error_messages": [
            {"name": name, "cbor": cbor.encode_value({**error_envelope, "body": body}).hex(), "accepted": accepted}
            for name, body, accepted in error_bodies
        ] + [
            {"name": name, "cbor": cbor.encode_value({**envelope, "body": body}).hex(), "accepted": accepted}
            for name, envelope, body, accepted in successor_bodies
        ],
        "report_cbor": cbor.encode_value(report).hex(),
        "report_sha256": service_digest("ns.service.report.v1", report),
        "report_renamed_sha256": service_digest("ns.service.report.v1", {**report, "declarations": [changed_name]}),
        "listener_cbor": cbor.encode_value(listener).hex(),
        "listener_sha256": service_digest("ns.service.listener.v1", listener),
        "listener_backend_changed_sha256": service_digest("ns.service.listener.v1", changed_backend),
        "snapshot_empty_cbor": cbor.encode_value({"schema": 2, "scope": [publisher, nsd, network], "snapshot_revision": 1, "resources": [], "routes": [], "listeners": [], "grants": [], "withdrawals": []}).hex(),
        "snapshot_empty_sha256": service_digest("ns.service.snapshot.v2", {"schema": 2, "scope": [publisher, nsd, network], "snapshot_revision": 1, "resources": [], "routes": [], "listeners": [], "grants": [], "withdrawals": []}),
        "snapshot_nonempty_cbor": cbor.encode_value(live_snapshot).hex(),
        "snapshot_nonempty_sha256": service_digest("ns.service.snapshot.v2", live_snapshot),
        "snapshot_v1_empty_cbor": cbor.encode_value(legacy_empty).hex(),
        "snapshot_v1_empty_sha256": service_digest("ns.service.snapshot.v1", legacy_empty),
        "snapshot_v1_nonempty_cbor": cbor.encode_value(legacy_snapshot).hex(),
        "snapshot_v1_nonempty_sha256": legacy_digest,
        "snapshot_v1_message_cbor": cbor.encode_value(legacy_message).hex(),
        # 32 nested arrays that each declare 16 384 members and carry none.
        "declared_length_cbor": (cbor.head(4, 16_384) * 32).hex(),
        "declared_length_error": "truncated",
    }
