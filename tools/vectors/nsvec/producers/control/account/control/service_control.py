"""Independent M6 maps and signed carrier fixtures; no Rust output."""
import base64
import copy
import hashlib
from nsvec import cbor, ed25519
from nsvec.producers.control.account.control import envelope as bootstrap_envelope

CRATE = "nsshared-control"
GROUP = "account/control/service-control"
TITLE = "M6 service control carrier"
SPEC = "docs/spec/account/control.md"
EXTERNAL = None


def vectors():
    node = ed25519.public_key(bytes([1])*32)
    authority = ed25519.public_key(bytes([2])*32)
    ident = lambda n: bytes([n])*16
    digest = bytes([8])*32
    out = []

    def message(kind, body, network=4, session=3, runtime=True, epoch=2):
        return dict(schema=1, kind=kind, nsd_id=ident(3), network_id=ident(network), subject_identity=node,
                    runtime_generation=1 if runtime else None, runtime_id=ident(6) if runtime else None,
                    authority_epoch=epoch, request_id=ident(7), session_seq=session, body=body)

    def envelope(payload, response=True, nonce=9, **changes):
        value = [1, int(response), authority if response else node, node if response else authority,
                 "service.control.v1", 100, ident(nonce), payload]
        indices = dict(signer=2, recipient=3, kind=4, timestamp=5)
        for k, v in changes.items():
            value[indices[k]] = v
        content = cbor.encode(value)
        domain = bootstrap_envelope.RESPONSE if response else bootstrap_envelope.REQUEST
        seed = bytes([2 if response else 1])*32
        return cbor.encode([content, ed25519.sign(seed, domain+content)])

    def emit(name, mode, raw, accepted=True, **fields):
        out.append([("name", name), ("mode", mode), ("bytes", raw),
                    ("decision", "accepted" if accepted else "refused"),
                    ("node", node), ("authority", authority),
                    ("node_pin", bootstrap_envelope.pin(node)),
                    ("authority_pin", bootstrap_envelope.pin(authority)), *fields.items()])

    def pair(name, request, reply, accepted=True, empty=False, fields=(), **changes):
        nonce = changes.pop('request_nonce', 20 + request['network_id'][0])
        changes.setdefault('nonce', nonce)
        raw_request = cbor.encode_value(request)
        raw_reply = b"" if empty else cbor.encode_value(reply)
        emit(name, "reply", envelope(raw_reply, **changes), accepted,
             request=envelope(raw_request, False, nonce=nonce), outcome="receipt" if empty else "failure" if reply['kind'] == 'error' else "message",
             **dict(fields))

    def lease_bound(request, reply, network):
        if network != 4:
            return
        kind = request['kind']
        prefix = f'lease-bound-reply-{kind}'
        long_reply = copy.deepcopy(reply)
        long_reply['body']['remaining_ms'] = 30001
        pair(f'{prefix}-above-legacy', request, long_reply, False, fields=[('over_bound', 'yes')])
        short_reply = copy.deepcopy(reply)
        short_reply['body']['remaining_ms'] = 30000
        pair(f'{prefix}-legacy', request, short_reply)
        long_request = copy.deepcopy(request)
        long_request['body']['max_lease_ms'] = 120000
        long_reply['body']['remaining_ms'] = 120000
        pair(f'{prefix}-long', long_request, long_reply)
        pair(f'{prefix}-short-with-long-request', long_request, short_reply)
        prefix = f'lease-bound-request-{kind}'
        emit(f'{prefix}-valid', 'request', envelope(cbor.encode_value(long_request), False))
        for name, value in [('short', 30000), ('above-long', 120001), ('null', None)]:
            invalid = copy.deepcopy(long_request)
            invalid['body']['max_lease_ms'] = value
            emit(f'{prefix}-{name}', 'request', envelope(cbor.encode_value(invalid), False), False)

    def stream_attestation(request, reply, network):
        # A long request on an attested stream names [bind_id, declaration_seq].
        if network != 4:
            return
        kind = request['kind']
        attested = copy.deepcopy(request)
        attested['body']['max_lease_ms'] = 120000
        attested['body']['stream_attestation'] = [ident(90), 5]
        prefix = f'stream-attestation-request-{kind}'
        emit(f'{prefix}-valid', 'request', envelope(cbor.encode_value(attested), False))
        legacy = copy.deepcopy(attested)
        del legacy['body']['max_lease_ms']
        emit(f'{prefix}-without-long-ceiling', 'request',
             envelope(cbor.encode_value(legacy), False), False, message_valid='no')
        for name, value in [('zero-bind-id', [bytes(16), 5]), ('short-bind-id', [bytes([90]) * 15, 5]),
                            ('zero-sequence', [ident(90), 0]),
                            ('null', None), ('one-item', [ident(90)]),
                            ('three-items', [ident(90), 5, 1]), ('map', dict(bind_id=ident(90)))]:
            invalid = copy.deepcopy(attested)
            invalid['body']['stream_attestation'] = value
            emit(f'{prefix}-{name}', 'request', envelope(cbor.encode_value(invalid), False), False)
        prefix = f'stream-attestation-reply-{kind}'
        long_reply = copy.deepcopy(reply)
        long_reply['body']['remaining_ms'] = 120000
        pair(f'{prefix}-long', attested, long_reply)
        over = copy.deepcopy(reply)
        over['body']['remaining_ms'] = 120001
        pair(f'{prefix}-above-long', attested, over, False)
        long_request = copy.deepcopy(attested)
        del long_request['body']['stream_attestation']
        for code in ('stream-not-attested', 'stream-attestation-stale'):
            refusal = message('error', dict(code=code), network, None)
            pair(f'{prefix}-{code}', attested, refusal)
            # Only a request that named an attestation can receive these codes.
            pair(f'{prefix}-unsolicited-{code}', long_request, refusal, False)
            with_session = dict(refusal, session_seq=3)
            pair(f'{prefix}-{code}-with-session', attested, with_session, False)

    def lease_batch():
        # Several Services per acquire: one consumer result per Service, in request order.
        network = 4
        incarnation = dict(runtime_id=ident(14), generation=2)

        def service(n, revision=1):
            return dict(service_ref=[ident(3), ident(network), bytes([n]) * 16],
                        listener_revision=revision, intent_digest=digest)

        def ordered(items):
            return sorted(items, key=cbor.encode_value)

        def acquire(services, **body):
            return message('lease.acquire', dict(consumer_seq=7, snapshot_revision=1,
                                                 snapshot_digest=digest, services=services, **body))

        def item(svc, result='ok', remaining=20000, **changes):
            value = dict(**svc, grant_id=ident(13) if result == 'ok' else None, refresh_seq=None,
                         consumer_seq=7, remaining_ms=remaining if result == 'ok' else 0,
                         result=result, snapshot_revision=1, snapshot_digest=digest)
            if result == 'ok':
                value['publisher_incarnation'] = incarnation
            value.update(changes)
            return value

        def results(items):
            return message('lease.results', dict(results=items))

        two = ordered([service(40), service(41)])
        full = ordered([service(40 + n) for n in range(16)])
        over = ordered([service(40 + n) for n in range(17)])
        request = acquire(two)
        batch = [('batch', 'yes')]
        emit('lease-batch-request-two', 'request', envelope(cbor.encode_value(request), False), batch='yes')
        emit('lease-batch-request-max', 'request', envelope(cbor.encode_value(acquire(full)), False), batch='yes')
        emit('lease-batch-request-over-max', 'request', envelope(cbor.encode_value(acquire(over)), False),
             False, batch='yes', message_valid='yes')
        duplicate = ordered([service(40), service(40, revision=2)])
        emit('lease-batch-request-duplicate-service', 'request',
             envelope(cbor.encode_value(acquire(duplicate)), False), False, batch='yes', message_valid='yes')
        emit('lease-batch-request-unsorted', 'request',
             envelope(cbor.encode_value(acquire(list(reversed(two)))), False), False, batch='yes')
        attested = acquire(two, max_lease_ms=120000, stream_attestation=[ident(90), 5])
        emit('lease-batch-request-long-attested', 'request',
             envelope(cbor.encode_value(attested), False), batch='yes')

        def reply(name, req, rep, accepted=True, **fields):
            pair(name, req, rep, accepted, fields=batch + list(fields.items()), request_nonce=60)

        reply('lease-batch-reply-all-ok', request, results([item(two[0]), item(two[1])]))
        reply('lease-batch-reply-mixed', request,
              results([item(two[0]), item(two[1], 'publisher-not-ready')]))
        reply('lease-batch-reply-refused-items', request,
              results([item(two[0], 'stale-snapshot'), item(two[1], 'lease-expired')]))
        reply('lease-batch-reply-max', acquire(full), results([item(svc) for svc in full]))
        reply('lease-batch-reply-long', attested,
              results([item(two[0], remaining=120000), item(two[1], remaining=90000)]))
        # A signed, correlated reply with one entry per Service whose entries are
        # wrong for the batch is an Unbatch signal, as for an undecodable item.
        # unbatch_cause is the refusal it would otherwise get; no cause means an
        # undecodable item.
        unbatch = dict(unbatch='yes')
        bound = dict(unbatch, unbatch_cause='bound')
        context = dict(unbatch, unbatch_cause='context')
        order = dict(unbatch, unbatch_cause='order')
        above_ceiling = results([item(two[0], remaining=30001), item(two[1])])
        reply('lease-batch-reply-above-ceiling', request, above_ceiling, False, over_bound='yes', **bound)
        reply('lease-batch-reply-missing-item', acquire(ordered([service(40), service(41), service(42)])),
              results([item(two[0]), item(two[1])]), False)
        reply('lease-batch-reply-extra-item', request,
              results([item(svc) for svc in ordered([service(40), service(41), service(42)])]), False)
        swapped = results([item(two[1]), item(two[0])])
        reply('lease-batch-reply-swapped', request, swapped, False, **order)
        reply('lease-batch-reply-repeated', request, results([item(two[0]), item(two[0])]), False, **order)
        reply('lease-batch-reply-wrong-service', request,
              results([item(two[0]), item(service(42))]), False, **context)
        reply('lease-batch-reply-wrong-revision', request,
              results([item(two[0]), item(service(41, revision=2))]), False, **context)
        reply('lease-batch-reply-wrong-consumer-seq', request,
              results([item(two[0]), item(two[1], consumer_seq=8)]), False, **context)
        wrong_snapshot = results([item(two[0]), item(two[1], snapshot_revision=2)])
        reply('lease-batch-reply-wrong-snapshot', request, wrong_snapshot, False, **context)
        reply('lease-batch-reply-wrong-snapshot-digest', request,
              results([item(two[0]), item(two[1], snapshot_digest=bytes([9])*32)]), False, **context)
        publisher_item = item(two[1], 'stale-refresh', consumer_seq=None, refresh_seq=1,
                              snapshot_revision=None, snapshot_digest=None)
        # A signed, correlated reply whose item does not decode is an Unbatch signal.
        reply('lease-batch-reply-publisher-item', request, results([item(two[0]), publisher_item]), False,
              **unbatch)
        reply('lease-batch-reply-not-ready-with-grant', request,
              results([item(two[0]), dict(item(two[1], 'publisher-not-ready'), grant_id=ident(13))]), False,
              **unbatch)
        unknown = results([item(two[0]), item(two[1], 'future-code')])
        reply('lease-batch-reply-unknown-code', request, unknown, False, **unbatch)
        reply('lease-batch-reply-unknown-code-first', request,
              results([item(two[0], 'future-code'), item(two[1])]), False, **unbatch)
        reply('lease-batch-reply-session-error-code', request,
              results([item(two[0]), item(two[1], 'authority-unavailable')]), False, **unbatch)
        reply('lease-batch-reply-malformed-item', request,
              results([item(two[0]), item(two[1], remaining_ms='20000')]), False, **unbatch)
        reply('lease-batch-reply-item-missing-field', request,
              results([item(two[0]), {k: v for k, v in item(two[1]).items() if k != 'grant_id'}]), False,
              **unbatch)
        reply('lease-batch-reply-item-unknown-field', request,
              results([item(two[0]), item(two[1], future_field=1)]), False, **unbatch)
        reply('lease-batch-reply-item-not-map', request, results([item(two[0]), 'ok']), False, **unbatch)
        # Without a verified, correlated lease.results header there is no Unbatch.
        raw_request = envelope(cbor.encode_value(request), False, nonce=60)

        def tampered(raw):
            return raw[:-1] + bytes([raw[-1] ^ 1])

        emit('lease-batch-reply-unknown-code-unsigned', 'reply',
             tampered(envelope(cbor.encode_value(unknown), nonce=60)), False,
             request=raw_request, outcome='message', batch='yes')
        emit('lease-batch-reply-garbage', 'reply', envelope(b'\xffgarbage', nonce=60), False,
             request=raw_request, outcome='message', batch='yes')
        pair('lease-batch-reply-unknown-code-other-signer', request, unknown, False,
             fields=batch, request_nonce=60, signer=node)
        pair('lease-batch-reply-unknown-code-other-nonce', request, unknown, False,
             fields=batch, request_nonce=60, nonce=62)
        header_changes = [('request-id', dict(request_id=ident(8))),
                          ('nsd', dict(nsd_id=ident(5))),
                          ('network', dict(network_id=ident(5))),
                          ('subject', dict(subject_identity=authority)),
                          ('runtime-generation', dict(runtime_generation=2)),
                          ('runtime', dict(runtime_id=ident(16))),
                          ('epoch', dict(authority_epoch=3)),
                          ('session', dict(session_seq=4))]
        for prefix, base in [('unknown-code', unknown), ('above-ceiling', above_ceiling),
                             ('wrong-snapshot', wrong_snapshot), ('swapped', swapped)]:
            for name, change in header_changes:
                reply(f'lease-batch-reply-{prefix}-other-{name}', request, dict(base, **change), False)
        for prefix, base in [('above-ceiling', above_ceiling), ('swapped', swapped)]:
            pair(f'lease-batch-reply-{prefix}-other-signer', request, base, False,
                 fields=batch, request_nonce=60, signer=node)
            pair(f'lease-batch-reply-{prefix}-other-nonce', request, base, False,
                 fields=batch, request_nonce=60, nonce=62)
            emit(f'lease-batch-reply-{prefix}-unsigned', 'reply',
                 tampered(envelope(cbor.encode_value(base), nonce=60)), False,
                 request=raw_request, outcome='message', batch='yes')
        reply('lease-batch-reply-above-ceiling-extra-body-field', request,
              message('lease.results', dict(above_ceiling['body'], future_field=1)), False)
        reply('lease-batch-reply-above-ceiling-as-result', request,
              message('lease.result', item(two[0], remaining=30001)), False)
        reply('lease-batch-reply-unknown-code-missing-item',
              acquire(ordered([service(40), service(41), service(42)])), unknown, False)
        reply('lease-batch-reply-unknown-code-extra-body-field', request,
              message('lease.results', dict(unknown['body'], future_field=1)), False)
        reply('lease-batch-reply-unknown-code-as-result', request,
              message('lease.result', item(two[0], 'future-code')), False)
        reply('lease-batch-reply-one-result', request, results([item(two[0])]), False)
        reply('lease-batch-reply-single-result', request,
              message('lease.result', item(two[0])), False)
        for code in ('stale-epoch', 'unsupported-field', 'storage-unavailable'):
            reply(f'lease-batch-reply-error-{code}', request,
                  message('error', dict(code=code), network, None))
        reply('lease-batch-reply-error-publisher-not-ready', request,
              message('error', dict(code='publisher-not-ready'), network, None), False)
        reply('lease-batch-reply-error-stream-not-attested', attested,
              message('error', dict(code='stream-not-attested'), network, None))
        # Shared facts may fail the whole batch; Service-specific codes only per item.
        for code in ('stale-session', 'authority-unavailable', 'scope-mismatch', 'unauthorized'):
            reply(f'lease-batch-reply-error-{code}', request,
                  message('error', dict(code=code), network, None))
        for code in ('stale-refresh', 'stale-proposal', 'digest-conflict', 'stale-snapshot',
                     'lease-expired', 'state-inconsistent', 'port-unavailable'):
            reply(f'lease-batch-reply-item-code-as-error-{code}', request,
                  message('error', dict(code=code), network, None), False)
        reply('lease-batch-reply-error-unsolicited-stream-not-attested', request,
              message('error', dict(code='stream-not-attested'), network, None), False)
        snapshot = dict(schema=3, scope=[node, ident(3), ident(network)], snapshot_revision=2,
                        resources=[], routes=[], listeners=[], grants=[], withdrawals=[])
        content = cbor.encode_value(snapshot)
        successor = dict(snapshot_revision=2,
                         snapshot_digest=hashlib.sha256(b'ns.service.snapshot.v3\0' + content).digest(),
                         content=content)
        reply('lease-batch-reply-carried-successor', request,
              message('error', dict(code='publisher-not-ready', successor=successor), network, None), False)
        single = acquire([two[0]])
        pair('lease-single-reply-lease-results', single, results([item(two[0]), item(two[1])]), False,
             request_nonce=61)
        pair('lease-single-reply-not-ready-item', single, message('lease.result', item(two[0], 'publisher-not-ready')),
             False, request_nonce=61)
        pair('lease-single-reply-unknown-code-items', single, results([item(two[0]), item(two[1], 'future-code')]),
             False, request_nonce=61)

    lease_batch()

    for network in (4, 5):
        binding = [ident(3), ident(network), 1, ident(6), 2, 3, ident(7)]
        subscription = cbor.encode([1, node, [], [], [], ident(10), 1, binding, None])
        emit(f"subscription-{network}", "subscription", subscription)
        ref = [ident(3), ident(network), ident(11)]
        proposal = dict(service_ref=ref, listener_revision=1, intent_digest=digest,
                        allocation_round=1, proposal_seq=1, proposal_id=ident(12), port=40001)
        service = {k: proposal[k] for k in ('service_ref', 'listener_revision', 'intent_digest')}
        result = dict(**service, grant_id=ident(13), refresh_seq=None, consumer_seq=1, remaining_ms=20000,
                      result='ok', snapshot_revision=1, snapshot_digest=digest)
        acquire = message('lease.acquire', dict(consumer_seq=1, snapshot_revision=1, snapshot_digest=digest, services=[service]), network)
        incarnation = dict(runtime_id=ident(14), generation=2)
        lease = message('lease.result', dict(**result, publisher_incarnation=incarnation), network)
        pair(f"lease-{network}", acquire, lease)
        lease_bound(acquire, lease, network)
        stream_attestation(acquire, lease, network)
        pair(f"lease-retry-{network}", acquire, lease, request_nonce=30+network)
        emit(f'lease-null-reply-{network}', 'reply', envelope(cbor.encode(None), nonce=20+network), False,
             request=envelope(cbor.encode_value(acquire), False, nonce=20+network), outcome='message')
        pair(f"lease-empty-receipt-{network}", acquire, None, False, empty=True)
        for count in (0, 2):
            bad = copy.deepcopy(acquire)
            other = copy.deepcopy(service); other['service_ref'][2] = ident(12)
            bad['body']['services'] = [] if count == 0 else [service, other]
            emit(f"lease-count-{network}-{count}", "request", envelope(cbor.encode_value(bad), False), False, message_valid='yes' if count == 2 else 'no')
        if network == 4:
            old = message('lease.result', result, network)
            pair('lease-missing-incarnation', acquire, old, False)
            for name, changes in [('zero-runtime', dict(runtime_id=ident(0))),
                                  ('zero-generation', dict(generation=0))]:
                bad = message('lease.result',
                              dict(**result, publisher_incarnation={**incarnation, **changes}), network)
                pair('lease-incarnation-' + name, acquire, bad, False)
            wrong = copy.deepcopy(lease); wrong['network_id'] = ident(5)
            pair('wrong-network-reply', acquire, wrong, False)
            wrong = copy.deepcopy(lease); wrong['body']['consumer_seq'] = 2
            pair('wrong-consumer-seq', acquire, wrong, False)
            pair('wrong-nonce', acquire, lease, False, nonce=10)
            pair('wrong-recipient', acquire, lease, False, recipient=authority)
            pair('missing-recipient', acquire, lease, False, recipient=None)
            pair('wrong-operation', acquire, lease, False, kind='config.stream')
            for field, value in [('nsd_id', ident(15)), ('request_id', ident(15)),
                                 ('subject_identity', authority), ('runtime_generation', 2),
                                 ('runtime_id', ident(15)), ('authority_epoch', 3), ('session_seq', 4)]:
                wrong = copy.deepcopy(lease); wrong[field] = value
                pair('reply-mismatch-' + field, acquire, wrong, False)
            for field, value in [('listener_revision', 2), ('intent_digest', bytes([9])*32),
                                 ('snapshot_revision', 2), ('snapshot_digest', bytes([9])*32)]:
                wrong = copy.deepcopy(lease)
                wrong['body'][field] = value
                pair('lease-mismatch-' + field, acquire, wrong, False)
        # Snapshot content carries its own schema and domain-separated digest.
        snapshot = dict(schema=3, scope=[node, ident(3), ident(network)],
                        snapshot_revision=1, resources=[], routes=[], listeners=[], grants=[], withdrawals=[])
        content = cbor.encode_value(snapshot)
        push = message('snapshot.push', dict(snapshot_revision=1,
            snapshot_digest=hashlib.sha256(b'ns.service.snapshot.v3\0'+content).digest(), content=content), network)
        for kind, body in [('snapshot.push', push['body']), ('port.cancel', proposal), ('port.query', proposal)]:
            event = message(kind, body, network)
            raw = envelope(cbor.encode_value(event), nonce=15)
            emit(f"event-{kind}-{network}", "event", raw, binding=subscription,
                 data=base64.urlsafe_b64encode(raw).rstrip(b'=').decode())
            if network == 4:
                for name, key, value in [('other-network', 'network_id', ident(5)), ('old-session', 'session_seq', 2)]:
                    bad = copy.deepcopy(event); bad[key] = value
                    emit(f"event-{kind}-{name}", "event", envelope(cbor.encode_value(bad), nonce=15), False, binding=subscription)
                for field, value in [('runtime_generation', 2), ('runtime_id', ident(14)), ('authority_epoch', 3), ('nsd_id', ident(14)), ('subject_identity', authority)]:
                    bad = copy.deepcopy(event); bad[field] = value
                    emit(f'event-{kind}-mismatch-{field}', 'event', envelope(cbor.encode_value(bad), nonce=15), False, binding=subscription)
            if kind != 'snapshot.push':
                answer_body = dict(**proposal, result='terminated-pure' if kind == 'port.cancel' else 'installed',
                                   terminal_floor=1 if kind == 'port.cancel' else None)
                answer = message('port.result' if kind == 'port.cancel' else 'port.query.result', answer_body, network)
                emit(f"reverse-{kind}-{network}", "reverse", cbor.encode_value(answer), operation=cbor.encode_value(event))
                bad = copy.deepcopy(answer); bad['body']['proposal_id'] = ident(14)
                emit(f"reverse-{kind}-mismatch-{network}", "reverse", cbor.encode_value(bad), False, operation=cbor.encode_value(event))
                pair(f"receipt-{answer['kind']}-{network}", answer, None, empty=True)
                if network == 4:
                    for field, value in [('request_id', ident(14)), ('runtime_generation', 2), ('runtime_id', ident(14)), ('authority_epoch', 3), ('session_seq', 4)]:
                        bad = copy.deepcopy(answer); bad[field] = value
                        emit(f'reverse-{kind}-context-{field}', 'reverse', cbor.encode_value(bad), False, operation=cbor.encode_value(event))
                    for field, value in [('port', 40002), ('listener_revision', 2), ('intent_digest', bytes([9])*32), ('allocation_round', 2), ('proposal_seq', 2)]:
                        bad = copy.deepcopy(answer); bad['body'][field] = value
                        emit(f'reverse-{kind}-proposal-{field}', 'reverse', cbor.encode_value(bad), False, operation=cbor.encode_value(event))
        emit(f"receipt-as-event-{network}", "event", envelope(b''), False, binding=subscription)
        emit(f"rpc-as-event-{network}", "event", envelope(cbor.encode_value(lease)), False, binding=subscription)
        ack = message('snapshot.ack', dict(snapshot_revision=1, snapshot_digest=digest, accepted=True,
                      enforcement_applied=True, dns_applied=True, error=None), network)
        retry = message('service.retry-port', dict(service_ref=ref), network, None)
        for req in (ack, retry):
            pair(f"receipt-{req['kind']}-{network}", req, None, empty=True)
            pair(f"receipt-wrong-nonce-{req['kind']}-{network}", req, None, False, empty=True, nonce=16)
            err = message('error', dict(code='recovery-required'), network, None)
            pair(f"error-{req['kind']}-{network}", req, err)
        for kind in ('listener.ready', 'lease.refresh'):
            ready_body = dict(**proposal, refresh_seq=1, snapshot_revision=1, snapshot_digest=digest,
                              enforcement_policy_digest=digest)
            request = message(kind, ready_body, network)
            publisher = dict(**result); publisher.update(refresh_seq=1, consumer_seq=None, snapshot_revision=None, snapshot_digest=None)
            reply = message('lease.result', publisher, network)
            pair(f'{kind}-{network}', request, reply)
            lease_bound(request, reply, network)
            stream_attestation(request, reply, network)
            bad = copy.deepcopy(reply); bad['body']['refresh_seq'] = 2
            pair(f'{kind}-wrong-sequence-{network}', request, bad, False)
        report_content = cbor.encode_value(dict(scope=[node, ident(3), ident(network)], strict_mode=False, declarations=[]))
        report_digest = hashlib.sha256(b'ns.service.report.v1\0'+report_content).digest()
        report = message('report.replace', dict(report_revision=1, report_digest=report_digest, report_content=report_content), network, None)
        accepted = message('report.accepted', dict(accepted_revision=1, report_digest=report_digest, bindings=[]), network, None)
        pair(f'report.replace-{network}', report, accepted)
        bad = copy.deepcopy(accepted); bad['body']['accepted_revision'] = 2
        pair(f'report.replace-wrong-revision-{network}', report, bad, False)
        for kind, reply_kind, reqbody, repbody in [
            ('session.open', 'session.open.result', {}, dict(session_seq=3)),
            ('report.head', 'report.head.result', {}, dict(accepted_revision=0, report_digest=None, bindings=[])),
            ('runtime.floor', 'runtime.floor.result', {}, dict(current_generation=1, current_runtime_id=ident(6), active=True, authority_epoch=2)),
            ('runtime.bind', 'runtime.bind.result', dict(recovery=False, observed_generation=None, observed_runtime_id=None, owner_recovery=False), dict(authority_epoch=2)),
        ]:
            bootstrap = kind.startswith('runtime.')
            req = message(kind, reqbody, network, None if kind != 'session.open' else 3, epoch=None if bootstrap else 2)
            rep = message(reply_kind, repbody, network, None if kind != 'session.open' else 3)
            pair(f"{kind}-{network}", req, rep)
            err = message('error', dict(code='unauthorized'), network, None)
            pair(f"error-{kind}-{network}", req, err)
            if kind == 'runtime.bind' and network == 4:
                bind = dict(req, kind='runtime.bind.v2')
                bound = dict(rep, kind='runtime.bind.result.v2',
                             body=dict(authority_epoch=2, bind_id=ident(90)))
                pair('runtime-bind-v2', bind, bound)
                pair('runtime-bind-v2-error', bind, err)
                pair('runtime-bind-v2-legacy-reply', bind, rep, False)
                pair('runtime-bind-v2-unsolicited-upgrade', req, bound, False)
                for name, value in [('zero', bytes(16)), ('short', bytes(15)), ('null', None)]:
                    pair('runtime-bind-v2-id-' + name, bind,
                         dict(bound, body=dict(authority_epoch=2, bind_id=value)), False)
                pair('runtime-bind-v2-id-absent', bind, dict(bound, body=repbody), False)
                pair('runtime-bind-v2-wrong-epoch', bind,
                     dict(bound, body=dict(authority_epoch=3, bind_id=ident(90))), False)
                pair('runtime-bind-v2-wrong-request-id', bind,
                     dict(bound, request_id=ident(8)), False)
                pair('runtime-bind-v2-wrong-nonce', bind, bound, False, nonce=11)
            if kind == 'runtime.floor':
                req['runtime_generation'] = req['runtime_id'] = None
                rep['runtime_generation'] = rep['runtime_id'] = None
                pair(f"floor-unbound-{network}", req, rep)
                pair(f"floor-unbound-error-{network}", req, err, False)
        unavailable = message('error', dict(code='publisher-not-ready'), network, None)
        pair(f'publisher-not-ready-{network}', acquire, unavailable)
        pair(f'publisher-not-ready-for-ack-{network}', ack, unavailable, False)
        # The refusal may carry the complete successor head as a snapshot.push
        # body. The consumer derives the push on the acquire's session.
        publisher = bytes([16])*32

        def head(revision, state='waiting-successor', service=ref):
            resource = dict(service_ref=service, service_label='web', publisher_identity=publisher,
                            listener_revision=1, intent_digest=digest, port=40001,
                            protocols=['tcp', 'udp'], node6=ident(17))
            route = dict(service_ref=service, destination_identity=publisher, destination_node6=ident(17),
                         port=40001, publisher_state=state,
                         publisher_incarnation=dict(runtime_id=ident(18), generation=3))
            grant = dict(service_ref=service, consumer_identity=node, allowed_protocols=['tcp', 'udp'],
                         policy_version=1, policy_digest=digest)
            return dict(schema=3, scope=[node, ident(3), ident(network)], snapshot_revision=revision,
                        resources=[resource], routes=[route], grants=[grant], listeners=[], withdrawals=[])

        def head_push(value):
            content = cbor.encode_value(value)
            return dict(snapshot_revision=value['snapshot_revision'],
                        snapshot_digest=hashlib.sha256(b'ns.service.snapshot.v3\0'+content).digest(),
                        content=content)

        def carrying(value):
            return message('error', dict(code='publisher-not-ready', successor=head_push(value)), network, None)

        carried = message('snapshot.push', head_push(head(2)), network)
        pair(f'publisher-not-ready-successor-{network}', acquire, carrying(head(2)),
             fields=[('carried', cbor.encode_value(carried))])
        if network == 4:
            pair('successor-same-revision', acquire, carrying(head(1)), False)
            pair('successor-ready-route', acquire, carrying(head(2, 'ready')), False)
            pair('successor-other-service', acquire, carrying(head(2, service=[ident(3), ident(network), ident(12)])), False)
            pair('successor-for-ack', ack, carrying(head(2)), False)
            later = copy.deepcopy(acquire); later['body']['snapshot_revision'] = 3
            pair('successor-older-than-proof', later, carrying(head(2)), False)
        error = message('error', dict(code='stale-session'), network, None)
        pair(f"error-session-bound-{network}", acquire, error)
        error['session_seq'] = 3
        pair(f"error-with-session-{network}", acquire, error, False)
    base = message('session.open', {})
    for field in ('runtime_id', 'request_id', 'nsd_id', 'network_id'):
        changed = copy.deepcopy(base); changed[field] = bytes(16)
        emit('zero-request-' + field, 'request', envelope(cbor.encode_value(changed), False),
             field in ('nsd_id', 'network_id'))
    raw = cbor.encode_value(base)
    emit('nonminimal-message', 'request', envelope(b'\xb8\x0b'+raw[1:], False), False)
    bad = dict(base, extra=1)
    emit('unknown-message-field', 'request', envelope(cbor.encode_value(bad), False), False)
    for kind, body in [('runtime.bind.result', dict(authority_epoch=2)), ('report.accepted', dict(accepted_revision=0, report_digest=None, bindings=[])), ('error', dict(code='unauthorized'))]:
        emit('illegal-node-request-' + kind, 'request', envelope(cbor.encode_value(message(kind, body, session=None)), False), False)
    emit('oversized-envelope', 'request', b'\x82'+cbor.head(cbor.BYTES, 8388609), False)
    return out
