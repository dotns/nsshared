#![allow(clippy::unwrap_used, clippy::panic)]

use nsshared_control::{
    account::grants::GrantDetails, account::grants::GrantDiscriminator,
    account::grants::GrantError, account::grants::GrantPublication, account::grants::PayerBindings,
    account::grants::ResourceAuthority, account::grants::RetiredGrant,
    account::node::L3AuthorityError, account::node::L3Protocol, account::node::NodeL3Authority,
    account::subnet::SubnetPrefix, account::subnet::SubnetSelection,
};
use nsshared_testkit::hex::encode as hex;
use nsshared_testkit::hex::unhex;
use serde_json::{Value, json};

fn vectors() -> Vec<std::collections::BTreeMap<&'static str, &'static str>> {
    nsshared_testkit::vector_fields!("account/grants/grant-authority")
        .into_iter()
        .filter(|fields| fields.contains_key("bytes"))
        .collect()
}

fn sample(name: &str) -> Vec<u8> {
    unhex(vectors().iter().find(|v| v["name"] == name).unwrap()["bytes"])
}

fn authority(name: &str) -> ResourceAuthority {
    ResourceAuthority::decode(&sample(name)).unwrap()
}

/// Authority without explicit retirements or a floor.
fn unretired() -> ResourceAuthority {
    authority("initial-authority")
}

fn refusal(error: GrantError) -> &'static str {
    match error {
        GrantError::MissingPayer => "missing-payer",
        GrantError::AmbiguousPayer => "ambiguous-payer",
        GrantError::Encoding(_) => "encoding",
        GrantError::Contract(_) => "policy",
        GrantError::Subnet(_) => "subnet",
        GrantError::Reference => "reference",
        GrantError::Scope => "scope",
        GrantError::Field => "field",
        GrantError::Bounds => "bounds",
        GrantError::Ordering => "ordering",
        GrantError::RetiredIncarnation => "retired-incarnation",
        GrantError::Binding => "binding",
        GrantError::History => "history",
        GrantError::ReusedIncarnation => "reused-incarnation",
        other => panic!("unexpected refusal: {other:?}"),
    }
}

fn l3_refusal(error: L3AuthorityError) -> &'static str {
    match error {
        L3AuthorityError::Encoding(_) => "encoding",
        L3AuthorityError::Contract(_) => "policy",
        L3AuthorityError::Field => "field",
        L3AuthorityError::Bounds => "bounds",
        L3AuthorityError::Ordering => "ordering",
        L3AuthorityError::Binding => "binding",
        other => panic!("unexpected refusal: {other:?}"),
    }
}

fn prefix(value: &SubnetPrefix) -> Value {
    match value.address {
        std::net::IpAddr::V4(ip) => json!([4, hex(&ip.octets()), value.length]),
        std::net::IpAddr::V6(ip) => json!([6, hex(&ip.octets()), value.length]),
    }
}

// Fixture consumer interpretation of explicit rules; no packet policy runtime is exported.
fn allows(
    value: &NodeL3Authority,
    namespace: [u8; 16],
    source: nsshared_identity::keys::IdentityKey,
    destination: nsshared_identity::keys::IdentityKey,
    protocol: L3Protocol,
    port: u16,
) -> Result<bool, L3AuthorityError> {
    value.canonical()?;
    Ok(value.policy.rules.iter().any(|r| {
        r.namespace == namespace
            && r.source == source
            && r.destination == destination
            && r.protocol == protocol
            && r.first_port <= port
            && port <= r.last_port
    }))
}

#[test]
fn grant_l3_consumer_vectors() {
    let mut count = 0;
    for fields in nsshared_testkit::vector_fields!("account/grants/grant-authority") {
        let Some(encoded) = fields.get("bytes") else {
            continue;
        };
        let bytes = unhex(encoded);
        let result = match fields["kind"] {
            "grants" => GrantPublication::decode(&bytes).and_then(|v| v.canonical()),
            "payer" => PayerBindings::decode(&bytes).and_then(|v| v.canonical()),
            "withdrawal" => ResourceAuthority::decode(&bytes).and_then(|v| v.canonical()),
            "l3-authority" => {
                let result = NodeL3Authority::decode(&bytes).and_then(|v| v.canonical());
                assert_eq!(
                    result.is_ok(),
                    fields["decision"] == "accept",
                    "{}",
                    fields["name"]
                );
                match result {
                    Ok(canonical) => assert_eq!(canonical, bytes),
                    Err(error) => assert_eq!(l3_refusal(error), fields["decision"]),
                }
                count += 1;
                continue;
            }
            _ => unreachable!(),
        };
        assert_eq!(
            result.is_ok(),
            fields["decision"] == "accept",
            "{}: {result:?}",
            fields["name"]
        );
        if let Ok(canonical) = result {
            assert_eq!(canonical, bytes);
        } else {
            assert_eq!(
                refusal(result.unwrap_err()),
                fields["decision"],
                "{}",
                fields["name"]
            );
        }
        count += 1;
    }
    assert!(count > 20);
}

#[test]
fn grant_fields_and_subnet_selection() {
    for vector in vectors().iter().filter(|v| v.contains_key("context")) {
        let publication = GrantPublication::decode(&unhex(vector["bytes"])).unwrap();
        assert_eq!(publication.revision, 1);
        assert_eq!(publication.issuer, publication.recipient);
        let grant = &publication.grants[0];
        let payer = grant.payer().unwrap();
        let context = json!({
            "resource": [hex(&grant.resource.nsd_id), hex(&grant.resource.network_id), hex(&grant.resource.service_id)],
            "client": hex(grant.client.as_bytes()), "provider": hex(grant.provider.as_bytes()),
            "payer_realm": hex(payer.realm.as_bytes()), "payer_subject": hex(&payer.subject),
            "incarnation": hex(&grant.incarnation.0), "expiry": grant.expires_at_unix_ms,
        });
        assert_eq!(
            context,
            serde_json::from_str::<Value>(vector["context"]).unwrap()
        );
        match &grant.details {
            GrantDetails::Egress {
                floor,
                name,
                protocol,
                virtual_port,
                alias_generation,
            } => {
                assert_eq!(
                    json!([
                        floor,
                        name,
                        *protocol as u64,
                        virtual_port,
                        alias_generation.map(|v| vec![v])
                    ]),
                    serde_json::from_str::<Value>(vector["details"]).unwrap()
                );
            }
            GrantDetails::Exit(subnet) => {
                let route = &subnet.routes[0];
                let selection = match &route.selection {
                    SubnetSelection::Default => json!([0, []]),
                    SubnetSelection::Explicit(values) => {
                        json!([1, values.iter().map(prefix).collect::<Vec<_>>()])
                    }
                };
                let route_json = json!({"resource":context["resource"], "real":prefix(&route.real), "mapped":prefix(&route.mapped),
                    "client":hex(&route.client), "provider":hex(&route.provider),
                    "exclusions":route.exclusions.iter().map(prefix).collect::<Vec<_>>(),
                    "bypasses":route.bypasses.iter().map(prefix).collect::<Vec<_>>(), "selection":selection});
                assert_eq!(
                    route_json,
                    serde_json::from_str::<Value>(vector["route"]).unwrap()
                );
                let output = &subnet.selected_routes().unwrap()[0];
                assert_eq!(
                    json!({"selected":output.selected.iter().map(prefix).collect::<Vec<_>>(),
                    "coverage":{"tcp":output.coverage.tcp,"udp":output.coverage.udp,"echo":output.coverage.echo}}),
                    serde_json::from_str::<Value>(vector["output"]).unwrap()
                );
            }
        }
        let bindings = PayerBindings::decode(&sample(if publication.family == 4 {
            "payer-exit"
        } else {
            "payer"
        }))
        .unwrap();
        bindings.validate_grants(&publication).unwrap();
        let binding = &bindings.bindings[0];
        assert_eq!(binding.resource, grant.resource);
        assert_eq!(binding.client, grant.client);
        assert_eq!(binding.incarnation, grant.incarnation);
        assert_eq!(binding.payers, grant.payers);
        assert_eq!(binding.discriminator, grant.details.discriminator());
    }
}

#[test]
fn grant_denial_vectors() {
    let initial = ResourceAuthority::decode(&sample("initial-authority")).unwrap();
    let withdrawn = ResourceAuthority::decode(&sample("selective-withdrawal")).unwrap();
    let regrant = ResourceAuthority::decode(&sample("fresh-regrant")).unwrap();
    withdrawn.validate_successor(&initial).unwrap();
    regrant.validate_successor(&withdrawn).unwrap();
    assert_eq!(withdrawn.active, initial.active[1..]);
    assert_eq!(regrant.active[1], initial.active[1]);
    assert_eq!(regrant.active[0].resource, initial.active[0].resource);
    assert_ne!(regrant.active[0].incarnation, initial.active[0].incarnation);
    assert!(matches!(
        ResourceAuthority::decode(&sample("retired-regrant")),
        Err(GrantError::RetiredIncarnation)
    ));
    let mut missing_history = withdrawn.clone();
    missing_history.retired.clear();
    assert!(matches!(
        missing_history.validate_successor(&initial),
        Err(GrantError::History)
    ));
    let mut forgotten = regrant.clone();
    forgotten.retired.clear();
    assert!(matches!(
        forgotten.validate_successor(&withdrawn),
        Err(GrantError::History)
    ));

    for name in ["egress", "exit"] {
        let before = GrantPublication::decode(&sample(name)).unwrap();
        let initial = ResourceAuthority::decode(&sample(if name == "exit" {
            "initial-exit-authority"
        } else {
            "initial-authority"
        }))
        .unwrap();
        let regrant = ResourceAuthority::decode(&sample(if name == "exit" {
            "fresh-exit-authority"
        } else {
            "fresh-regrant"
        }))
        .unwrap();
        initial.validate_grants(&before).unwrap();
        assert!(matches!(
            withdrawn.validate_grants(&before),
            Err(GrantError::Scope)
        ));
        let renewed = GrantPublication::decode(&sample(&format!("{name}-fresh-regrant"))).unwrap();
        regrant.validate_grants(&renewed).unwrap();
        let mut expected = before.clone();
        expected.revision = 3;
        expected.grants[0].incarnation.0 = regrant.active[0].incarnation;
        assert_eq!(renewed, expected);
        let mut empty = before.clone();
        empty.revision = 2;
        empty.grants.clear();
        renewed.validate_successor(&empty, &withdrawn).unwrap();
        let mut after = before.clone();
        after.revision += 1;
        after.validate_successor(&before, &unretired()).unwrap();
        assert!(matches!(
            after.validate_successor(&before, &withdrawn),
            Err(GrantError::RetiredIncarnation)
        ));
        let mut realm = after.grants[0].payers[0].realm.to_bytes();
        realm[0] ^= 1;
        after.grants[0].payers[0].realm = realm.into();
        assert!(matches!(
            after.validate_successor(&before, &unretired()),
            Err(GrantError::ReusedIncarnation)
        ));
        after.grants[0].incarnation.0[0] ^= 1;
        after.validate_successor(&before, &withdrawn).unwrap();
        after.grants[0].payers.clear();
        assert!(matches!(after.canonical(), Err(GrantError::MissingPayer)));
    }
}

#[test]
fn constructed_authority_refusals() {
    use nsshared_control::{account::MAX_BYTES, account::MAX_IDENTITIES};
    let mut publication = GrantPublication::decode(&sample("egress")).unwrap();
    let duplicate = publication.grants[0].payers[0].clone();
    publication.grants[0].payers.push(duplicate);
    assert!(matches!(
        publication.canonical(),
        Err(GrantError::AmbiguousPayer)
    ));
    let mut publication = GrantPublication::decode(&sample("egress")).unwrap();
    publication.grants = vec![publication.grants[0].clone(); MAX_IDENTITIES + 1];
    assert!(matches!(publication.canonical(), Err(GrantError::Bounds)));
    let mut bindings = PayerBindings::decode(&sample("payer")).unwrap();
    bindings.bindings[0].payers.clear();
    assert!(matches!(
        bindings.canonical(),
        Err(GrantError::MissingPayer)
    ));
    let mut authority = NodeL3Authority::decode(&sample("node-authority")).unwrap();
    authority.bindings.clear();
    assert!(matches!(
        authority.canonical(),
        Err(L3AuthorityError::Binding)
    ));
    let mut authority = ResourceAuthority::decode(&sample("initial-authority")).unwrap();
    authority.active.reverse();
    assert!(matches!(authority.canonical(), Err(GrantError::Ordering)));
    let oversized = vec![0; MAX_BYTES + 1];
    assert!(GrantPublication::decode(&oversized).is_err());
    assert!(PayerBindings::decode(&oversized).is_err());
    assert!(NodeL3Authority::decode(&oversized).is_err());
    assert!(ResourceAuthority::decode(&oversized).is_err());
}

#[test]
fn node_l3_network_relay_identity_is_signed_into_the_exact_binding() {
    let mut authority = NodeL3Authority::decode(&sample("node-authority")).unwrap();
    let derived = nsshared_identity::keys::IdentitySecret::from_seed([99; 32]).public();
    authority.bindings[0].relay_identity = Some(derived);
    let encoded = authority.canonical().unwrap();
    assert_eq!(NodeL3Authority::decode(&encoded).unwrap(), authority);
    authority.bindings[1].relay_identity = Some(derived);
    assert!(matches!(
        authority.canonical(),
        Err(L3AuthorityError::Binding)
    ));
}

#[test]
fn node_l3_exact_authority_boundaries() {
    let full = NodeL3Authority::decode(&sample("two-namespaces")).unwrap();
    let after = NodeL3Authority::decode(&sample("selective-namespace-withdrawal")).unwrap();
    assert_eq!(after.bindings, full.bindings);
    assert_eq!(after.policy.scopes, full.policy.scopes[1..]);
    assert_eq!(after.policy.rules, full.policy.rules[1..]);
    assert!(after.policy.revision > full.policy.revision);
    for (i, rule) in full.policy.rules.iter().enumerate() {
        assert_eq!(
            rule.protocol,
            if i == 0 {
                L3Protocol::Tcp
            } else {
                L3Protocol::Udp
            }
        );
        assert_eq!(rule.first_port, if i == 0 { 443 } else { 53 });
        assert_eq!(rule.first_port, rule.last_port);
        assert!(
            allows(
                &full,
                rule.namespace,
                rule.source,
                rule.destination,
                rule.protocol,
                rule.first_port
            )
            .unwrap()
        );
        assert_eq!(
            allows(
                &after,
                rule.namespace,
                rule.source,
                rule.destination,
                rule.protocol,
                rule.first_port
            )
            .unwrap(),
            i == 1
        );
        assert!(
            !allows(
                &full,
                rule.namespace,
                rule.destination,
                rule.source,
                rule.protocol,
                rule.first_port
            )
            .unwrap()
        );
        assert!(
            !allows(
                &full,
                rule.namespace,
                rule.source,
                rule.destination,
                rule.protocol,
                rule.first_port + 1
            )
            .unwrap()
        );
        assert!(
            !allows(
                &full,
                [0; 16],
                rule.source,
                rule.destination,
                rule.protocol,
                rule.first_port
            )
            .unwrap()
        );
        let without_policy = NodeL3Authority::decode(&sample("missing-policy-denies")).unwrap();
        assert!(
            !allows(
                &without_policy,
                rule.namespace,
                rule.source,
                rule.destination,
                rule.protocol,
                rule.first_port
            )
            .unwrap()
        );
        let mut wrong_membership = full.clone();
        wrong_membership.policy.scopes[i].identities.clear();
        assert!(wrong_membership.canonical().is_err());
        let mut keys: Vec<_> = full
            .bindings
            .iter()
            .map(|b| (b.identity, b.wg_key))
            .collect();
        keys.sort_by_key(|entry| entry.1);
        assert_eq!(keys[0], (rule.source, [41; 32]));
        assert_eq!(keys[1], (rule.destination, [42; 32]));
    }
}

#[test]
fn protocol_grant_renewal() {
    let initial = GrantPublication::decode(&sample("protocol-initial")).unwrap();
    let renewed = GrantPublication::decode(&sample("protocol-renewed")).unwrap();
    assert_eq!(initial.grants.len(), 2);
    renewed.validate_successor(&initial, &unretired()).unwrap();
    for (before, after) in initial.grants.iter().zip(&renewed.grants) {
        assert_eq!(before.incarnation, after.incarnation);
        assert_eq!(before.payers, after.payers);
        assert_eq!(before.details, after.details);
        assert_eq!(after.expires_at_unix_ms, 20000);
    }
    for name in ["earlier-deadline", "changed-payer", "changed-details"] {
        let changed = GrantPublication::decode(&sample(&format!("protocol-{name}"))).unwrap();
        assert!(matches!(
            changed.validate_successor(&initial, &unretired()),
            Err(GrantError::ReusedIncarnation)
        ));
    }
    let payers = PayerBindings::decode(&sample("protocol-payers")).unwrap();
    payers.validate_grants(&initial).unwrap();
    payers.validate_grants(&renewed).unwrap();
    for index in 0..2 {
        let mut wrong = payers.clone();
        wrong.bindings[index].incarnation.0[0] ^= 1;
        assert!(matches!(
            wrong.validate_grants(&initial),
            Err(GrantError::Scope)
        ));
        let mut wrong = payers.clone();
        wrong.bindings[index].payers[0].subject[0] ^= 1;
        assert!(matches!(
            wrong.validate_grants(&initial),
            Err(GrantError::Scope)
        ));
    }
    let mut wrong_protocol = payers.clone();
    wrong_protocol.bindings.truncate(1);
    let mut udp_only = initial.clone();
    udp_only.grants.remove(0);
    wrong_protocol.bindings[0].incarnation = udp_only.grants[0].incarnation;
    assert!(matches!(
        wrong_protocol.validate_grants(&udp_only),
        Err(GrantError::Scope)
    ));
    let authority = ResourceAuthority::decode(&sample("protocol-authority")).unwrap();
    authority.validate_grants(&initial).unwrap();
    authority.validate_grants(&renewed).unwrap();
    let withdrawn = GrantPublication::decode(&sample("protocol-withdrawn")).unwrap();
    let withdrawn_authority =
        ResourceAuthority::decode(&sample("protocol-withdrawn-authority")).unwrap();
    withdrawn_authority.validate_successor(&authority).unwrap();
    withdrawn_authority.validate_grants(&withdrawn).unwrap();
    withdrawn
        .validate_successor(&renewed, &withdrawn_authority)
        .unwrap();
    let retired = GrantPublication::decode(&sample("protocol-retired-regrant")).unwrap();
    assert!(matches!(
        retired.validate_successor(&withdrawn, &withdrawn_authority),
        Err(GrantError::RetiredIncarnation)
    ));
    let regrant = GrantPublication::decode(&sample("protocol-regrant")).unwrap();
    let regrant_authority =
        ResourceAuthority::decode(&sample("protocol-regrant-authority")).unwrap();
    regrant_authority
        .validate_successor(&withdrawn_authority)
        .unwrap();
    regrant_authority.validate_grants(&regrant).unwrap();
    let regrant_payers = PayerBindings::decode(&sample("protocol-regrant-payers")).unwrap();
    regrant_payers.validate_grants(&regrant).unwrap();
    assert!(matches!(
        payers.validate_grants(&regrant),
        Err(GrantError::Scope)
    ));
    regrant
        .validate_successor(&withdrawn, &withdrawn_authority)
        .unwrap();
    assert_eq!(regrant.grants[1], renewed.grants[1]);
    let exit = GrantPublication::decode(&sample("exit")).unwrap();
    let exit_renewed = GrantPublication::decode(&sample("protocol-exit-renewed")).unwrap();
    exit_renewed
        .validate_successor(&exit, &unretired())
        .unwrap();
    assert_eq!(exit.grants[0].details, exit_renewed.grants[0].details);
}

#[test]
fn protocol_identity_and_token_ownership_refusals() {
    let initial = GrantPublication::decode(&sample("protocol-initial")).unwrap();
    let authority = ResourceAuthority::decode(&sample("protocol-authority")).unwrap();
    let payers = PayerBindings::decode(&sample("protocol-payers")).unwrap();
    let mut duplicate = initial.clone();
    duplicate.grants[1] = duplicate.grants[0].clone();
    assert!(matches!(duplicate.canonical(), Err(GrantError::Ordering)));
    let mut reversed = initial.clone();
    reversed.grants.reverse();
    assert!(matches!(reversed.canonical(), Err(GrantError::Ordering)));
    let mut reused = initial.clone();
    reused.grants[1].incarnation = reused.grants[0].incarnation;
    assert!(matches!(
        reused.canonical(),
        Err(GrantError::ReusedIncarnation)
    ));
    let mut reused = authority.clone();
    reused.active[1].incarnation = reused.active[0].incarnation;
    assert!(matches!(
        reused.canonical(),
        Err(GrantError::ReusedIncarnation)
    ));
    let mut reused = payers.clone();
    reused.bindings[1].incarnation = reused.bindings[0].incarnation;
    assert!(matches!(
        reused.canonical(),
        Err(GrantError::ReusedIncarnation)
    ));
    let mut reversed = payers.clone();
    reversed.bindings.reverse();
    assert!(matches!(reversed.canonical(), Err(GrantError::Ordering)));
    let mut duplicate = payers.clone();
    duplicate.bindings[1] = duplicate.bindings[0].clone();
    assert!(matches!(duplicate.canonical(), Err(GrantError::Ordering)));
    let mut duplicate = authority.clone();
    duplicate.active[1] = duplicate.active[0].clone();
    assert!(matches!(duplicate.canonical(), Err(GrantError::Ordering)));
    let mut wrong_claim = authority.clone();
    wrong_claim.active.truncate(1);
    wrong_claim.active[0].incarnation = initial.grants[1].incarnation.0;
    let mut udp_only = initial.clone();
    udp_only.grants.remove(0);
    assert!(matches!(
        wrong_claim.validate_grants(&udp_only),
        Err(GrantError::Scope)
    ));
    let mut moved = authority.clone();
    moved.revision += 1;
    moved.active.truncate(1);
    moved.active[0].discriminator = GrantDiscriminator::Exit;
    assert!(matches!(
        moved.validate_successor(&authority),
        Err(GrantError::ReusedIncarnation)
    ));
    let mut moved = initial.clone();
    moved.revision += 1;
    moved.grants.remove(0);
    moved.grants[0].incarnation = initial.grants[0].incarnation;
    assert!(matches!(
        moved.validate_successor(&initial, &unretired()),
        Err(GrantError::ReusedIncarnation)
    ));
    let mut exact = initial.clone();
    exact.revision += 1;
    exact.validate_successor(&initial, &unretired()).unwrap();
    assert!(matches!(
        initial.validate_successor(&initial, &unretired()),
        Err(GrantError::Scope)
    ));
    let exit = GrantPublication::decode(&sample("exit")).unwrap();
    let mut changed = GrantPublication::decode(&sample("protocol-exit-renewed")).unwrap();
    if let GrantDetails::Exit(subnet) = &mut changed.grants[0].details {
        subnet.revision += 1;
    }
    assert!(matches!(
        changed.validate_successor(&exit, &unretired()),
        Err(GrantError::ReusedIncarnation)
    ));
}

#[test]
fn exit_deadline_and_payer_renewal_boundaries() {
    let before = GrantPublication::decode(&sample("exit")).unwrap();
    let renewed = GrantPublication::decode(&sample("protocol-exit-renewed")).unwrap();
    let mut earlier = renewed.clone();
    earlier.grants[0].expires_at_unix_ms = before.grants[0].expires_at_unix_ms - 1;
    assert!(matches!(
        earlier.validate_successor(&before, &unretired()),
        Err(GrantError::ReusedIncarnation)
    ));
    let mut changed = renewed.clone();
    changed.grants[0].payers[0].subject[0] ^= 1;
    assert!(matches!(
        changed.validate_successor(&before, &unretired()),
        Err(GrantError::ReusedIncarnation)
    ));
    let mut unchanged = before.clone();
    unchanged.revision += 1;
    unchanged.validate_successor(&before, &unretired()).unwrap();
    let retired = ResourceAuthority::decode(&sample("selective-withdrawal")).unwrap();
    assert!(matches!(
        renewed.validate_successor(&before, &retired),
        Err(GrantError::RetiredIncarnation)
    ));
}

#[test]
fn ordinary_node_echo_exact_authority_boundaries() {
    use crate::profile::node_l3_protocol_bytes;
    use nsshared_control::account::node::NodeL3;
    use nsshared_identity::keys::IdentitySecret;

    let full = NodeL3Authority::decode(&sample("two-namespaces")).unwrap();
    for protocol in [1, 58] {
        let mut echo = full.clone();
        echo.policy =
            NodeL3::decode(&node_l3_protocol_bytes(&full.policy, protocol, 0, 0)).unwrap();
        let bytes = echo.canonical().unwrap();
        let echo = NodeL3Authority::decode(&bytes).unwrap();
        assert_eq!(echo.canonical().unwrap(), bytes);
        assert_eq!(echo.bindings, full.bindings);
        assert_eq!(echo.policy.issuer, full.policy.issuer);
        assert_eq!(echo.policy.recipient, full.policy.recipient);
        assert_eq!(echo.policy.scopes, full.policy.scopes);
        let rule = &echo.policy.rules[0];
        assert!(
            allows(
                &echo,
                rule.namespace,
                rule.source,
                rule.destination,
                rule.protocol,
                0
            )
            .unwrap()
        );
        assert!(
            !allows(
                &echo,
                rule.namespace,
                rule.destination,
                rule.source,
                rule.protocol,
                0
            )
            .unwrap()
        );
        assert!(
            !allows(
                &echo,
                [0; 16],
                rule.source,
                rule.destination,
                rule.protocol,
                0
            )
            .unwrap()
        );
        assert!(
            !allows(
                &echo,
                rule.namespace,
                rule.source,
                rule.destination,
                rule.protocol,
                1
            )
            .unwrap()
        );
        let other_family = if protocol == 1 {
            L3Protocol::EchoV6
        } else {
            L3Protocol::EchoV4
        };
        assert!(
            !allows(
                &echo,
                rule.namespace,
                rule.source,
                rule.destination,
                other_family,
                0
            )
            .unwrap()
        );
        let stranger = IdentitySecret::from_seed([91; 32]).public();
        assert_ne!(stranger, rule.source);
        assert_ne!(stranger, rule.destination);
        assert!(
            !allows(
                &echo,
                rule.namespace,
                stranger,
                rule.destination,
                rule.protocol,
                0
            )
            .unwrap()
        );
        assert!(
            !allows(
                &echo,
                rule.namespace,
                rule.source,
                stranger,
                rule.protocol,
                0
            )
            .unwrap()
        );
        let mut withdrawn = echo.clone();
        withdrawn.policy.rules.clear();
        assert!(
            !allows(
                &withdrawn,
                rule.namespace,
                rule.source,
                rule.destination,
                rule.protocol,
                0
            )
            .unwrap()
        );
        let mut invalid = echo.clone();
        invalid.policy.rules[0].source = stranger;
        assert!(invalid.canonical().is_err());
        let mut invalid = echo.clone();
        invalid.policy.scopes.clear();
        assert!(invalid.canonical().is_err());
        let mut invalid = echo.clone();
        invalid.bindings.remove(0);
        assert!(matches!(
            invalid.canonical(),
            Err(L3AuthorityError::Binding)
        ));
        let mut invalid = echo.clone();
        invalid.bindings[0].wg_key = [0; 32];
        assert!(matches!(
            invalid.canonical(),
            Err(L3AuthorityError::Binding)
        ));
        let mut invalid = echo.clone();
        invalid.bindings[1].wg_key = invalid.bindings[0].wg_key;
        assert!(matches!(
            invalid.canonical(),
            Err(L3AuthorityError::Binding)
        ));
    }
}

#[test]
fn ordinary_node_echo_does_not_expand_service_or_realm_protocols() {
    use nsshared_codec::cbor::CborWriter;
    use nsshared_control::{account::AccountError, account::realm::SubjectPolicy};

    let publication = GrantPublication::decode(&sample("egress")).unwrap();
    let GrantDetails::Egress {
        floor,
        name,
        protocol,
        virtual_port,
        alias_generation,
    } = &publication.grants[0].details
    else {
        panic!("Egress fixture required");
    };
    let details = |protocol| {
        let mut out = CborWriter::default();
        out.array(6)
            .uint(0)
            .text(floor)
            .text(name)
            .uint(protocol)
            .uint(u64::from(*virtual_port));
        if let Some(generation) = alias_generation {
            out.array(1).uint(*generation);
        } else {
            out.null();
        }
        out.into_bytes()
    };
    let original = publication.canonical().unwrap();
    let before = details(*protocol as u64);
    let offsets: Vec<_> = original
        .windows(before.len())
        .enumerate()
        .filter_map(|(index, bytes)| (bytes == before).then_some(index))
        .collect();
    assert_eq!(offsets.len(), 1);
    for protocol in [1, 58] {
        let mut wire = original.clone();
        wire.splice(offsets[0]..offsets[0] + before.len(), details(protocol));
        assert!(matches!(
            GrantPublication::decode(&wire),
            Err(GrantError::Field)
        ));
    }
    for protocol in [6, 17, 1, 58] {
        let mut out = CborWriter::default();
        out.array(4)
            .uint(1)
            .bytes(&[1; 16])
            .array(1)
            .array(3)
            .array(1)
            .null()
            .array(1)
            .text("*:443")
            .uint(protocol)
            .array(0);
        let wire = out.into_bytes();
        let result = SubjectPolicy::decode(&wire);
        if matches!(protocol, 6 | 17) {
            assert_eq!(result.unwrap().canonical().unwrap(), wire);
        } else {
            assert!(matches!(result, Err(AccountError::Field)));
        }
    }
}

#[test]
fn floor_successor_vectors() {
    let mut count = 0;
    for vector in vectors().iter().filter(|v| v.contains_key("previous")) {
        let next = authority(vector["name"]);
        let previous = authority(vector["previous"]);
        let result = next.validate_successor(&previous);
        let outcome = result.map_or_else(refusal, |()| "accept");
        assert_eq!(outcome, vector["successor"], "{}", vector["name"]);
        count += 1;
    }
    assert_eq!(count, 34);
}

#[test]
fn floor_schema_and_layout() {
    let legacy = unretired();
    assert_eq!(legacy.schema_version, 1);
    assert_eq!(legacy.floor, [0; 16]);
    let floored = authority("floor-authority");
    assert_eq!(floored.schema_version, 2);
    assert_eq!(floored.floor[..15], [31; 15]);
    assert_eq!(floored.floor[15], 32);
    assert_eq!(floored.active, legacy.active);
    let zero = authority("floor-zero");
    assert_eq!(zero.schema_version, 2);
    assert_eq!(zero.floor, [0; 16]);
    assert_eq!(zero.canonical().unwrap(), sample("floor-zero"));

    let mut implied = legacy.clone();
    implied.revision = 2;
    implied.floor = floored.floor;
    assert_eq!(implied.canonical().unwrap(), sample("floor-authority"));
    let mut requested = legacy.clone();
    requested.revision = 2;
    requested.schema_version = 2;
    assert_eq!(requested.canonical().unwrap(), sample("floor-zero"));
    for schema in [0, 3] {
        let mut unknown = legacy.clone();
        unknown.schema_version = schema;
        assert!(matches!(unknown.canonical(), Err(GrantError::Field)));
    }

    let mut covered = authority("floor-withdrawal");
    covered.retired.push(RetiredGrant {
        resource: legacy.active[0].resource,
        incarnation: covered.floor,
    });
    assert!(matches!(covered.canonical(), Err(GrantError::Ordering)));
    let mut zero_token = legacy.clone();
    zero_token.retired.push(RetiredGrant {
        resource: legacy.active[0].resource,
        incarnation: [0; 16],
    });
    zero_token.canonical().unwrap();
}

#[test]
fn floor_retirement_predicate() {
    let legacy = unretired();
    let kept = authority("floor-authority");
    let withdrawn = authority("floor-withdrawal");
    let explicit = authority("floor-explicit-retired");
    let claim = &legacy.active[0];
    let other = &legacy.active[1];
    // A kept active claim below the floor is not retired.
    assert!(!kept.is_retired(&claim.resource, &claim.incarnation));
    // A removed claim below the floor is retired by the floor.
    assert!(withdrawn.is_retired(&claim.resource, &claim.incarnation));
    assert!(!withdrawn.is_retired(&other.resource, &other.incarnation));
    // Never-active tokens at or below the floor are retired; above it they are not.
    assert!(withdrawn.is_retired(&claim.resource, &withdrawn.floor));
    assert!(withdrawn.is_retired(&claim.resource, &[0; 16]));
    let fresh = [32; 16];
    assert!(!withdrawn.is_retired(&claim.resource, &fresh));
    assert!(explicit.is_retired(&claim.resource, &fresh));
    assert!(!explicit.is_retired(&other.resource, &fresh));
    // A zero floor covers no token.
    assert!(!legacy.is_retired(&claim.resource, &[0; 16]));
    let selective = authority("selective-withdrawal");
    assert!(selective.is_retired(&claim.resource, &claim.incarnation));
    assert!(!selective.is_retired(&other.resource, &other.incarnation));
}

#[test]
fn floor_successor_constructed_refusals() {
    let legacy = unretired();
    let kept = authority("floor-authority");
    let withdrawn = authority("floor-withdrawal");
    // Floor regression is refused even with an otherwise valid successor.
    let mut lower = withdrawn.clone();
    lower.revision += 1;
    lower.floor[15] -= 1;
    assert!(matches!(
        lower.validate_successor(&withdrawn),
        Err(GrantError::History)
    ));
    // An equal floor and unchanged claims are accepted.
    let mut same = withdrawn.clone();
    same.revision += 1;
    same.validate_successor(&withdrawn).unwrap();
    // Schema 2 cannot return to schema 1, even with a zero floor.
    let mut downgrade = kept.clone();
    downgrade.revision += 1;
    downgrade.floor = [0; 16];
    downgrade.schema_version = 1;
    let zero = authority("floor-zero");
    assert!(matches!(
        downgrade.validate_successor(&zero),
        Err(GrantError::History)
    ));
    // A changed claim under a kept token still refuses.
    let mut moved = kept.clone();
    moved.revision += 1;
    moved.active.truncate(1);
    moved.active[0].discriminator = GrantDiscriminator::Exit;
    assert!(matches!(
        moved.validate_successor(&kept),
        Err(GrantError::ReusedIncarnation)
    ));
    // A schema 1 removal without retirement still refuses under schema 2 with a zero floor.
    let mut dropped = zero.clone();
    dropped.revision += 1;
    dropped.active.remove(0);
    assert!(matches!(
        dropped.validate_successor(&legacy),
        Err(GrantError::History)
    ));
}

#[test]
fn floor_grant_renewal() {
    let before = GrantPublication::decode(&sample("egress")).unwrap();
    let mut after = before.clone();
    after.revision += 1;
    // Active below the floor: renewal is accepted.
    let kept = authority("floor-authority");
    kept.validate_grants(&before).unwrap();
    after.validate_successor(&before, &kept).unwrap();
    // Removed and covered by the floor: renewal and regrant are refused.
    let withdrawn = authority("floor-withdrawal");
    assert!(matches!(
        after.validate_successor(&before, &withdrawn),
        Err(GrantError::RetiredIncarnation)
    ));
    let empty = GrantPublication::decode(&sample("egress-empty")).unwrap();
    let mut regrant = before.clone();
    regrant.revision = 3;
    assert!(matches!(
        regrant.validate_successor(&empty, &withdrawn),
        Err(GrantError::RetiredIncarnation)
    ));
    // A fresh token above the floor is accepted.
    let fresh = GrantPublication::decode(&sample("egress-fresh-regrant")).unwrap();
    fresh.validate_successor(&empty, &withdrawn).unwrap();
    authority("floor-regrant").validate_grants(&fresh).unwrap();
    // The supplied authority must match the publication's issuer and recipient.
    let mut foreign = kept.clone();
    foreign.recipient = before.grants[0].client;
    assert!(matches!(
        after.validate_successor(&before, &foreign),
        Err(GrantError::Scope)
    ));
    // The supplied authority must itself be canonical.
    let mut invalid = withdrawn.clone();
    invalid.retired.push(RetiredGrant {
        resource: before.grants[0].resource,
        incarnation: [0; 16],
    });
    assert!(matches!(
        after.validate_successor(&before, &invalid),
        Err(GrantError::Ordering)
    ));
}

#[test]
fn floor_collapses_schema_1_history_at_the_bound() {
    use nsshared_control::account::MAX_IDENTITIES;
    let history = authority("n1-history");
    assert_eq!(history.schema_version, 1);
    assert_eq!(history.retired.len(), MAX_IDENTITIES);
    let collapse = authority("n1-collapse");
    assert!(collapse.retired.is_empty());
    assert_eq!(collapse.active, history.active);
    assert!(sample("n1-collapse").len() * 100 < sample("n1-history").len());
    for old in &history.retired {
        assert!(collapse.is_retired(&old.resource, &old.incarnation));
    }
    // The old live claim is below the floor and stays valid.
    let live = &history.active[0];
    assert!(live.incarnation <= collapse.floor);
    assert!(!collapse.is_retired(&live.resource, &live.incarnation));
    let partial = authority("n1-partial");
    assert_eq!(partial.retired.len(), MAX_IDENTITIES / 2);
    assert!(
        partial
            .retired
            .iter()
            .all(|r| r.incarnation > partial.floor)
    );
    assert!(matches!(
        ResourceAuthority::decode(&sample("n1-history-over-limit")),
        Err(GrantError::Encoding(_))
    ));
}

#[test]
fn floor_grant_renewal_precedence() {
    let before = GrantPublication::decode(&sample("egress")).unwrap();
    let withdrawn = authority("floor-withdrawal");
    // A retired token refuses before a changed grant under the same token.
    let mut changed = before.clone();
    changed.revision += 1;
    changed.grants[0].expires_at_unix_ms -= 1;
    assert!(matches!(
        changed.validate_successor(&before, &unretired()),
        Err(GrantError::ReusedIncarnation)
    ));
    assert!(matches!(
        changed.validate_successor(&before, &withdrawn),
        Err(GrantError::RetiredIncarnation)
    ));
    // Scope refuses before any retirement.
    let mut stale = changed.clone();
    stale.revision = before.revision;
    assert!(matches!(
        stale.validate_successor(&before, &withdrawn),
        Err(GrantError::Scope)
    ));
    // A non-canonical authority refuses before scope.
    let mut invalid = withdrawn.clone();
    invalid.retired.push(RetiredGrant {
        resource: before.grants[0].resource,
        incarnation: [0; 16],
    });
    assert!(matches!(
        stale.validate_successor(&before, &invalid),
        Err(GrantError::Ordering)
    ));
}
