use nsshared_control::account::{AccountError, control::*};

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn minimal() -> ComponentReport {
    ComponentReport {
        git_sha: SHA.into(),
        sent_at_ms: 1_700_000_000_000,
        version: None,
        capability_version: None,
        features: None,
        started_at_ms: None,
        advertised_name: None,
        enabled: None,
        region_member_id: None,
        tls_not_after_s: None,
        admission_mode: None,
        deployment_mode: None,
    }
}

fn full() -> ComponentReport {
    ComponentReport {
        version: Some("0.4.0-rc.7-g0123456".into()),
        capability_version: Some(5),
        features: Some(vec!["relay.component_report.v2".into()]),
        started_at_ms: Some(1_699_999_000_000),
        advertised_name: Some("relay-1.example.net:443".into()),
        enabled: Some(RelayCapability::ALL.to_vec()),
        region_member_id: Some(2),
        tls_not_after_s: Some(1_710_000_000),
        admission_mode: Some(RelayAdmissionMode::Participant),
        deployment_mode: Some(RelayDeploymentMode::Production),
        ..minimal()
    }
}

fn decode(text: &str) -> Result<ComponentReport, AccountError> {
    ComponentReport::from_json(text.as_bytes())
}

#[test]
fn component_report_round_trips_exact_json() {
    let report = full();
    let json = report.to_json().unwrap();
    assert_eq!(
        std::str::from_utf8(&json).unwrap(),
        concat!(
            r#"{"git_sha":"0123456789abcdef0123456789abcdef01234567","sent_at_ms":1700000000000,"#,
            r#""version":"0.4.0-rc.7-g0123456","capability_version":5,"#,
            r#""features":["relay.component_report.v2"],"started_at_ms":1699999000000,"#,
            r#""advertised_name":"relay-1.example.net:443","#,
            r#""enabled":["udp","wss","mailbox","registry"],"#,
            r#""region_member_id":2,"tls_not_after_s":1710000000,"#,
            r#""admission_mode":"participant","deployment_mode":"production"}"#
        )
    );
    assert_eq!(ComponentReport::from_json(&json).unwrap(), report);
    let minimal_json = minimal().to_json().unwrap();
    assert_eq!(
        std::str::from_utf8(&minimal_json).unwrap(),
        r#"{"git_sha":"0123456789abcdef0123456789abcdef01234567","sent_at_ms":1700000000000}"#
    );
    assert_eq!(
        ComponentReport::from_json(&minimal_json).unwrap(),
        minimal()
    );
}

#[test]
fn component_report_accepts_reports_without_new_fields_and_nulls() {
    let old = decode(&format!(
        r#"{{"version":"v1","git_sha":"{SHA}","sent_at_ms":1,"capability_version":3,"features":["relay.a.v1"]}}"#
    ))
    .unwrap();
    assert_eq!(old.capability_version, Some(3));
    assert_eq!(old.started_at_ms, None);
    let nulls = decode(&format!(
        r#"{{"git_sha":"{SHA}","sent_at_ms":1,"version":null,"enabled":null,"region_member_id":null,"admission_mode":null}}"#
    ))
    .unwrap();
    assert_eq!(
        nulls,
        ComponentReport {
            sent_at_ms: 1,
            ..minimal()
        }
    );
}

#[test]
fn component_report_refuses_bad_shapes() {
    for text in [
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":1,"uptime":1}}"#),
        format!(r#"{{"git_sha":"{SHA}"}}"#),
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":-1}}"#),
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":1,"sent_at_ms":2}}"#),
        format!(r#"["{SHA}",1]"#),
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":1,"enabled":["quic"]}}"#),
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":1,"enabled":["UDP"]}}"#),
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":1,"region_member_id":256}}"#),
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":1,"admission_mode":"closed"}}"#),
        format!(r#"{{"git_sha":"{SHA}","sent_at_ms":1,"deployment_mode":"staging"}}"#),
        "null".into(),
    ] {
        assert!(
            matches!(decode(&text), Err(AccountError::Json(_))),
            "{text}"
        );
    }
}

#[test]
fn component_report_refuses_values_outside_bounds() {
    let invalid = [
        ComponentReport {
            git_sha: SHA.to_uppercase(),
            ..full()
        },
        ComponentReport {
            git_sha: SHA[..39].into(),
            ..full()
        },
        ComponentReport {
            version: Some(String::new()),
            ..full()
        },
        ComponentReport {
            version: Some("a b".into()),
            ..full()
        },
        ComponentReport {
            version: Some("v".repeat(MAX_COMPONENT_VERSION_BYTES + 1)),
            ..full()
        },
        ComponentReport {
            capability_version: None,
            ..full()
        },
        ComponentReport {
            features: None,
            ..full()
        },
        ComponentReport {
            capability_version: Some(0),
            ..full()
        },
        ComponentReport {
            features: Some(vec!["b.b.v1".into(), "a.a.v1".into()]),
            ..full()
        },
        ComponentReport {
            advertised_name: Some("relay-1.example.net".into()),
            ..full()
        },
        ComponentReport {
            advertised_name: Some("Relay.example.net:443".into()),
            ..full()
        },
        ComponentReport {
            enabled: Some(vec![]),
            ..full()
        },
        ComponentReport {
            enabled: Some(vec![RelayCapability::Mailbox, RelayCapability::Udp]),
            ..full()
        },
        ComponentReport {
            enabled: Some(vec![RelayCapability::Wss, RelayCapability::Wss]),
            ..full()
        },
    ];
    for report in invalid {
        assert!(report.validate().is_err(), "{report:?}");
        assert!(report.to_json().is_err(), "{report:?}");
        let json = serde_json::to_vec(&report).unwrap();
        assert!(
            !matches!(
                ComponentReport::from_json(&json),
                Ok(_) | Err(AccountError::Json(_))
            ),
            "{report:?}"
        );
    }
    let mut longest = String::from("v");
    longest.push_str(&"\"".repeat(MAX_COMPONENT_VERSION_BYTES - 1));
    assert!(
        ComponentReport {
            version: Some(longest),
            ..full()
        }
        .validate()
        .is_ok()
    );
    assert!(
        ComponentReport {
            enabled: Some(vec![RelayCapability::Wss, RelayCapability::Registry]),
            ..full()
        }
        .validate()
        .is_ok()
    );
    assert!(minimal().validate().is_ok());
}

/// Every field at its bound: the longest canonical encoding a valid report can have.
fn longest() -> ComponentReport {
    let features = (0..MAX_BUILD_FEATURES)
        .map(|index| {
            let token = format!("a{index:02}.");
            let name = "n".repeat(MAX_FEATURE_TOKEN_BYTES - token.len() - ".v9".len());
            format!("{token}{name}.v9")
        })
        .collect::<Vec<_>>();
    let label = "a".repeat(63);
    let host = format!("{label}.{label}.{label}.{}", "a".repeat(57));
    ComponentReport {
        git_sha: SHA.into(),
        sent_at_ms: u64::MAX,
        version: Some("\"".repeat(MAX_COMPONENT_VERSION_BYTES)),
        capability_version: Some(u32::MAX),
        features: Some(features),
        started_at_ms: Some(u64::MAX),
        advertised_name: Some(format!("{host}:65535")),
        enabled: Some(RelayCapability::ALL.to_vec()),
        region_member_id: Some(u8::MAX),
        tls_not_after_s: Some(u64::MAX),
        admission_mode: Some(RelayAdmissionMode::Participant),
        deployment_mode: Some(RelayDeploymentMode::Qualification),
    }
}

#[test]
fn component_report_size_limit_is_derived_from_the_field_bounds() {
    let report = longest();
    report.validate().unwrap();
    assert_eq!(report.advertised_name.as_ref().unwrap().len(), 255);
    let json = report.to_json().unwrap();
    assert_eq!(json.len(), MAX_COMPONENT_REPORT_JSON_BYTES);
    assert_eq!(ComponentReport::from_json(&json).unwrap(), report);
    assert_eq!(MAX_COMPONENT_REPORT_BYTES, 4096);
    let mut padded = json;
    padded.resize(MAX_COMPONENT_REPORT_BYTES, b' ');
    assert!(ComponentReport::from_json(&padded).is_ok());
    padded.push(b' ');
    assert!(matches!(
        ComponentReport::from_json(&padded),
        Err(AccountError::Bounds)
    ));
}
