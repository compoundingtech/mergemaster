use mergemaster_executor::discovery_policy::{
    Calendar, MAX_HOLD_SECONDS, MAX_LANES, MAX_POLICY_BYTES, parse,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

// The Graph-shaped BASE document from README: gate-only fields are intentional.
fn lanes() -> Value {
    json!({
        "version": 1,
        "pull_request": {
            "same_repository": true,
            "authors": {"mode": "none"},
            "base_relation": "ancestor"
        },
        "protected_paths": [".mergemaster/", ".github/workflows/", ".github/actions/"],
        "bootstrap_paths": ["genie"],
        "lanes": {
            "graph-full-check": {
                "argv": ["tools/graph", "check", "--full"],
                "definition_paths": ["tools", "lib", "package.json", "tsconfig.json", "vitest.config.ts"],
                "trust_levels": ["agent"],
                "mode": "required_evidence",
                "events": ["pull_request"],
                "environment": {
                    "manifest": ".mergemaster/environment.json",
                    "paths": ["package.json", "tools", "lib"]
                },
                "protected_edits": "reject",
                "remediation_argv": ["mergemaster", "evidence", "wrap", "--check", "graph-full-check"]
            }
        }
    })
}

fn executor() -> Value {
    json!({
        "version": 1,
        "launcher_identity": "isolated-v1",
        "lanes": {"graph-full-check": {"max_hold_seconds": 3600}}
    })
}

fn allowed() -> Vec<String> {
    vec!["isolated-v1".into()]
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn refuses(lanes: &Value, executor: &Value) {
    assert!(parse(&bytes(lanes), &bytes(executor), &allowed()).is_err());
}

fn calendar() -> Calendar {
    Calendar {
        name: "weekly".into(),
        weekday: 0,
        hour: 0,
        minute: 0,
        timezone: "UTC".into(),
    }
}

#[test]
fn accepts_real_base_shape_and_only_explicit_opt_ins() {
    let mut base = lanes();
    base["lanes"]["not-enrolled"] = json!({"argv": ["true"], "events": ["push"]});
    base["path_selection"] = json!({"version": 1});
    let parsed = parse(&bytes(&base), &bytes(&executor()), &allowed()).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].name, "graph-full-check");
    assert_eq!(parsed[0].events, ["pull_request"]);
    assert_eq!(parsed[0].launcher_identity, "isolated-v1");
    assert_eq!(parsed[0].schedule, None);
    let mut empty = executor();
    empty["lanes"] = json!({});
    assert!(
        parse(&bytes(&base), &bytes(&empty), &allowed())
            .unwrap()
            .is_empty()
    );
}

#[test]
fn digests_bind_exact_raw_documents_not_json_normalization() {
    let base = bytes(&lanes());
    let registry = bytes(&executor());
    let first = parse(&base, &registry, &allowed()).unwrap().remove(0);
    assert_eq!(
        first.policy_digest,
        format!("sha256:{:x}", Sha256::digest(&base))
    );
    assert_eq!(
        first.input_digest,
        format!("sha256:{:x}", Sha256::digest(&registry))
    );
    let spaced_base = serde_json::to_vec_pretty(&lanes()).unwrap();
    let spaced_registry = serde_json::to_vec_pretty(&executor()).unwrap();
    let second = parse(&spaced_base, &spaced_registry, &allowed())
        .unwrap()
        .remove(0);
    assert_ne!(first.policy_digest, second.policy_digest);
    assert_ne!(first.input_digest, second.input_digest);
    assert_eq!(first.events, second.events);
}

#[test]
fn registry_cannot_override_gate_events_argv_or_other_fields() {
    for (field, value) in [
        ("events", json!(["push"])),
        ("argv", json!(["evil"])),
        ("unknown", json!(true)),
    ] {
        let mut registry = executor();
        registry["lanes"]["graph-full-check"][field] = value;
        refuses(&lanes(), &registry);
    }
    let mut registry = executor();
    registry["events"] = json!(["pull_request"]);
    refuses(&lanes(), &registry);
    registry = executor();
    registry["lanes"]["absent"] = json!({"max_hold_seconds": 1});
    refuses(&lanes(), &registry);
}

#[test]
fn launcher_requires_exact_operator_approval() {
    assert!(parse(&bytes(&lanes()), &bytes(&executor()), &[]).is_err());
    assert!(
        parse(
            &bytes(&lanes()),
            &bytes(&executor()),
            &["isolated-v2".into()]
        )
        .is_err()
    );
    for identity in ["", "isolated-v1 ", "isolated-v1\n", "é"] {
        let mut registry = executor();
        registry["launcher_identity"] = json!(identity);
        // Even an approved malformed identity is invalid.
        assert!(parse(&bytes(&lanes()), &bytes(&registry), &[identity.into()]).is_err());
        assert!(parse(&bytes(&lanes()), &bytes(&registry), &allowed()).is_err());
    }
    let identity = "x".repeat(257);
    let mut registry = executor();
    registry["launcher_identity"] = json!(identity);
    assert!(parse(&bytes(&lanes()), &bytes(&registry), &[identity]).is_err());
}

#[test]
fn validates_events_and_argv_in_every_declared_lane() {
    for events in [
        json!([]),
        json!(["merge_group"]),
        json!(["pull_request", "pull_request"]),
        json!([7]),
        json!("push"),
        Value::Null,
    ] {
        let mut base = lanes();
        base["lanes"]["graph-full-check"]["events"] = events;
        refuses(&base, &executor());
    }
    for argv in [
        json!([]),
        json!([""]),
        json!(["true", 7]),
        json!("true"),
        json!(["true\u{0}"]),
        Value::Null,
    ] {
        let mut base = lanes();
        base["lanes"]["graph-full-check"]["argv"] = argv;
        refuses(&base, &executor());
    }
    let mut base = lanes();
    base["lanes"]["not-enrolled"] = json!({"argv": ["true"], "events": ["unknown"]});
    refuses(&base, &executor());
    base["lanes"]["not-enrolled"] = json!({"events": ["push"]});
    refuses(&base, &executor());
    base["lanes"]["not-enrolled"] = json!({"argv": ["true"]});
    refuses(&base, &executor());
}

#[test]
fn bounded_budgets_versions_and_documents_fail_closed() {
    for budget in [
        json!(0),
        json!(MAX_HOLD_SECONDS + 1),
        json!(-1),
        json!(1.5),
        json!("1"),
        Value::Null,
    ] {
        let mut registry = executor();
        registry["lanes"]["graph-full-check"]["max_hold_seconds"] = budget;
        refuses(&lanes(), &registry);
    }
    for budget in [1, MAX_HOLD_SECONDS] {
        let mut registry = executor();
        registry["lanes"]["graph-full-check"]["max_hold_seconds"] = json!(budget);
        assert!(parse(&bytes(&lanes()), &bytes(&registry), &allowed()).is_ok());
    }
    for version in [json!(0), json!(2), json!("1"), json!(true), Value::Null] {
        let mut base = lanes();
        base["version"] = version.clone();
        refuses(&base, &executor());
        let mut registry = executor();
        registry["version"] = version;
        refuses(&lanes(), &registry);
    }
    let oversized = vec![b' '; MAX_POLICY_BYTES + 1];
    assert!(parse(&oversized, &bytes(&executor()), &allowed()).is_err());
    assert!(parse(&bytes(&lanes()), &oversized, &allowed()).is_err());
    for malformed in [b"".as_slice(), b"{", b"[]", b"null", b"{}", b"{} {}"] {
        assert!(parse(malformed, &bytes(&executor()), &allowed()).is_err());
        assert!(parse(&bytes(&lanes()), malformed, &allowed()).is_err());
    }
}

#[test]
fn lane_identifier_count_and_argv_bounds() {
    let mut base = lanes();
    let mut registry = executor();
    base["lanes"] = json!({});
    registry["lanes"] = json!({});
    for index in 0..MAX_LANES {
        let name = format!("lane-{index}");
        base["lanes"][&name] = json!({"argv": ["true"], "events": ["push"]});
        registry["lanes"][&name] = json!({"max_hold_seconds": 1});
    }
    assert_eq!(
        parse(&bytes(&base), &bytes(&registry), &allowed())
            .unwrap()
            .len(),
        MAX_LANES
    );
    base["lanes"]["one-too-many"] = json!({"argv": ["true"], "events": ["push"]});
    refuses(&base, &registry);
    for name in [
        String::new(),
        "../escape".into(),
        "-leading".into(),
        "x".repeat(129),
        "é".into(),
    ] {
        let mut base = lanes();
        base["lanes"][&name] = json!({"argv": ["true"], "events": ["push"]});
        refuses(&base, &executor());
    }
    for argv in [
        vec!["x".repeat(4097)],
        vec!["true".into(); 129],
        vec!["x".repeat(4096); 17],
    ] {
        let mut base = lanes();
        base["lanes"]["graph-full-check"]["argv"] = json!(argv);
        refuses(&base, &executor());
    }
}

#[test]
fn duplicate_declarations_and_fields_are_refused() {
    let duplicate_lanes = br#"{"version":1,"lanes":{"check":{"events":["push"],"argv":["true"]},"check":{"events":["push"],"argv":["false"]}}}"#;
    assert!(parse(duplicate_lanes, &bytes(&executor()), &allowed()).is_err());
    let duplicate_profiles = br#"{"version":1,"launcher_identity":"isolated-v1","lanes":{"graph-full-check":{"max_hold_seconds":1},"graph-full-check":{"max_hold_seconds":2}}}"#;
    assert!(parse(&bytes(&lanes()), duplicate_profiles, &allowed()).is_err());
    let duplicate_event_field = br#"{"version":1,"lanes":{"graph-full-check":{"events":["push"],"events":["pull_request"],"argv":["true"]}}}"#;
    assert!(parse(duplicate_event_field, &bytes(&executor()), &allowed()).is_err());
}

fn calendar_value() -> Value {
    json!({"name":"weekly", "weekday":0, "hour":0, "minute":0, "timezone":"UTC"})
}

#[test]
fn schedule_event_and_calendar_must_agree() {
    let mut base = lanes();
    let mut registry = executor();
    registry["lanes"]["graph-full-check"]["schedule"] = calendar_value();
    refuses(&base, &registry);
    base["lanes"]["graph-full-check"]["events"] = json!(["pull_request", "push", "schedule"]);
    refuses(&base, &executor());
    let parsed = parse(&bytes(&base), &bytes(&registry), &allowed()).unwrap();
    assert_eq!(parsed[0].events, ["pull_request", "push", "schedule"]);
    assert_eq!(parsed[0].schedule, Some(calendar()));
    registry["lanes"]["graph-full-check"]["schedule"] = Value::Null;
    refuses(&base, &registry);
    refuses(&lanes(), &registry);
}

#[test]
fn calendar_fields_are_strict_and_utc_only() {
    let mut base = lanes();
    base["lanes"]["graph-full-check"]["events"] = json!(["schedule"]);
    for (field, value) in [
        ("name", json!("")),
        ("name", json!("../weekly")),
        ("weekday", json!(7)),
        ("weekday", json!(-1)),
        ("hour", json!(24)),
        ("minute", json!(60)),
        ("timezone", json!("Europe/Berlin")),
        ("timezone", json!("utc")),
        ("timezone", json!("Etc/UTC")),
        ("unknown", json!(true)),
    ] {
        let mut schedule = calendar_value();
        schedule[field] = value;
        let mut registry = executor();
        registry["lanes"]["graph-full-check"]["schedule"] = schedule;
        refuses(&base, &registry);
    }
    for field in ["name", "weekday", "hour", "minute", "timezone"] {
        let mut schedule = calendar_value();
        schedule.as_object_mut().unwrap().remove(field);
        let mut registry = executor();
        registry["lanes"]["graph-full-check"]["schedule"] = schedule;
        refuses(&base, &registry);
    }
}

#[test]
fn utc_epoch_week_boundary_and_backlog_coalescing() {
    let weekly = calendar();
    // Epoch Thursday belongs to the Monday that preceded it.
    assert_eq!(
        weekly.latest_occurrence(0).unwrap().unix_seconds_utc,
        -259_200
    );
    let monday = 345_600;
    for (now, expected) in [
        (monday - 1, monday - 604_800),
        (monday, monday),
        (monday + 1, monday),
        (monday + 604_799, monday),
        (monday + 604_800, monday + 604_800),
        (monday + 1000 * 604_800 + 1, monday + 1000 * 604_800),
        (-259_201, -864_000),
    ] {
        let occurrence = weekly.latest_occurrence(now).unwrap();
        assert_eq!(occurrence.name, "weekly");
        assert_eq!(occurrence.unix_seconds_utc, expected);
    }
}

#[test]
fn every_weekday_and_minute_resolve_in_utc_without_dst() {
    for weekday in 0..=6 {
        let mut weekly = calendar();
        weekly.weekday = weekday;
        weekly.hour = 23;
        weekly.minute = 59;
        let due = 345_600 + i64::from(weekday) * 86_400 + 23 * 3600 + 59 * 60;
        assert_eq!(weekly.latest_occurrence(due).unwrap().unix_seconds_utc, due);
        assert_eq!(
            weekly.latest_occurrence(due - 1).unwrap().unix_seconds_utc,
            due - 604_800
        );
    }
    // Dates on either side of a DST transition still differ by exactly one UTC week.
    let before = calendar().latest_occurrence(1_741_478_400).unwrap();
    let after = calendar()
        .latest_occurrence(1_741_478_400 + 604_800)
        .unwrap();
    assert_eq!(after.unix_seconds_utc - before.unix_seconds_utc, 604_800);
}

#[test]
fn calendar_public_values_and_extreme_timestamps_remain_checked() {
    let mut weekly = calendar();
    weekly.hour = 24;
    assert!(weekly.latest_occurrence(0).is_err());
    weekly = calendar();
    assert!(weekly.latest_occurrence(i64::MIN).is_err());
    let latest = weekly.latest_occurrence(i64::MAX).unwrap().unix_seconds_utc;
    assert_eq!(latest.rem_euclid(604_800), 345_600);
    assert!(i64::MAX - latest < 604_800);
}

#[test]
fn errors_do_not_echo_untrusted_document_contents() {
    let mut registry = executor();
    registry["launcher_identity"] = json!("secret-sentinel");
    let error = parse(&bytes(&lanes()), &bytes(&registry), &allowed()).unwrap_err();
    assert!(!error.to_string().contains("secret-sentinel"));
    assert!(!format!("{error:?}").contains("secret-sentinel"));
}
