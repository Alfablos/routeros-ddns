//! Declaration parsing, field-level merging, overlap conflicts, provider
//! capabilities, request budgets, read failures, and read-only reports.

use std::collections::BTreeMap;
use std::time::Duration;

use routeros_ddns::db::{self, DatabaseOptions};
use routeros_ddns::ddns::state::{Declaration, RecordKey, Source};
use routeros_ddns::ddns::{CycleOptions, FieldValue, OverlapPolicy, RecordAction};
use routeros_ddns::provider::{
  self, Change, NewRecord, Provider as ProviderTrait, ProviderError, ReadResult, RecordChange,
  RecordId, SettingChange, SettingKind, SettingSpec, SettingValue,
};

use crate::fixture::{
  ADDRESS, Decl, DnsRecord, Fixture, HOME, NO_DECLS, OLD_ADDRESS, OTHER, Provider, Settings,
  applying, assert_action, assert_blocked, assert_contains_all, assert_user_error, desired,
  expect_validation, fallback, has_warning, ip, key, observed, result, user_errors,
};

#[tokio::test]
async fn merges_each_explicit_field_and_persists_its_source() {
  let fixture = Fixture::new().await;
  fixture.set_annotations([Decl::annotation(HOME).proxied(true)]);
  let cli = Decl::cli(HOME).ttl(60).comment("home").build();
  let env = Decl::env(HOME)
    .ttl(300)
    .proxied(false)
    .comment("environment")
    .build();
  let mut controller = fixture.start(fallback(), [cli.clone(), env.clone()]).await;
  let (report, state) = fixture.cycle(&mut controller).await;

  let record = desired(&state, HOME);
  assert_action(&report, HOME, RecordAction::Create);
  assert!(!report.warnings().is_empty());
  assert_eq!(
    (
      record.ttl(),
      record.proxied(),
      record.comment(),
      record.no_delete()
    ),
    (Some(60), Some(true), Some("home"), true)
  );
  assert_eq!(
    record.sources(),
    &BTreeMap::from([
      ("interface".into(), Source::Annotation),
      ("address".into(), Source::Annotation),
      ("ttl".into(), Source::CLI),
      ("proxied".into(), Source::Annotation),
      ("comment".into(), Source::CLI),
    ])
  );
  assert!(state.declarations().contains(&cli) && state.declarations().contains(&env));
  assert_eq!(state.declarations().len(), 3);
  assert_eq!(result(&report, HOME).declarations().len(), 3);
}

#[tokio::test]
async fn explicit_false_and_empty_override_lower_values_until_fields_disappear() {
  let fixture = Fixture::new().await;
  fixture.set_annotations([Decl::annotation(HOME)
    .proxied(false)
    .comment("")
    .no_delete(false)]);
  fixture.set_records([DnsRecord::new(HOME, ADDRESS)
    .ttl(300)
    .proxied(true)
    .comment("lower")]);
  let mut controller = fixture
    .start(
      fallback(),
      [Decl::env(HOME)
        .proxied(true)
        .comment("lower")
        .no_delete(true)],
    )
    .await;

  let (report, state) = fixture.cycle(&mut controller).await;
  let record = desired(&state, HOME);
  assert_eq!(
    (record.proxied(), record.comment(), record.no_delete()),
    (Some(false), Some(""), false)
  );
  assert_eq!(record.sources().get("no_delete"), Some(&Source::Annotation));
  assert_action(&report, HOME, RecordAction::Update);
  let changes = result(&report, HOME).differences();
  assert_eq!(changes.len(), 2);
  assert!(changes.iter().any(|c| c.field() == "proxied"
    && *c.observed() == FieldValue::Boolean(true)
    && *c.requested() == FieldValue::Boolean(false)));
  assert!(changes.iter().any(|c| c.field() == "comment"
    && *c.observed() == FieldValue::Text("lower".into())
    && *c.requested() == FieldValue::Removed));

  // Dropping explicit fields from the annotation lets Env take over.
  fixture.set_annotations([Decl::annotation(HOME)]);
  let (report, state) = fixture.cycle(&mut controller).await;
  let record = desired(&state, HOME);
  assert_eq!(
    (record.proxied(), record.comment(), record.no_delete()),
    (Some(true), Some("lower"), true)
  );
  for field in ["proxied", "comment", "no_delete"] {
    assert_eq!(record.sources().get(field), Some(&Source::Env));
  }
  assert_action(&report, HOME, RecordAction::Unchanged);
}

#[tokio::test]
async fn repeated_interface_domains_keep_independent_omitted_and_matching_settings() {
  let fixture = Fixture::new().await;
  fixture.set_records([
    DnsRecord::new(HOME, ADDRESS)
      .ttl(900)
      .proxied(true)
      .comment("manual"),
    DnsRecord::new(OTHER, ADDRESS)
      .ttl(60)
      .proxied(false)
      .comment(""),
  ]);
  let mut controller = fixture
    .start_preview([
      Decl::cli(HOME),
      Decl::cli(OTHER)
        .ttl(60)
        .proxied(false)
        .comment("")
        .no_delete(false),
    ])
    .await;
  let (report, state) = fixture.cycle(&mut controller).await;
  for name in [HOME, OTHER] {
    assert_action(&report, name, RecordAction::Unchanged);
    assert!(result(&report, name).differences().is_empty());
    assert_eq!(desired(&state, name).address(), Some(ip(ADDRESS)));
  }
  let omitted = desired(&state, HOME);
  assert_eq!(
    (
      omitted.ttl(),
      omitted.proxied(),
      omitted.comment(),
      omitted.no_delete()
    ),
    (None, None, None, true)
  );
  let explicit = desired(&state, OTHER);
  assert_eq!(
    (
      explicit.ttl(),
      explicit.proxied(),
      explicit.comment(),
      explicit.no_delete()
    ),
    (Some(60), Some(false), Some(""), false)
  );
  let obs = &observed(&state, HOME)[0];
  assert_eq!(
    (obs.ttl(), obs.proxied(), obs.comment()),
    (Some(900), Some(true), Some("manual"))
  );
}

#[tokio::test]
async fn creates_use_provider_defaults_without_turning_them_into_desired_fields() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_preview([Decl::cli(HOME)]).await;
  for _ in 0..2 {
    let (report, state) = fixture.cycle(&mut controller).await;
    let record = result(&report, HOME);
    assert_eq!(record.action(), RecordAction::Create);
    let defaults = record.create_defaults().unwrap();
    assert_eq!(defaults.ttl(), Some(1));
    assert_eq!(
      defaults.settings(),
      &BTreeMap::from([("proxied".into(), SettingValue::Bool(false))])
    );
    let text = report.render(None, true);
    assert_contains_all(
      &text,
      &[
        "Proposed change (unapplied)",
        ADDRESS,
        "ttl: 1 (provider default)",
        "proxied: false (provider default)",
      ],
    );
    assert!(!text.contains("comment: "), "{text}");
    assert_eq!(
      record.change(),
      Some(&Change::Create(NewRecord {
        key: key(HOME),
        address: ip(ADDRESS),
        ttl: Some(1),
        settings: BTreeMap::from([("proxied".into(), SettingValue::Bool(false))]),
      }))
    );
    let d = desired(&state, HOME);
    assert_eq!((d.ttl(), d.proxied(), d.comment()), (None, None, None));
    assert!(record.observed().error().is_none() && record.observed().value().unwrap().is_empty());
  }
}

#[tokio::test]
async fn updates_report_each_requested_difference_and_remain_unapplied() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS)
    .ttl(300)
    .proxied(true)
    .comment("office")]);
  let mut controller = fixture
    .start_preview([Decl::cli(HOME)
      .ttl(60)
      .proxied(false)
      .comment("home")
      .no_delete(false)])
    .await;
  let (first, first_state) = fixture.cycle(&mut controller).await;
  let changes: BTreeMap<_, _> = result(&first, HOME)
    .differences()
    .iter()
    .map(|c| (c.field(), (c.observed().clone(), c.requested().clone())))
    .collect();
  assert_eq!(
    changes,
    BTreeMap::from([
      (
        "address",
        (
          FieldValue::Text(OLD_ADDRESS.into()),
          FieldValue::Text(ADDRESS.into())
        )
      ),
      ("ttl", (FieldValue::Number(300), FieldValue::Number(60))),
      (
        "proxied",
        (FieldValue::Boolean(true), FieldValue::Boolean(false))
      ),
      (
        "comment",
        (
          FieldValue::Text("office".into()),
          FieldValue::Text("home".into())
        )
      ),
    ])
  );
  assert_action(&first, HOME, RecordAction::Update);

  let (second, second_state) = fixture.cycle(&mut controller).await;
  assert_eq!((&first, &first_state), (&second, &second_state));
  assert_eq!(observed(&second_state, HOME)[0].address(), ip(OLD_ADDRESS));
  assert_eq!(desired(&second_state, HOME).address(), Some(ip(ADDRESS)));
}

#[tokio::test]
async fn manual_provider_drift_is_detected_without_router_changes() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(HOME, ADDRESS).ttl(60)]);
  let mut controller = fixture.start_preview([Decl::cli(HOME).ttl(60)]).await;
  let (before, state) = fixture.cycle(&mut controller).await;
  assert_action(&before, HOME, RecordAction::Unchanged);
  let before_desired = desired(&state, HOME).clone();

  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS).ttl(300)]);
  let (after, state) = fixture.cycle(&mut controller).await;
  assert_action(&after, HOME, RecordAction::Update);
  assert_eq!(desired(&state, HOME), &before_desired);
  assert_eq!(result(&after, HOME).differences().len(), 2);
  let obs = &observed(&state, HOME)[0];
  assert_eq!((obs.address(), obs.ttl()), (ip(OLD_ADDRESS), Some(300)));
}

#[tokio::test]
async fn identical_overlap_is_rejected_unless_the_policy_merges_by_priority() {
  for options in [CycleOptions::default(), fallback()] {
    let fixture = Fixture::new().await;
    fixture.set_annotations([Decl::annotation(HOME)]);
    let mut controller = fixture
      .start(options, [Decl::cli(HOME), Decl::cli(OTHER)])
      .await;
    let (report, state) = fixture.cycle(&mut controller).await;
    assert_action(&report, OTHER, RecordAction::Create);
    if options.overlap == OverlapPolicy::Reject {
      assert_blocked(&report, HOME, "Configuration error");
      assert_user_error(&report, &[HOME, "CLI", "Annotation"]);
    } else {
      assert_action(&report, HOME, RecordAction::Create);
      assert!(!report.warnings().is_empty() && report.errors().is_empty());
    }
    assert_eq!(state.declarations().len(), 3);
  }
}

#[tokio::test]
async fn normalized_duplicate_source_keys_and_competing_interfaces_are_errors() {
  for (mut inputs, expected) in [
    (
      vec![Decl::cli("HOME.EXAMPLE.COM."), Decl::cli(HOME)],
      ["Duplicate declaration", "CLI"],
    ),
    (
      vec![Decl::cli(HOME), Decl::env(HOME).iface("backup")],
      ["wan", "backup"],
    ),
  ] {
    let fixture = Fixture::new().await;
    inputs.push(Decl::cli(OTHER));
    let mut controller = fixture.start(fallback(), inputs).await;
    let (report, _) = fixture.cycle(&mut controller).await;
    assert_action(&report, HOME, RecordAction::Blocked);
    assert_action(&report, OTHER, RecordAction::Create);
    assert_user_error(&report, &[HOME, expected[0], expected[1]]);
    assert!(!has_warning(&report, "merging explicitly supplied fields"));
    assert!(
      report
        .render(None, true)
        .contains("not applied while blocked")
    );
  }
}

#[tokio::test]
async fn unsupported_explicit_false_and_empty_are_rejected_but_policy_is_not_a_capability() {
  let fixture = Fixture::with_provider(Provider::new().with_fields(&["ttl"])).await;
  for (field, decl) in [
    ("proxied", Decl::cli(HOME).proxied(false)),
    ("comment", Decl::cli(HOME).comment("")),
  ] {
    let mut controller = fixture.start_preview([decl]).await;
    let (report, _) = fixture.cycle(&mut controller).await;
    assert_action(&report, HOME, RecordAction::Blocked);
    assert_user_error(&report, &[field, "controlled-provider"]);
  }

  let mut controller = fixture
    .start_preview([Decl::cli(HOME).no_delete(false)])
    .await;
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_action(&report, HOME, RecordAction::Create);
  assert!(report.errors().is_empty());
  assert!(!desired(&state, HOME).no_delete());
  assert!(result(&report, HOME).differences().is_empty());
}

#[tokio::test]
async fn unavailable_and_missing_addresses_recover_without_stopping_strict_mode_peers() {
  let fixture = Fixture::new().await;
  fixture.set_router(&[("wan", ADDRESS), ("backup", ADDRESS)], &[]);
  fixture.set_records([
    DnsRecord::new(HOME, ADDRESS),
    DnsRecord::new(OTHER, ADDRESS),
  ]);
  let mut controller = fixture
    .start_preview([Decl::cli(HOME), Decl::cli(OTHER).iface("backup")])
    .await;
  let (initial, _) = fixture.cycle(&mut controller).await;
  assert_action(&initial, HOME, RecordAction::Unchanged);

  // Disabled interface blocks HOME while OTHER stays unchanged.
  fixture.set_router(&[("backup", ADDRESS)], &[("wan", "interface disabled")]);
  let (disabled, state) = fixture.cycle(&mut controller).await;
  assert_blocked(&disabled, HOME, "disabled");
  assert_eq!(desired(&state, HOME).address(), None);
  assert!(desired(&state, HOME).blocked().is_some());
  assert_action(&disabled, OTHER, RecordAction::Unchanged);
  assert_eq!(state.declarations().len(), 2);
  let out = disabled.render(Some(&initial), false);
  assert_contains_all(&out, &[HOME, "interface disabled"]);
  assert!(!out.contains(OTHER));
  let (rep1, _) = fixture.cycle(&mut controller).await;
  assert_eq!(rep1, disabled);
  assert!(rep1.render(Some(&disabled), false).is_empty());

  // Switching to missing interface changes the block reason and emits a diff.
  fixture.set_router(&[("backup", ADDRESS)], &[]);
  let (missing, state) = fixture.cycle(&mut controller).await;
  assert_action(&missing, HOME, RecordAction::Blocked);
  assert_eq!(desired(&state, HOME).address(), None);
  assert_action(&missing, OTHER, RecordAction::Unchanged);
  let reason = result(&missing, HOME).reason().unwrap();
  assert_ne!(Some(reason), result(&disabled, HOME).reason());
  let out = missing.render(Some(&rep1), false);
  assert_contains_all(&out, &[HOME, reason]);
  assert!(!out.contains("interface disabled") && !out.contains(OTHER));
  let (rep2, _) = fixture.cycle(&mut controller).await;
  assert_eq!(rep2, missing);
  assert!(rep2.render(Some(&missing), false).is_empty());

  // Recovering with a new address unblocks HOME and proposes an update.
  fixture.set_router(&[("wan", OLD_ADDRESS), ("backup", ADDRESS)], &[]);
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert_action(&recovered, HOME, RecordAction::Update);
  assert_eq!(desired(&state, HOME).address(), Some(ip(OLD_ADDRESS)));
  assert!(desired(&state, HOME).blocked().is_none());
  assert_action(&recovered, OTHER, RecordAction::Unchanged);
  let out = recovered.render(Some(&rep2), false);
  assert_contains_all(
    &out,
    &[HOME, &RecordAction::Update.to_string(), OLD_ADDRESS],
  );
  assert!(!out.contains(reason) && !out.contains(OTHER));
  let (rep3, _) = fixture.cycle(&mut controller).await;
  assert_eq!(rep3, recovered);
  assert!(rep3.render(Some(&recovered), false).is_empty());
}

#[tokio::test]
async fn router_failures_preserve_stale_observations_but_never_reuse_old_targets() {
  let fixture = Fixture::new().await;
  fixture.fail_addresses("router offline");
  let mut controller = fixture.start_preview([Decl::cli(HOME)]).await;
  let (initial, state) = fixture.cycle(&mut controller).await;
  assert_action(&initial, HOME, RecordAction::Blocked);
  assert!(state.router().value().is_none() && state.router().error().is_some());
  assert_eq!(desired(&state, HOME).address(), None);

  fixture.set_address(ADDRESS);
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert_action(&recovered, HOME, RecordAction::Create);
  assert!(state.router().error().is_none());
  let successful = state.router().value().unwrap().clone();

  fixture.fail_addresses("router offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_action(&failed, HOME, RecordAction::Blocked);
  assert_eq!(state.router().value(), Some(&successful));
  assert!(state.router().error().is_some());
  assert_eq!(desired(&state, HOME).address(), None);

  fixture.set_router(&[], &[]);
  let (absent, state) = fixture.cycle(&mut controller).await;
  assert_action(&absent, HOME, RecordAction::Blocked);
  assert!(state.router().error().is_none());
  assert!(state.router().value().unwrap().addresses().is_empty());
  assert_eq!(state.declarations(), &[Decl::cli(HOME).build()]);
}

#[tokio::test]
async fn provider_failures_are_not_absence_and_keep_the_last_successful_observation() {
  let fixture = Fixture::new().await;
  fixture.fail_provider("provider offline");
  let mut controller = fixture.start_preview([Decl::cli(HOME)]).await;
  let (initial, _) = fixture.cycle(&mut controller).await;
  assert_action(&initial, HOME, RecordAction::Blocked);
  let obs = result(&initial, HOME).observed();
  assert!(obs.value().is_none() && obs.error().is_some());

  fixture.set_records([DnsRecord::new(HOME, ADDRESS)
    .ttl(300)
    .proxied(true)
    .comment("manual")]);
  let (recovered, _) = fixture.cycle(&mut controller).await;
  assert_action(&recovered, HOME, RecordAction::Unchanged);
  let successful = result(&recovered, HOME).observed().value().unwrap().clone();

  fixture.fail_provider("provider offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_action(&failed, HOME, RecordAction::Blocked);
  assert_eq!(result(&failed, HOME).observed().value(), Some(&successful));
  assert!(result(&failed, HOME).observed().error().is_some());
  assert_eq!(desired(&state, HOME).address(), Some(ip(ADDRESS)));

  fixture.clear_records();
  let (absent, state) = fixture.cycle(&mut controller).await;
  assert_action(&absent, HOME, RecordAction::Create);
  let obs = state.provider().get(&key(HOME)).unwrap();
  assert!(obs.value().unwrap().is_empty() && obs.error().is_none());
}

#[tokio::test]
async fn annotation_failures_do_not_establish_or_erase_a_successful_baseline() {
  let fixture = Fixture::new().await;
  fixture.fail_annotations("annotations offline");
  let mut controller = fixture.start_preview([Decl::cli(OTHER)]).await;
  let (initial, state) = fixture.cycle(&mut controller).await;
  assert!(!initial.warnings().is_empty());
  assert_eq!(state.declarations(), &[Decl::cli(OTHER).build()]);
  assert_action(&initial, OTHER, RecordAction::Create);

  fixture.set_annotations([Decl::annotation(HOME)]);
  let (baseline, _) = fixture.cycle(&mut controller).await;
  assert_action(&baseline, HOME, RecordAction::Create);

  fixture.fail_annotations("annotations offline again");
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_action(&failed, HOME, RecordAction::Blocked);
  assert!(
    state
      .declarations()
      .contains(&Decl::annotation(HOME).build())
  );
  assert!(!state.unmanaged().contains(&key(HOME)));
  assert_action(&failed, OTHER, RecordAction::Create);

  fixture.clear_annotations();
  let (removed, state) = fixture.cycle(&mut controller).await;
  assert_action(&removed, HOME, RecordAction::LeftUnmanaged);
  assert_eq!(state.declarations(), &[Decl::cli(OTHER).build()]);
  assert!(state.unmanaged().contains(&key(HOME)));
  assert_action(&removed, OTHER, RecordAction::Create);
}

#[tokio::test]
async fn invalid_declarations_block_only_their_records_and_invalid_reads_keep_the_accepted_state() {
  let fixture = Fixture::new().await;
  fixture.set_annotations([Decl::annotation(HOME)]);
  let mut controller = fixture.start_preview(NO_DECLS).await;
  let (_, accepted) = fixture.cycle(&mut controller).await;

  // Duplicate in annotations blocks only HOME; OTHER proceeds.
  fixture.set_annotations([
    Decl::annotation(OTHER),
    Decl::annotation(HOME),
    Decl::annotation("HOME.EXAMPLE.COM."),
  ]);
  let (report, _) = fixture.cycle(&mut controller).await;
  assert!(user_errors(&report).contains(HOME));
  assert_action(&report, HOME, RecordAction::Blocked);
  assert_action(&report, OTHER, RecordAction::Create);

  // Unreadable annotation keeps the last accepted annotations as stale.
  fixture.invalid_annotations("unknown annotation option");
  let (report, _) = fixture.cycle(&mut controller).await;
  assert!(user_errors(&report).contains("unknown annotation option"));
  assert_blocked(&report, OTHER, "stale after a failed read");

  // Invalid address read rejects the whole cycle without altering saved state.
  fixture.set_annotations([Decl::annotation(OTHER)]);
  fixture.invalid_addresses("multiple IPv4 addresses for wan");
  let saved = fixture.load_state().await;
  let err = expect_validation(controller.sync().await);
  assert!(err.contains("multiple IPv4 addresses"), "{err}");
  assert_eq!(fixture.load_state().await, saved);
  assert_ne!(saved, accepted);

  fixture.set_address(ADDRESS);
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert!(recovered.errors().is_empty());
  assert_eq!(state.declarations(), &[Decl::annotation(OTHER).build()]);
  assert_action(&recovered, OTHER, RecordAction::Create);
  assert_action(&recovered, HOME, RecordAction::LeftUnmanaged);
}

#[tokio::test]
async fn reports_show_startup_changes_and_debug_without_claiming_proposals_were_applied() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS)]);
  let mut controller = fixture
    .start_preview([Decl::cli(HOME), Decl::cli(OTHER)])
    .await;
  let (first, _) = fixture.cycle(&mut controller).await;
  let startup = first.render(None, false);
  assert_contains_all(&startup, &[HOME, OTHER, OLD_ADDRESS, ADDRESS, "unapplied"]);
  assert!(startup.to_lowercase().contains("read-only"), "{startup}");
  assert_action(&first, HOME, RecordAction::Update);
  assert_action(&first, OTHER, RecordAction::Create);

  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert!(repeated.render(Some(&first), false).is_empty());
  assert_contains_all(
    &repeated.render(Some(&first), true),
    &[
      HOME,
      OTHER,
      OLD_ADDRESS,
      ADDRESS,
      "unapplied",
      &RecordAction::Update.to_string(),
      &RecordAction::Create.to_string(),
    ],
  );

  fixture.set_records([DnsRecord::new(HOME, ADDRESS)]);
  let (changed, _) = fixture.cycle(&mut controller).await;
  assert_action(&changed, HOME, RecordAction::Unchanged);
  assert_action(&changed, OTHER, RecordAction::Create);
  let out = changed.render(Some(&repeated), false);
  assert!(out.contains(HOME) && !out.contains(OTHER));
}

#[tokio::test]
async fn reordered_declarations_and_provider_records_keep_reports_equal_and_quiet() {
  let fixture = Fixture::new().await;
  let annotations = vec![
    Decl::annotation(HOME)
      .ttl(120)
      .comment("annotation")
      .build(),
    Decl::annotation(OTHER).comment("other").build(),
  ];
  let records = vec![
    DnsRecord::new(HOME, ADDRESS).ttl(120).comment("annotation"),
    DnsRecord::new(HOME, OLD_ADDRESS)
      .ttl(120)
      .comment("annotation"),
    DnsRecord::new(OTHER, ADDRESS).comment("other"),
  ];
  let inputs = vec![
    Decl::cli(HOME).ttl(60).build(),
    Decl::env(HOME).proxied(false).build(),
    Decl::cli(OTHER).build(),
  ];
  fixture.set_annotations(annotations.clone());
  fixture.set_records(records.clone());
  let mut controller = fixture.start(fallback(), inputs.clone()).await;
  let (first, first_state) = fixture.cycle(&mut controller).await;
  assert_blocked(&first, HOME, "ambiguous");
  assert_eq!(result(&first, HOME).observed().value().unwrap().len(), 2);
  assert_action(&first, OTHER, RecordAction::Unchanged);
  assert!(!first.warnings().is_empty());

  fixture.set_annotations(annotations.into_iter().rev());
  fixture.set_records(records.into_iter().rev());
  let (reordered, state) = fixture.cycle(&mut controller).await;
  assert_eq!(reordered, first);
  assert_eq!(state.declarations(), first_state.declarations());
  assert!(reordered.render(Some(&first), false).is_empty());

  let mut controller = fixture.start(fallback(), inputs.into_iter().rev()).await;
  let (restarted, state) = fixture.cycle(&mut controller).await;
  assert_eq!(restarted, first);
  assert_eq!(state.declarations(), first_state.declarations());
  assert!(restarted.render(Some(&reordered), false).is_empty());
}

#[tokio::test]
async fn silent_reports_do_not_stop_polling_or_saving_router_observations() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_preview([Decl::cli(HOME)]).await;
  let (first, _) = fixture.cycle(&mut controller).await;
  assert_action(&first, HOME, RecordAction::Create);

  // Unrelated interface updates stored router snapshot without emitting a diff.
  fixture.set_router(&[("wan", ADDRESS), ("lan", "192.0.2.99")], &[]);
  let quiet = controller.poll(false).await.unwrap();
  assert!(quiet.render(Some(&first), false).is_empty());
  let saved = fixture.load_state().await;
  assert_eq!(
    saved.router().value().unwrap().addresses().get("lan"),
    Some(&ip("192.0.2.99"))
  );
  assert_eq!(desired(&saved, HOME).address(), Some(ip(ADDRESS)));

  // Scheduled provider refresh still detects manual drift.
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS)]);
  let (drift, saved) = fixture.cycle(&mut controller).await;
  assert_action(&drift, HOME, RecordAction::Update);
  assert!(drift.render(Some(&quiet), false).contains(OLD_ADDRESS));
  assert_eq!(observed(&saved, HOME)[0].address(), ip(OLD_ADDRESS));

  // Router address changes take effect even without a provider refresh.
  fixture.set_address(OLD_ADDRESS);
  let changed = controller.poll(false).await.unwrap();
  assert_action(&changed, HOME, RecordAction::Unchanged);
  assert!(changed.render(Some(&drift), false).contains(HOME));
  let saved = fixture.load_state().await;
  assert_eq!(desired(&saved, HOME).address(), Some(ip(OLD_ADDRESS)));
  assert!(
    !saved
      .router()
      .value()
      .unwrap()
      .addresses()
      .contains_key("lan")
  );
}

#[tokio::test]
async fn warnings_are_reported_once_and_recovery_is_visible_without_record_changes() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_preview([Decl::cli(HOME)]).await;
  let (healthy, _) = fixture.cycle(&mut controller).await;

  fixture.fail_annotations("annotations offline");
  let (failed, _) = fixture.cycle(&mut controller).await;
  assert_eq!(failed.records(), healthy.records());
  assert!(!failed.warnings().is_empty());
  let warning = failed.render(Some(&healthy), false);
  for reason in failed.warnings() {
    assert!(warning.contains(reason));
  }
  assert!(!warning.contains(HOME));

  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert!(repeated.render(Some(&failed), false).is_empty());

  fixture.clear_annotations();
  let (recovered, _) = fixture.cycle(&mut controller).await;
  assert!(recovered.warnings().is_empty());
  assert_eq!(recovered.records(), healthy.records());
  let recovery = recovered.render(Some(&repeated), false);
  assert!(!recovery.is_empty() && !recovery.contains(HOME));
  assert!(recovered.render(Some(&healthy), false).is_empty());
}

/// Library callers build typed Rust values without CLI, env, or `config` crate
/// parsing; disabling annotations skips interface comments.
#[tokio::test]
async fn typed_options_built_in_rust_run_a_cycle_without_configuration_parsing() {
  let store = db::open(&DatabaseOptions::Memory, db::MigrationPolicy::Refuse)
    .await
    .unwrap();
  let fixture = Fixture::with_store(store);
  fixture.set_annotations([Decl::annotation(OTHER)]);
  let mut options = CycleOptions::default();
  options.annotations = false;
  let mut controller = fixture.start(options, [Decl::cli(HOME)]).await;
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_action(&report, HOME, RecordAction::Create);
  assert_eq!(state.desired().len(), 1);
  assert!(state.desired().iter().all(|r| r.key() != &key(OTHER)));
}

/// Minimal provider declaring one setting of each `SettingKind`.
struct EveryKind;

const fn spec(key: &'static str, kind: SettingKind) -> SettingSpec {
  SettingSpec {
    key,
    kind,
    create_default: None,
  }
}

const EVERY_KIND: &[SettingSpec] = &[
  spec("proxied", SettingKind::Bool),
  spec("weight", SettingKind::Int),
  spec("comment", SettingKind::Text { clearable: true }),
  spec("label", SettingKind::Text { clearable: false }),
];

impl ProviderTrait for EveryKind {
  fn name(&self) -> &str {
    "every-kind"
  }
  async fn read(&self, _: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    Ok(Default::default())
  }
  async fn create(&self, _: &NewRecord) -> Result<provider::ProviderRecord, ProviderError> {
    unreachable!()
  }
  async fn update(
    &self,
    _: &RecordId,
    _: &RecordChange,
  ) -> Result<provider::ProviderRecord, ProviderError> {
    unreachable!()
  }
  async fn delete(&self, _: &RecordId) -> Result<(), ProviderError> {
    unreachable!()
  }
  fn settings(&self) -> &[SettingSpec] {
    EVERY_KIND
  }
}

fn typed(annotation: &str) -> Result<BTreeMap<String, SettingChange>, String> {
  let sub =
    routeros_ddns::parser::parse_domain_spec(annotation, "wan", Source::Annotation).unwrap();
  Declaration::from_subdomain(&sub, &EveryKind).map(|d| d.settings().clone())
}

#[test]
fn generic_setting_rules_apply_to_every_kind() {
  let map = |pairs: &[(&str, SettingChange)]| {
    pairs
      .iter()
      .map(|(k, v)| ((*k).to_string(), v.clone()))
      .collect::<BTreeMap<_, _>>()
  };
  assert_eq!(typed("home.example.com<ttl=60>"), Ok(BTreeMap::new()));
  assert_eq!(
    typed("home.example.com<proxied=false;weight=-5;comment=hi;label=a>"),
    Ok(map(&[
      ("proxied", SettingChange::Set(SettingValue::Bool(false))),
      ("weight", SettingChange::Set(SettingValue::Int(-5))),
      (
        "comment",
        SettingChange::Set(SettingValue::Text("hi".into()))
      ),
      ("label", SettingChange::Set(SettingValue::Text("a".into()))),
    ]))
  );
  assert_eq!(
    typed("home.example.com<proxied;comment>"),
    Ok(map(&[
      ("proxied", SettingChange::Set(SettingValue::Bool(true))),
      ("comment", SettingChange::Remove),
    ]))
  );
  assert_eq!(
    typed("home.example.com<comment=>"),
    Ok(map(&[("comment", SettingChange::Remove)]))
  );

  for (annotation, needles) in [
    (
      "home.example.com<colour=red>",
      &["colour", "unsupported", "every-kind"][..],
    ),
    ("home.example.com<proxied=>", &["proxied", "needs a value"]),
    ("home.example.com<weight>", &["weight", "needs a value"]),
    ("home.example.com<label>", &["label", "needs a value"]),
    ("home.example.com<label=>", &["label", "needs a value"]),
    (
      "home.example.com<proxied=maybe>",
      &["expected true or false"],
    ),
    ("home.example.com<weight=many>", &["expected an integer"]),
  ] {
    let error = typed(annotation).unwrap_err();
    assert!(error.contains(HOME), "{annotation}: {error}");
    assert_contains_all(&error, needles);
  }
}

#[tokio::test]
async fn periodic_reads_over_the_request_budget_fail_startup_and_name_the_minimum_interval() {
  // 10 req/min: 3 names every 5s = 36/min, fits at 18s.
  let fixture = Fixture::with_provider(Provider::new().with_budget(10, 60)).await;
  let names = [
    Decl::cli("a.example.com"),
    Decl::cli("b.example.com"),
    Decl::cli("c.example.com"),
  ];
  for overlap in [OverlapPolicy::Reject, OverlapPolicy::MergeByPriority] {
    let mut options = CycleOptions::default();
    options.overlap = overlap;
    options.provider_reads_every = Some(Duration::from_secs(5));
    let err = expect_validation(fixture.controller(options, names.clone()).await);
    assert_contains_all(&err, &["costs 3 requests", "36", "10", "18s"]);
  }

  let mut options = CycleOptions::default();
  options.provider_reads_every = Some(Duration::from_secs(18));
  let mut controller = fixture.start(options, names.clone()).await;
  let _ = fixture.start_preview(names).await;

  fixture.cycle(&mut controller).await;
  fixture.set_annotations([Decl::annotation("d.example.com")]);
  let err = expect_validation(controller.poll(true).await);
  assert!(err.contains("24s"), "{err}");
}

#[tokio::test]
async fn startup_checks_the_budget_with_every_declared_name_written() {
  // 10 req/min: 3 reads + 3 worst-case writes = 6 requests -> needs 36s, not 18s.
  let fixture = Fixture::with_provider(Provider::new().with_budget(10, 60)).await;
  let names = [
    Decl::cli("a.example.com"),
    Decl::cli("b.example.com"),
    Decl::cli("c.example.com"),
  ];
  let mut options = applying();
  options.provider_reads_every = Some(Duration::from_secs(18));
  let err = expect_validation(fixture.controller(options, names.clone()).await);
  assert_contains_all(
    &err,
    &[
      "request budget",
      "3 records",
      "3 changes",
      "costs 6 requests",
    ],
  );

  options.provider_reads_every = Some(Duration::from_secs(36));
  let mut controller = fixture.start(options, names).await;
  controller.sync().await.unwrap();
  assert_eq!(fixture.writes().len(), 3);
}
