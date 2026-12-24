//! Record creates, updates, adoption, write checks, strict-mode pre-flight,
//! external change detection, and persistence save failures.

use std::collections::{BTreeMap, BTreeSet};

use routeros_ddns::ddns::external_change;
use routeros_ddns::ddns::state::{CurrentState, ManagedRecord, Origin, ProviderRecord, Source};
use routeros_ddns::ddns::{CycleOptions, RecordAction, WriteStatus};
use routeros_ddns::provider::{Change, RecordChange, RecordId, SettingValue};

use crate::fixture::{
  ADDRESS, Decl, DnsRecord, Fixture, HOME, NO_DECLS, OLD_ADDRESS, OTHER, Provider, Refusal,
  applying, assert_action, assert_applied, assert_blocked, assert_contains_all,
  assert_failed_write, assert_user_error, assert_warning, desired, expect_storage, has_warning, ip,
  key, observed, result, snapshot, user_errors,
};

#[tokio::test]
async fn a_new_declaration_is_created_once_stored_and_owned() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (first, state) = fixture.cycle(&mut controller).await;
  assert_applied(&first, HOME, RecordAction::Create);
  assert_eq!(fixture.writes().len(), 1);
  let managed = &state.managed()[&key(HOME)];
  assert_eq!(
    (managed.provider_id(), managed.origin()),
    (HOME, Origin::Created)
  );
  let obs = observed(&state, HOME);
  assert_eq!(obs.len(), 1);
  assert_eq!(
    (obs[0].provider_id(), obs[0].address()),
    (HOME, ip(ADDRESS))
  );

  assert_contains_all(
    &first.render(None, false),
    &[
      "creates and updates are applied",
      &format!("{HOME} IPv4: created\n"),
      &format!("Applied change: create: address {ADDRESS}"),
    ],
  );

  let (second, _) = fixture.cycle(&mut controller).await;
  assert_action(&second, HOME, RecordAction::Unchanged);
  assert_eq!(result(&second, HOME).write_status(), None);
  assert_eq!(fixture.writes().len(), 1, "unchanged record is not written");
}

#[tokio::test]
async fn an_address_change_updates_only_the_address() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (_, created) = fixture.cycle(&mut controller).await;

  fixture.set_address(OLD_ADDRESS);
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_applied(&report, HOME, RecordAction::Update);
  assert_eq!(
    fixture.writes()[1],
    Change::Update(
      RecordId::new(HOME),
      RecordChange {
        address: Some(ip(OLD_ADDRESS)),
        ..Default::default()
      }
    )
  );
  assert_eq!(observed(&state, HOME)[0].address(), ip(OLD_ADDRESS));
  assert_eq!(state.managed(), created.managed());
  assert!(
    report
      .render(None, false)
      .contains(&format!("{HOME} IPv4: updated\n"))
  );
}

#[tokio::test]
async fn an_update_of_a_vanished_record_ends_ownership_and_the_next_cycle_creates_it() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  fixture.cycle(&mut controller).await;

  fixture.refuse(HOME, Refusal::Vanished);
  fixture.set_address(OLD_ADDRESS);
  let (failed, state) = fixture.cycle(&mut controller).await;
  assert_action(&failed, HOME, RecordAction::Update);
  assert!(
    matches!(result(&failed, HOME).write_status(), Some(WriteStatus::Failed(e)) if e.contains("not found"))
  );
  assert!(!state.managed().contains_key(&key(HOME)));
  assert!(failed.errors().is_empty());
  assert_warning(&failed, &["no longer exists"]);

  fixture.accept(HOME);
  let (recreated, state) = fixture.cycle(&mut controller).await;
  assert_applied(&recreated, HOME, RecordAction::Create);
  assert_eq!(state.managed()[&key(HOME)].origin(), Origin::Created);
}

#[tokio::test]
async fn a_refused_write_is_a_user_error_every_cycle_and_the_other_records_go_on() {
  let fixture = Fixture::new().await;
  let mut options = applying();
  options.strict = true;
  let mut controller = fixture
    .start(options, [Decl::cli(HOME), Decl::cli(OTHER)])
    .await;
  fixture.refuse(HOME, Refusal::InvalidSetting);

  let (first, _) = fixture.cycle(&mut controller).await;
  assert_failed_write(&first, HOME, RecordAction::Create);
  assert_applied(&first, OTHER, RecordAction::Create);
  assert_user_error(
    &first,
    &[HOME, "controlled-provider", "invalid setting", "comment"],
  );
  assert_eq!(first.errors()[0].key(), Some(&key(HOME)));
  assert_contains_all(
    &first.render(None, false),
    &[&format!("{HOME} IPv4: create failed\n"), "strict mode"],
  );

  let (second, _) = fixture.cycle(&mut controller).await;
  assert_eq!(fixture.writes().len(), 3, "HOME twice, OTHER once");
  assert_eq!(user_errors(&second), user_errors(&first));
  assert_contains_all(
    &second.render(Some(&first), false),
    &[
      &format!("{HOME} IPv4: create failed\n"),
      "Failed change: create:",
    ],
  );
}

#[tokio::test]
async fn a_temporary_write_failure_is_a_warning_and_waits_for_a_fresh_read() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  fixture.refuse(HOME, Refusal::Temporary);

  let (failed, _) = fixture.cycle(&mut controller).await;
  assert!(failed.errors().is_empty());
  assert_warning(&failed, &[HOME, "controlled outage"]);

  // Without a provider refresh the record stays blocked instead of retrying.
  let cached = controller.poll(false).await.unwrap();
  assert_blocked(&cached, HOME, "last create failed");
  assert_eq!(fixture.writes().len(), 1);

  fixture.accept(HOME);
  let (recovered, _) = fixture.cycle(&mut controller).await;
  assert_applied(&recovered, HOME, RecordAction::Create);
  assert_eq!(fixture.writes().len(), 2);
}

#[tokio::test]
async fn without_apply_changes_nothing_is_written() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(OTHER, OLD_ADDRESS)]);
  let mut controller = fixture
    .start_preview([Decl::cli(HOME), Decl::cli(OTHER)])
    .await;
  let (report, state) = fixture.cycle(&mut controller).await;
  for (name, action) in [(HOME, RecordAction::Create), (OTHER, RecordAction::Update)] {
    assert_action(&report, name, action);
    assert_eq!(
      result(&report, name).write_status(),
      Some(&WriteStatus::Proposed)
    );
  }
  assert!(fixture.writes().is_empty() && state.managed().is_empty());
  assert!(report.render(None, false).starts_with("Read-only"));
}

#[tokio::test]
async fn a_single_existing_record_is_adopted_and_updated_in_the_same_cycle() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS)]);
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&report, HOME).adopted(), Some(HOME));
  assert_applied(&report, HOME, RecordAction::Update);
  let managed = &state.managed()[&key(HOME)];
  assert_eq!(
    (managed.provider_id(), managed.origin()),
    (HOME, Origin::Adopted)
  );
  assert_eq!(fixture.writes().len(), 1);
  assert_contains_all(
    &report.render(None, false),
    &["Adopted existing record", HOME],
  );

  let (next, _) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&next, HOME).adopted(), None);
  assert_action(&next, HOME, RecordAction::Unchanged);
}

#[tokio::test]
async fn a_matching_existing_record_is_adopted_without_a_write() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(HOME, ADDRESS)]);
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_action(&report, HOME, RecordAction::Unchanged);
  assert_eq!(result(&report, HOME).adopted(), Some(HOME));
  assert_eq!(state.managed()[&key(HOME)].origin(), Origin::Adopted);
  assert!(fixture.writes().is_empty());
}

#[tokio::test]
async fn several_matching_records_are_never_adopted() {
  let fixture = Fixture::new().await;
  fixture.set_records([
    DnsRecord::new(HOME, OLD_ADDRESS),
    DnsRecord::new(HOME, ADDRESS),
  ]);
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_blocked(&report, HOME, "ambiguous");
  assert_eq!(result(&report, HOME).adopted(), None);
  assert!(state.managed().is_empty() && fixture.writes().is_empty());
}

#[tokio::test]
async fn a_record_owned_by_another_name_is_not_adopted() {
  let fixture = Fixture::new().await;
  let seeded =
    CurrentState::new(vec![], vec![], Default::default(), BTreeMap::new(), vec![]).with_managed(
      BTreeMap::from([(key(OTHER), ManagedRecord::new(HOME, Origin::Created, 1))]),
    );
  fixture.save_state(&seeded).await;
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS)]);

  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_blocked(&report, HOME, &format!("already managed for {OTHER}"));
  assert_eq!(result(&report, HOME).change(), None);
  assert!(!state.managed().contains_key(&key(HOME)));
  assert!(fixture.writes().is_empty());
}

#[tokio::test]
async fn without_apply_changes_an_adoption_is_only_reported() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS)]);
  let mut controller = fixture.start_preview([Decl::cli(HOME)]).await;
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_eq!(result(&report, HOME).adopted(), Some(HOME));
  assert!(state.managed().is_empty() && fixture.writes().is_empty());
  assert_contains_all(
    &report.render(None, false),
    &["Would adopt existing record", HOME],
  );
}

#[tokio::test]
async fn a_strict_first_cycle_with_a_user_error_writes_nothing() {
  for strict in [true, false] {
    let fixture = Fixture::new().await;
    fixture.set_annotations([Decl::annotation(OTHER).setting("colour", "red")]);
    let mut options = applying();
    options.strict = strict;
    let mut controller = fixture.start(options, [Decl::cli(HOME)]).await;
    let (report, state) = if strict {
      (controller.sync().await.unwrap(), fixture.load_state().await)
    } else {
      fixture.cycle(&mut controller).await
    };
    assert!(!report.errors().is_empty());
    let home = result(&report, HOME);
    assert_eq!(home.action(), RecordAction::Create);
    if strict {
      assert_eq!(home.write_status(), Some(&WriteStatus::Proposed));
      assert!(home.reason().unwrap().contains("strict mode"));
      assert!(
        fixture.writes().is_empty() && state.managed().is_empty() && state.desired().is_empty()
      );
      assert!(report.render(None, false).starts_with("Read-only"));
    } else {
      assert_applied(&report, HOME, RecordAction::Create);
      assert_eq!(fixture.writes().len(), 1);
    }
  }
}

#[tokio::test]
async fn an_address_change_reads_and_writes_the_provider_without_waiting_for_a_periodic_read() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  fixture.cycle(&mut controller).await;
  let reads = fixture.provider_reads();

  controller.poll(false).await.unwrap();
  assert_eq!(fixture.provider_reads(), reads);

  fixture.set_address(OLD_ADDRESS);
  let report = controller.poll(false).await.unwrap();
  assert_eq!(fixture.provider_reads(), reads + 1);
  assert_applied(&report, HOME, RecordAction::Update);
  assert_eq!(fixture.writes().len(), 2);
}

#[tokio::test]
async fn a_provider_without_the_write_check_gets_a_warning_in_the_first_cycle_only() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (first, _) = fixture.cycle(&mut controller).await;
  assert_warning(&first, &["does not support the write check"]);
  assert_eq!(fixture.writes().len(), 1);

  let (second, _) = fixture.cycle(&mut controller).await;
  assert!(!has_warning(&second, "does not support the write check"));

  for options in [
    CycleOptions::default(),
    CycleOptions::default().applying(false),
  ] {
    let fixture = Fixture::new().await;
    let mut controller = fixture.start(options, [Decl::cli(HOME)]).await;
    let (report, _) = fixture.cycle(&mut controller).await;
    assert!(!has_warning(&report, "does not support the write check"));
  }
}

#[tokio::test]
async fn a_failed_write_check_blocks_its_names_and_a_strict_start_writes_nothing() {
  for strict in [true, false] {
    let fixture = Fixture::with_provider(Provider::new().with_write_check(true)).await;
    fixture.refuse(HOME, Refusal::Denied);
    let mut options = applying();
    options.strict = strict;
    let mut controller = fixture
      .start(options, [Decl::cli(HOME), Decl::cli(OTHER)])
      .await;
    let report = if strict {
      let report = controller.sync().await.unwrap();
      assert!(fixture.load_state().await.desired().is_empty());
      report
    } else {
      fixture.cycle(&mut controller).await.0
    };
    assert_user_error(
      &report,
      &[HOME, "controlled-provider", "access denied", "cannot write"],
    );
    assert_blocked(&report, HOME, "Cannot write");
    if strict {
      assert!(fixture.writes().is_empty());
      assert_eq!(
        result(&report, OTHER).write_status(),
        Some(&WriteStatus::Proposed)
      );
    } else {
      assert_eq!(fixture.writes().len(), 1);
      assert_applied(&report, OTHER, RecordAction::Create);
    }
  }
}

#[test]
fn external_change_compares_id_address_ttl_and_declared_settings() {
  let declared: BTreeSet<&str> = ["proxied", "comment"].into();
  let rec = |id: &str, addr: &str, ttl: Option<u32>, settings: &[(&str, SettingValue)]| {
    ProviderRecord::new(key(HOME), id, ip(addr)).with_settings(
      ttl,
      settings
        .iter()
        .map(|(k, v)| ((*k).into(), v.clone()))
        .collect(),
    )
  };
  let proxied_false = [("proxied", SettingValue::Bool(false))];
  let base = rec("r1", ADDRESS, Some(300), &proxied_false);
  let fields = |cur: &ProviderRecord| -> Vec<String> {
    external_change(&base, cur, &declared)
      .iter()
      .map(|d| d.field().into())
      .collect()
  };

  assert!(fields(&base).is_empty());
  let cases = [
    (rec("r2", ADDRESS, Some(300), &proxied_false), "id"),
    (rec("r1", OLD_ADDRESS, Some(300), &proxied_false), "address"),
    (rec("r1", ADDRESS, None, &proxied_false), "ttl"),
    (
      rec(
        "r1",
        ADDRESS,
        Some(300),
        &[("proxied", SettingValue::Bool(true))],
      ),
      "proxied",
    ),
    (
      rec(
        "r1",
        ADDRESS,
        Some(300),
        &[
          ("proxied", SettingValue::Bool(false)),
          ("comment", SettingValue::Text("x".into())),
        ],
      ),
      "comment",
    ),
    (rec("r1", ADDRESS, Some(300), &[]), "proxied"),
  ];
  for (candidate, expected) in cases {
    assert_eq!(fields(&candidate), [expected]);
  }

  let ipv6 = rec("r1", "2001:db8::1", None, &[]);
  let same = rec(
    "r1",
    "2001:0db8:0:0:0:0:0:1",
    None,
    &[("tags", SettingValue::Text("a".into()))],
  );
  assert!(external_change(&ipv6, &same, &declared).is_empty());
}

#[tokio::test]
async fn a_managed_record_changed_by_someone_else_is_reported_and_set_back() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (created, _) = fixture.cycle(&mut controller).await;
  assert!(created.external_changes().is_empty());

  let drift = || DnsRecord::new(HOME, OLD_ADDRESS).ttl(1).proxied(false);
  fixture.set_records([drift()]);
  let (changed, _) = fixture.cycle(&mut controller).await;
  assert_eq!(changed.external_changes().len(), 1);
  let notice = &changed.external_changes()[0];
  assert_contains_all(
    notice,
    &[
      HOME,
      "changed outside this application",
      ADDRESS,
      OLD_ADDRESS,
      "set it back",
    ],
  );
  assert!(changed.warnings().contains(notice));
  assert_applied(&changed, HOME, RecordAction::Update);

  // Controller's own write becomes the stored baseline.
  let (after, _) = fixture.cycle(&mut controller).await;
  assert!(after.external_changes().is_empty());

  // Another external edit warns again.
  fixture.set_records([drift()]);
  let (again, _) = fixture.cycle(&mut controller).await;
  assert_eq!(again.external_changes(), std::slice::from_ref(notice));
}

#[tokio::test]
async fn an_external_change_that_already_matches_is_reported_without_a_write() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  fixture.cycle(&mut controller).await;

  fixture.set_records([DnsRecord::new(HOME, ADDRESS).ttl(120).proxied(false)]);
  let (report, _) = fixture.cycle(&mut controller).await;
  assert_eq!(report.external_changes().len(), 1);
  let notice = &report.external_changes()[0];
  assert_contains_all(
    notice,
    &[HOME, "changed outside this application", "ttl 1 -> 120"],
  );
  assert!(!notice.contains("set it back"), "{notice}");
  assert_action(&report, HOME, RecordAction::Unchanged);
  assert_eq!(fixture.writes().len(), 1);
}

#[tokio::test]
async fn no_external_change_is_reported_in_the_first_cycle_or_after_a_failed_read() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS).ttl(1).proxied(false)]);
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (first, _) = fixture.cycle(&mut controller).await;
  assert!(first.external_changes().is_empty());

  fixture.fail_provider("controlled outage");
  controller.sync().await.unwrap();
  fixture.set_records([DnsRecord::new(HOME, "192.0.2.77").ttl(1).proxied(false)]);
  assert!(
    controller
      .sync()
      .await
      .unwrap()
      .external_changes()
      .is_empty()
  );
}

#[tokio::test]
async fn repeated_identical_external_changes_are_rendered_on_consecutive_cycles() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.start_applying([Decl::cli(HOME)]).await;
  let (first, _) = fixture.cycle(&mut controller).await;

  let drift = || DnsRecord::new(HOME, OLD_ADDRESS).ttl(1).proxied(false);
  fixture.set_records([drift()]);
  let (second, _) = fixture.cycle(&mut controller).await;
  fixture.set_records([drift()]);
  let (third, _) = fixture.cycle(&mut controller).await;
  assert_eq!(third, second);

  let notice = format!("{HOME} was changed outside this application");
  for (rendered, label) in [
    (second.render(Some(&first), false), "cycle 2"),
    (third.render(Some(&second), false), "cycle 3"),
  ] {
    assert!(!rendered.is_empty(), "{label} must not be suppressed");
    assert_eq!(rendered.matches(&notice).count(), 1, "{label}:\n{rendered}");
    assert!(
      !rendered.contains("Warning: WARNING:"),
      "{label}:\n{rendered}"
    );
  }
}

#[tokio::test]
async fn save_failure_keeps_previous_cycle_data() {
  let fixture = Fixture::new().await;
  let accepted_ann = Decl::annotation(HOME).ttl(300).build();
  fixture.set_annotations([accepted_ann.clone()]);
  fixture.set_records([DnsRecord::new(HOME, ADDRESS).ttl(300)]);
  let store = fixture.save_failure_store();
  let mut controller = fixture
    .start_with_store(store.clone(), CycleOptions::default(), NO_DECLS)
    .await;

  let accepted_report = controller.poll(true).await.unwrap();
  let accepted = fixture.load_state().await;
  let accepted_rec = result(&accepted_report, HOME);
  assert_eq!(accepted_rec.action(), RecordAction::Unchanged);
  assert_eq!(accepted.declarations(), std::slice::from_ref(&accepted_ann));
  assert_eq!(accepted_rec.declarations(), accepted.declarations());
  assert_eq!(accepted_rec.desired(), Some(desired(&accepted, HOME)));
  assert_eq!(
    (
      desired(&accepted, HOME).ttl(),
      desired(&accepted, HOME).address()
    ),
    (Some(300), Some(ip(ADDRESS)))
  );
  assert_eq!(
    accepted.router().value(),
    Some(&snapshot(&[("wan", ADDRESS)], &[]))
  );
  assert!(accepted.router().error().is_none());
  assert_eq!(accepted_rec.observed(), &accepted.provider()[&key(HOME)]);
  let dns = accepted_rec.observed().value().unwrap();
  assert_eq!(
    (dns.len(), dns[0].address(), dns[0].ttl()),
    (1, ip(ADDRESS), Some(300))
  );
  assert!(accepted_rec.observed().error().is_none());

  // Cycle 2 changes all inputs then fails to save: storage stays at Cycle 1.
  fixture.set_annotations([Decl::annotation(HOME).ttl(600)]);
  fixture.set_records([DnsRecord::new(HOME, OLD_ADDRESS).ttl(600)]);
  fixture.set_address(OLD_ADDRESS);
  store.reject_saves(true);
  expect_storage(controller.poll(true).await);
  assert_eq!(fixture.load_state().await, accepted);

  // Cycle 3 fails all reads: stale baseline still comes from Cycle 1.
  store.reject_saves(false);
  fixture.fail_annotations("annotations offline");
  fixture.fail_addresses("router addresses offline");
  fixture.fail_provider("provider offline");
  let stale_report = controller.poll(true).await.unwrap();
  let stale = fixture.load_state().await;
  let stale_rec = result(&stale_report, HOME);
  assert_eq!(stale_rec.action(), RecordAction::Blocked);
  assert!(!stale_report.warnings().is_empty());
  assert_eq!(stale.declarations(), &[accepted_ann]);
  assert_eq!(stale_rec.declarations(), stale.declarations());
  assert_eq!(stale_rec.desired(), Some(desired(&stale, HOME)));
  let d = desired(&stale, HOME);
  assert_eq!(
    (d.ttl(), d.sources().get("ttl"), d.address()),
    (Some(300), Some(&Source::Annotation), None)
  );
  assert!(d.blocked().is_some());
  assert_eq!(
    stale.router().value(),
    Some(&snapshot(&[("wan", ADDRESS)], &[]))
  );
  assert!(stale.router().error().is_some());
  assert_eq!(stale_rec.observed(), &stale.provider()[&key(HOME)]);
  assert_eq!(
    stale_rec.observed().value(),
    accepted.provider()[&key(HOME)].value()
  );
  assert!(stale_rec.observed().error().is_some() && stale.unmanaged().is_empty());
}

#[tokio::test]
async fn save_failure_on_first_cycle_does_not_activate_rejected_annotations() {
  let fixture = Fixture::new().await;
  let initial = fixture.load_state().await;
  let ann = Decl::annotation(HOME).ttl(600).build();
  let cli = Decl::cli(OTHER).build();
  fixture.set_annotations([ann.clone()]);
  fixture.set_records([
    DnsRecord::new(HOME, ADDRESS).ttl(600),
    DnsRecord::new(OTHER, OLD_ADDRESS),
  ]);
  let store = fixture.save_failure_store();
  let mut controller = fixture
    .start_with_store(store.clone(), CycleOptions::default(), [cli.clone()])
    .await;

  store.reject_saves(true);
  expect_storage(controller.sync().await);
  assert_eq!(fixture.load_state().await, initial);

  // Failed first save must not establish a stale annotation baseline.
  store.reject_saves(false);
  fixture.fail_annotations("annotations offline");
  let (failed_read, state) = fixture.cycle(&mut controller).await;
  assert!(!failed_read.warnings().is_empty());
  assert_eq!(state.declarations(), std::slice::from_ref(&cli));
  assert_eq!(failed_read.records().len(), 1);
  assert!(failed_read.records().iter().all(|r| r.key() != &key(HOME)));
  assert_eq!(
    result(&failed_read, OTHER).declarations(),
    std::slice::from_ref(&cli)
  );
  assert_action(&failed_read, OTHER, RecordAction::Update);
  assert_eq!(
    (state.desired().len(), desired(&state, OTHER).address()),
    (1, Some(ip(ADDRESS)))
  );
  assert!(!state.provider().contains_key(&key(HOME)) && state.unmanaged().is_empty());
  assert!(result(&failed_read, OTHER).observed().value().is_some());

  // The annotation activates once a cycle successfully saves it.
  fixture.set_annotations([ann.clone()]);
  let (accepted, state) = fixture.cycle(&mut controller).await;
  assert!(accepted.warnings().is_empty());
  assert_eq!(state.declarations().len(), 2);
  assert!(state.declarations().contains(&cli) && state.declarations().contains(&ann));
  assert_action(&accepted, HOME, RecordAction::Unchanged);
  assert_eq!(result(&accepted, HOME).declarations(), &[ann]);
  assert_eq!(
    (
      desired(&state, HOME).ttl(),
      desired(&state, HOME).sources().get("ttl")
    ),
    (Some(600), Some(&Source::Annotation))
  );
  assert!(
    state.provider().get(&key(HOME)).unwrap().value().is_some() && state.unmanaged().is_empty()
  );
}

#[tokio::test]
async fn strict_preflight_failure_leaves_persisted_state_and_pending_deletions_untouched() {
  let fixture = Fixture::new().await;
  fixture.set_annotations([Decl::annotation(HOME).no_delete(false)]);
  let mut previous = fixture.start_applying([Decl::cli(OTHER)]).await;
  fixture.cycle(&mut previous).await;
  fixture.refuse(HOME, Refusal::Temporary);
  fixture.clear_annotations();
  fixture.cycle(&mut previous).await;
  fixture.accept(HOME);
  drop(previous);

  let before = fixture.load_state().await;
  assert!(
    before.pending_deletions().contains_key(&key(HOME))
      && before.managed().contains_key(&key(OTHER))
  );

  // Strict start with an invalid annotation fails pre-flight without writing to DB.
  fixture.set_annotations([Decl::annotation("bad.example.com").setting("colour", "red")]);
  let mut strict_options = applying();
  strict_options.strict = true;
  let mut refused = fixture.start(strict_options, [Decl::cli(OTHER)]).await;
  let report = refused.sync().await.unwrap();
  assert!(!report.errors().is_empty() && !report.is_applying());
  assert_eq!(fixture.load_state().await, before);
  drop(refused);

  // Next valid start still sees the preserved pending deletion and cancels it.
  fixture.clear_annotations();
  let mut valid = fixture.start(strict_options, [Decl::cli(OTHER)]).await;
  let (report, after) = fixture.cycle(&mut valid).await;
  assert!(report.errors().is_empty());
  assert_warning(&report, &[&format!("Previous deletion of {HOME}")]);
  assert!(after.pending_deletions().is_empty());
}
