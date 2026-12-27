//! Deletion policies (`NoDelete`), pending deletion retries and cancellations,
//! restarts, unmanaged cleanup, and write history recording.

use std::time::Duration;

use routeros_ddns::ddns::state::Source;
use routeros_ddns::ddns::{RecordAction, WriteStatus};
use routeros_ddns::provider::{Change, RecordId};

use crate::fixture::{
  ADDRESS, Decl, DnsRecord, Fixture, HOME, NO_DECLS, OLD_ADDRESS, OTHER, Provider, Refusal,
  Settings, applying, assert_action, assert_applied, assert_contains_all, assert_failed_write,
  assert_user_error, assert_warning, desired, expect_storage, fallback, has_warning, key, result,
  user_errors,
};

#[tokio::test]
async fn live_removal_restores_lower_fields_then_leaves_the_last_record_unmanaged() {
  let fixture = Fixture::new().await;
  fixture.set_annotations([
    Decl::annotation(HOME)
      .ttl(120)
      .proxied(true)
      .comment("annotation"),
    Decl::annotation(OTHER).no_delete(false),
  ]);
  fixture.set_records([
    DnsRecord::new(HOME, ADDRESS)
      .ttl(120)
      .proxied(true)
      .comment("annotation"),
    DnsRecord::new(OTHER, ADDRESS),
    DnsRecord::new("unrelated.example.com", ADDRESS),
  ]);
  let cli = Decl::cli(HOME).ttl(60).comment("home").build();
  let env = Decl::env(HOME).proxied(false).build();
  let mut controller = fixture.start(fallback(), [cli.clone(), env.clone()]).await;
  let (initial, _) = fixture.cycle(&mut controller).await;
  assert_action(&initial, HOME, RecordAction::Unchanged);
  assert_action(&initial, OTHER, RecordAction::Unchanged);

  fixture.clear_annotations();
  let (removed, state) = fixture.cycle(&mut controller).await;
  let rec = desired(&state, HOME);
  assert_eq!(
    (rec.ttl(), rec.proxied(), rec.comment()),
    (Some(60), Some(false), Some("home"))
  );
  assert_eq!(rec.sources().get("ttl"), Some(&Source::CLI));
  assert_eq!(rec.sources().get("proxied"), Some(&Source::Env));
  assert_eq!(rec.sources().get("comment"), Some(&Source::CLI));
  assert_action(&removed, HOME, RecordAction::Update);

  let retired = result(&removed, OTHER);
  assert_eq!(retired.action(), RecordAction::LeftUnmanaged);
  assert!(retired.desired().is_none() && retired.differences().is_empty());
  assert!(retired.create_defaults().is_none() && retired.reason().is_some());
  assert!(state.unmanaged().contains(&key(OTHER)));
  assert!(state.provider().get(&key(OTHER)).unwrap().value().is_some());
  assert!(state.declarations().contains(&cli) && state.declarations().contains(&env));
  assert!(
    state
      .declarations()
      .iter()
      .all(|d| d.source() != Source::Annotation)
  );
  assert!(!state.provider().contains_key(&key("unrelated.example.com")));

  assert_contains_all(
    &removed.render(Some(&initial), false).to_lowercase(),
    &[
      OTHER,
      &RecordAction::LeftUnmanaged.to_string(),
      "left as it is",
      "nodelete=false",
    ],
  );
  let (repeated, _) = fixture.cycle(&mut controller).await;
  assert_eq!(repeated, removed);
  assert!(repeated.render(Some(&removed), false).is_empty());

  fixture.set_records([DnsRecord::new(OTHER, OLD_ADDRESS).comment("repurposed")]);
  let (later, state) = fixture.cycle(&mut controller).await;
  assert_action(&later, OTHER, RecordAction::LeftUnmanaged);
  assert!(state.desired().iter().all(|r| r.key() != &key(OTHER)));
  assert!(
    later
      .records()
      .iter()
      .all(|r| r.key() != &key("unrelated.example.com"))
  );
}

#[tokio::test]
async fn restart_replaces_old_cli_environment_and_annotations_using_the_same_store() {
  let fixture = Fixture::new().await;
  let (old_ann, old_cli, old_env) = (
    "old-annotation.example.com",
    "old-cli.example.com",
    "old-env.example.com",
  );
  fixture.set_annotations([
    Decl::annotation(HOME)
      .ttl(120)
      .proxied(true)
      .comment("old annotation"),
    Decl::annotation(old_ann),
  ]);
  fixture.set_records([
    DnsRecord::new(HOME, ADDRESS)
      .ttl(120)
      .proxied(true)
      .comment("old annotation"),
    DnsRecord::new(old_ann, ADDRESS),
    DnsRecord::new(old_cli, ADDRESS),
    DnsRecord::new(old_env, ADDRESS),
  ]);
  let mut original = fixture
    .start(
      fallback(),
      [
        Decl::cli(old_cli),
        Decl::env(old_env),
        Decl::env(HOME).ttl(300).comment("old environment"),
      ],
    )
    .await;
  let (_, old_state) = fixture.cycle(&mut original).await;
  assert_eq!(old_state.desired().len(), 4);
  drop(original);

  fixture.fail_annotations("no trusted annotation baseline yet");
  let current = Decl::cli(HOME).ttl(60).comment("current").build();
  let mut restarted = fixture.start(fallback(), [current.clone()]).await;
  let (pending, state) = fixture.cycle(&mut restarted).await;
  assert!(!pending.warnings().is_empty());
  assert_eq!(state.declarations(), std::slice::from_ref(&current));
  assert_eq!(state.desired().len(), 1);
  let rec = desired(&state, HOME);
  assert_eq!(
    (rec.ttl(), rec.proxied(), rec.comment()),
    (Some(60), None, Some("current"))
  );
  assert_action(&pending, HOME, RecordAction::Update);
  for name in [old_cli, old_env] {
    assert_action(&pending, name, RecordAction::LeftUnmanaged);
  }

  fixture.clear_annotations();
  let (baseline, state) = fixture.cycle(&mut restarted).await;
  assert_eq!(state.declarations(), &[current]);
  for name in [old_ann, old_cli, old_env] {
    let r = result(&baseline, name);
    assert_eq!(r.action(), RecordAction::LeftUnmanaged);
    assert!(r.differences().is_empty() && r.desired().is_none());
    assert!(state.unmanaged().contains(&key(name)));
    assert!(state.provider().get(&key(name)).unwrap().value().is_some());
  }
  assert_eq!(desired(&state, HOME).proxied(), None);
  assert!(baseline.warnings().is_empty());
}

#[tokio::test]
async fn an_annotation_removed_with_no_delete_false_deletes_the_record() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.created_by_annotation(Some(false)).await;
  fixture.clear_annotations();
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_applied(&report, HOME, RecordAction::Delete);
  assert_eq!(
    result(&report, HOME).change(),
    Some(&Change::Delete(RecordId::new(HOME)))
  );
  assert!(fixture.records().is_empty());
  assert!(!state.managed().contains_key(&key(HOME)) && state.pending_deletions().is_empty());
  assert!(
    report
      .render(None, false)
      .contains(&format!("{HOME} IPv4: deleted\n"))
  );
}

#[tokio::test]
async fn an_annotation_removed_with_the_default_no_delete_only_ends_management() {
  for no_delete in [None, Some(true)] {
    let fixture = Fixture::new().await;
    let mut controller = fixture.created_by_annotation(no_delete).await;
    fixture.clear_annotations();
    let (report, state) = fixture.cycle(&mut controller).await;
    assert_action(&report, HOME, RecordAction::LeftUnmanaged);
    assert_eq!((fixture.deletes(), fixture.records().len()), (0, 1));
    assert!(state.managed().is_empty());
  }
}

#[tokio::test]
async fn a_record_still_required_by_another_declaration_is_not_deleted() {
  let fixture = Fixture::new().await;
  fixture.set_annotations([Decl::annotation(HOME).no_delete(false)]);
  let mut controller = fixture
    .start(fallback().applying(true), [Decl::cli(HOME)])
    .await;
  fixture.cycle(&mut controller).await;

  fixture.clear_annotations();
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_ne!(result(&report, HOME).action(), RecordAction::Delete);
  assert_eq!(fixture.deletes(), 0);
  assert!(state.managed().contains_key(&key(HOME)));
}

#[tokio::test]
async fn a_removal_seen_after_a_failed_router_read_deletes_nothing() {
  for failure in ["annotations", "addresses"] {
    let fixture = Fixture::new().await;
    let mut controller = fixture.created_by_annotation(Some(false)).await;
    match failure {
      "annotations" => fixture.fail_annotations("router offline"),
      _ => fixture.fail_addresses("router offline"),
    }
    controller.sync().await.unwrap();
    assert_eq!(fixture.deletes(), 0, "{failure}");

    fixture.set_address(ADDRESS);
    fixture.clear_annotations();
    let (report, state) = fixture.cycle(&mut controller).await;
    assert_eq!((fixture.deletes(), fixture.records().len()), (0, 1));
    assert_warning(
      &report,
      &[HOME, "could not be observed", "will not be deleted"],
    );
    assert!(state.managed().is_empty());
  }
}

#[tokio::test]
async fn a_failed_deletion_stays_pending_and_is_retried_unless_required_again() {
  for declared_again in [false, true] {
    let fixture = Fixture::new().await;
    let mut controller = fixture.created_by_annotation(Some(false)).await;
    fixture.refuse(HOME, Refusal::Temporary);
    fixture.clear_annotations();
    let (failed, state) = fixture.cycle(&mut controller).await;
    assert_failed_write(&failed, HOME, RecordAction::Delete);
    let pending = &state.pending_deletions()[&key(HOME)];
    assert_eq!(pending.failed_attempts(), 1);
    assert!(pending.last_error().unwrap().contains("controlled outage"));

    fixture.accept(HOME);
    if declared_again {
      fixture.set_annotations([Decl::annotation(HOME).no_delete(false)]);
    }
    let (next, state) = fixture.cycle(&mut controller).await;
    assert!(state.pending_deletions().is_empty());
    if declared_again {
      assert_eq!(fixture.deletes(), 1);
      assert_ne!(result(&next, HOME).action(), RecordAction::Delete);
    } else {
      assert_eq!(fixture.deletes(), 2);
      assert_applied(&next, HOME, RecordAction::Delete);
    }
  }
}

#[tokio::test]
async fn a_record_already_gone_counts_as_deleted() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.created_by_annotation(Some(false)).await;
  fixture.refuse(HOME, Refusal::Vanished);
  fixture.clear_annotations();
  let (report, state) = fixture.cycle(&mut controller).await;
  assert_applied(&report, HOME, RecordAction::Delete);
  assert!(state.managed().is_empty() && state.pending_deletions().is_empty());
}

/// Verify that a completed deletion (confirmed or `NotFound`) removes the key
/// from `unmanaged`, stops reading it, and frees its request-budget slot.
async fn verify_completed_deletion_clears_unmanaged(refusal: Option<Refusal>) {
  // 2 req/min fits exactly 1 record (1 read + 1 worst-case write).
  let fixture = Fixture::with_provider(Provider::new().with_budget(2, 60)).await;
  let mut options = applying();
  options.provider_reads_every = Some(Duration::from_secs(60));

  fixture.set_annotations([Decl::annotation(HOME).no_delete(false)]);
  let mut controller = fixture.start(options, NO_DECLS).await;
  let created = controller.poll(false).await.unwrap();
  assert_applied(&created, HOME, RecordAction::Create);

  if let Some(refusal) = refusal {
    fixture.refuse(HOME, refusal);
  }
  fixture.clear_annotations();

  let deleted = controller.poll(false).await.unwrap();
  assert_applied(&deleted, HOME, RecordAction::Delete);
  assert_eq!(
    result(&deleted, HOME).change(),
    Some(&Change::Delete(RecordId::new(HOME)))
  );
  assert_contains_all(
    &deleted.render(Some(&created), false),
    &[
      &format!("{HOME} IPv4: deleted\n"),
      &format!("Applied change: delete {HOME}\n"),
    ],
  );

  let state = fixture.load_state().await;
  assert!(state.unmanaged().is_empty() && state.pending_deletions().is_empty());
  assert!(!state.managed().contains_key(&key(HOME)) && !state.provider().contains_key(&key(HOME)));

  let reads_after = fixture.reads_for(HOME);
  let assert_gone = |report: &routeros_ddns::ddns::CycleReport| {
    assert!(report.records().is_empty(), "{:?}", report.records());
    assert!(!report.render(None, false).contains("left unmanaged"));
    assert_eq!(fixture.reads_for(HOME), reads_after);
  };

  let quiet = controller.poll(false).await.unwrap();
  assert!(quiet.render(Some(&deleted), false).is_empty());
  assert_gone(&quiet);
  assert_gone(&controller.poll(true).await.unwrap());

  // Restart on the same store: HOME stays gone and unread.
  drop(controller);
  let mut restarted = fixture.start(options, NO_DECLS).await;
  assert_gone(&restarted.poll(true).await.unwrap());
  assert!(!fixture.load_state().await.unmanaged().contains(&key(HOME)));

  // Replacement record fits the 2-request budget both live and at restart.
  fixture.set_annotations([Decl::annotation(OTHER).no_delete(false)]);
  let replacement = restarted.poll(false).await.unwrap();
  assert_applied(&replacement, OTHER, RecordAction::Create);
  assert!(replacement.records().iter().all(|r| r.key() != &key(HOME)));
  assert_eq!(fixture.reads_for(HOME), reads_after);

  drop(restarted);
  fixture.clear_annotations();
  let mut restarted_with_budget = fixture.start(options, [Decl::cli(OTHER)]).await;
  let startup = restarted_with_budget.poll(true).await.unwrap();
  assert!(startup.records().iter().all(|r| r.key() != &key(HOME)));
  assert!(!startup.render(None, false).contains("left unmanaged"));
  assert_eq!(fixture.reads_for(HOME), reads_after);
}

#[tokio::test]
async fn a_completed_deletion_clears_unmanaged_on_later_cycles_and_restart() {
  verify_completed_deletion_clears_unmanaged(None).await;
}

#[tokio::test]
async fn a_not_found_deletion_clears_unmanaged_on_later_cycles_and_restart() {
  verify_completed_deletion_clears_unmanaged(Some(Refusal::Vanished)).await;
}

#[tokio::test]
async fn a_restart_cancels_pending_deletions() {
  for case in ["present", "absent", "unread"] {
    let fixture = Fixture::new().await;
    let mut controller = fixture.created_by_annotation(Some(false)).await;
    fixture.refuse(HOME, Refusal::Temporary);
    fixture.clear_annotations();
    fixture.cycle(&mut controller).await;
    fixture.accept(HOME);
    drop(controller);

    match case {
      "absent" => fixture.clear_records(),
      "unread" => fixture.fail_provider("controlled outage"),
      _ => {}
    }
    let deletes_before = fixture.deletes();
    let mut restarted = fixture.start_applying(NO_DECLS).await;
    let report = restarted.sync().await.unwrap();
    assert_eq!(fixture.deletes(), deletes_before, "{case}");
    assert!(
      fixture.load_state().await.pending_deletions().is_empty(),
      "{case}"
    );

    let warned = has_warning(&report, &format!("Previous deletion of {HOME}"))
      && has_warning(&report, "still exists")
      && has_warning(&report, "cancelled");
    assert_eq!(warned, case == "present", "{case}: {:?}", report.warnings());

    if case == "unread" {
      fixture.set_records([DnsRecord::new(HOME, ADDRESS).ttl(1).proxied(false)]);
      let report = restarted.sync().await.unwrap();
      assert_warning(
        &report,
        &[&format!("Previous deletion of {HOME}"), "still exists"],
      );
      assert_eq!(fixture.deletes(), deletes_before);
    }
  }
}

#[tokio::test]
async fn a_declaration_omitted_at_restart_never_deletes() {
  let fixture = Fixture::new().await;
  let mut controller = fixture
    .start_applying([Decl::cli(HOME).no_delete(false)])
    .await;
  fixture.cycle(&mut controller).await;
  drop(controller);

  let mut restarted = fixture.start_applying(NO_DECLS).await;
  let (report, _) = fixture.cycle(&mut restarted).await;
  assert_action(&report, HOME, RecordAction::LeftUnmanaged);
  assert_eq!(fixture.deletes(), 0);
}

#[tokio::test]
async fn without_apply_changes_a_deletion_is_only_reported() {
  let fixture = Fixture::new().await;
  drop(fixture.created_by_annotation(Some(false)).await);

  let mut preview = fixture.start_preview(NO_DECLS).await;
  fixture.cycle(&mut preview).await;
  fixture.clear_annotations();
  let (report, state) = fixture.cycle(&mut preview).await;
  assert_action(&report, HOME, RecordAction::Delete);
  assert_eq!(
    result(&report, HOME).write_status(),
    Some(&WriteStatus::Proposed)
  );
  assert!(state.pending_deletions().is_empty() && fixture.deletes() == 0);
  assert!(
    report
      .render(None, false)
      .contains(&format!("{HOME} IPv4: delete (proposed, unapplied)\n"))
  );
}

#[tokio::test]
async fn a_removal_seen_while_the_addresses_cannot_be_read_deletes_nothing() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.created_by_annotation(Some(false)).await;
  fixture.clear_annotations();
  fixture.fail_addresses("router offline");
  let report = controller.sync().await.unwrap();
  assert_eq!(fixture.deletes(), 0);
  assert_warning(
    &report,
    &["disappeared while RouterOS could not be observed"],
  );

  fixture.set_address(ADDRESS);
  fixture.cycle(&mut controller).await;
  assert_eq!(fixture.deletes(), 0);
}

#[tokio::test]
async fn every_attempted_write_adds_one_history_entry() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(OTHER, OLD_ADDRESS).ttl(1).proxied(false)]);
  fixture.set_annotations([Decl::annotation(HOME).no_delete(false)]);
  let mut controller = fixture.start_applying([Decl::cli(OTHER)]).await;
  fixture.cycle(&mut controller).await;

  let entry = |n: &str, a: &str, o: &str, d: bool| (n.into(), a.into(), o.into(), d);
  assert_eq!(
    fixture.history().await,
    [
      entry(HOME, "Create", "Applied", false),
      entry(OTHER, "Adopt", "Applied", false),
      entry(OTHER, "Update", "Applied", false),
    ]
  );
  assert!(
    fixture.raw_history().await[0]
      .change()
      .starts_with(&format!("create: address {ADDRESS}"))
  );

  let first_cycle_at = fixture.raw_history().await[0].at();
  fixture.cycle(&mut controller).await;
  assert_eq!(fixture.history().await.len(), 3);

  // `Store::history()` orders by `(at, key.name, action)`. Because `MemoryStore`
  // can finish consecutive cycles inside the same millisecond, wait for the
  // next millisecond tick before running the second write cycle so its entries
  // strictly follow the first cycle's entries.
  while routeros_ddns::ddns::state::unix_millis(std::time::SystemTime::now()) <= first_cycle_at {
    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
  }

  fixture.refuse(OTHER, Refusal::Temporary);
  fixture.set_address(OLD_ADDRESS);
  fixture.clear_annotations();
  fixture.cycle(&mut controller).await;
  assert_eq!(
    fixture.history().await[3..],
    [
      entry(HOME, "Delete", "Applied", false),
      entry(OTHER, "Update", "Failed", true)
    ]
  );
}

#[tokio::test]
async fn a_cycle_that_applies_nothing_records_no_history() {
  let fixture = Fixture::new().await;
  fixture.set_records([DnsRecord::new(OTHER, OLD_ADDRESS)]);
  let mut controller = fixture
    .start_preview([Decl::cli(HOME), Decl::cli(OTHER)])
    .await;
  fixture.cycle(&mut controller).await;
  assert!(fixture.history().await.is_empty());
}

#[tokio::test]
async fn a_config_rejected_declaration_cannot_lower_no_delete_and_authorize_deletion() {
  let fixture = Fixture::new().await;
  fixture.set_router(&[("wan1", ADDRESS), ("wan2", OLD_ADDRESS)], &[]);
  let wan2 = Decl::annotation(HOME).iface("wan2").no_delete(true).build();
  fixture.set_annotations([wan2.clone()]);
  let mut controller = fixture.start_applying(NO_DECLS).await;

  let (first, state) = fixture.cycle(&mut controller).await;
  assert_applied(&first, HOME, RecordAction::Create);
  assert!(desired(&state, HOME).no_delete());

  // Competing annotation on wan1 with NoDelete=false must not lower no_delete.
  fixture.set_annotations([
    wan2,
    Decl::annotation(HOME)
      .iface("wan1")
      .no_delete(false)
      .build(),
  ]);
  let (conflict, state) = fixture.cycle(&mut controller).await;
  assert_action(&conflict, HOME, RecordAction::Blocked);
  assert!(!conflict.errors().is_empty() && desired(&state, HOME).no_delete());

  fixture.clear_annotations();
  let (removed, state) = fixture.cycle(&mut controller).await;
  assert_action(&removed, HOME, RecordAction::LeftUnmanaged);
  assert_eq!((fixture.deletes(), fixture.records().len()), (0, 1));
  assert!(state.managed().is_empty());
}

#[tokio::test]
async fn an_address_blocked_no_delete_false_record_still_deletes_when_removed() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.created_by_annotation(Some(false)).await;

  fixture.set_router(&[], &[("wan", "Interface wan is disabled")]);
  let (blocked, state) = fixture.cycle(&mut controller).await;
  assert_action(&blocked, HOME, RecordAction::Blocked);
  assert!(blocked.errors().is_empty() && !desired(&state, HOME).no_delete());

  fixture.clear_annotations();
  let (deleted, state) = fixture.cycle(&mut controller).await;
  assert_applied(&deleted, HOME, RecordAction::Delete);
  assert_eq!(fixture.deletes(), 1);
  assert!(state.managed().is_empty() && state.pending_deletions().is_empty());
}

#[tokio::test]
async fn save_failure_keeps_restart_cancelled_and_write_errors_uncommitted() {
  // Part 1: save failure keeps restart_cancelled intact until storage recovers.
  let fixture = Fixture::new().await;
  let mut initial = fixture.created_by_annotation(Some(false)).await;
  fixture.refuse(HOME, Refusal::Temporary);
  fixture.clear_annotations();
  fixture.cycle(&mut initial).await;
  fixture.accept(HOME);
  drop(initial);

  let saved_before = fixture.load_state().await;
  assert!(saved_before.pending_deletions().contains_key(&key(HOME)));

  let store = fixture.save_failure_store();
  let mut controller = fixture
    .start_with_store(store.clone(), applying(), [Decl::cli(OTHER)])
    .await;
  store.reject_saves(true);
  expect_storage(controller.sync().await);
  assert_eq!(fixture.load_state().await, saved_before);
  assert!(
    fixture
      .writes()
      .iter()
      .any(|c| matches!(c, Change::Create(n) if n.key.name() == OTHER))
  );

  store.reject_saves(false);
  let (recovered, state) = fixture.cycle(&mut controller).await;
  assert_warning(&recovered, &[&format!("Previous deletion of {HOME}")]);
  assert!(state.pending_deletions().is_empty());
  assert_eq!(result(&recovered, OTHER).adopted(), Some(OTHER));

  // Part 2: uncommitted write error from a failed save does not leak into non-refresh poll.
  let fixture = Fixture::new().await;
  let store = fixture.save_failure_store();
  let mut controller = fixture
    .start_with_store(store.clone(), applying(), [Decl::cli(HOME)])
    .await;
  fixture.cycle(&mut controller).await;

  fixture.set_address(OLD_ADDRESS);
  fixture.refuse(HOME, Refusal::InvalidSetting);
  store.reject_saves(true);
  expect_storage(controller.poll(false).await);

  fixture.set_address(ADDRESS);
  fixture.accept(HOME);
  store.reject_saves(false);
  let quiet = controller.poll(false).await.unwrap();
  assert!(quiet.errors().is_empty(), "{:?}", quiet.errors());
}

#[tokio::test]
async fn append_history_failure_warns_and_retains_saved_state() {
  let fixture = Fixture::new().await;
  let store = fixture.save_failure_store();
  store.reject_history(true);
  let mut controller = fixture
    .start_with_store(store, applying(), [Decl::cli(HOME)])
    .await;

  let report = controller.sync().await.unwrap();
  assert_applied(&report, HOME, RecordAction::Create);
  assert_warning(&report, &["not recorded in the history"]);
  assert!(
    fixture
      .load_state()
      .await
      .managed()
      .contains_key(&key(HOME))
  );
  assert!(fixture.raw_history().await.is_empty());
}

#[tokio::test]
async fn a_user_fixable_delete_failure_is_reported_as_a_user_error() {
  let fixture = Fixture::new().await;
  let mut controller = fixture.created_by_annotation(Some(false)).await;
  fixture.refuse(HOME, Refusal::Denied);
  fixture.clear_annotations();

  let failed = controller.poll(false).await.unwrap();
  assert_failed_write(&failed, HOME, RecordAction::Delete);
  assert_user_error(
    &failed,
    &[HOME, "delete", "controlled-provider", "access denied"],
  );
  assert_eq!(failed.errors()[0].key(), Some(&key(HOME)));

  // Waiting for refresh keeps the error visible without resending the delete.
  let waiting = controller.poll(false).await.unwrap();
  assert_eq!(fixture.deletes(), 1);
  assert_eq!(user_errors(&waiting), user_errors(&failed));
}

#[tokio::test]
async fn a_failed_deletion_waits_for_provider_refresh_before_retrying() {
  let fixture = Fixture::new().await;
  let store = fixture.save_failure_store();
  fixture.set_annotations([Decl::annotation(HOME).no_delete(false)]);
  let mut controller = fixture
    .start_with_store(store.clone(), applying(), NO_DECLS)
    .await;
  fixture.cycle(&mut controller).await;

  fixture.refuse(HOME, Refusal::Temporary);
  fixture.clear_annotations();
  let failed = controller.poll(false).await.unwrap();
  assert_failed_write(&failed, HOME, RecordAction::Delete);
  assert_eq!(fixture.deletes(), 1);
  let saved = fixture.load_state().await;
  let saves_after = store.save_count();
  assert_eq!(saved.pending_deletions()[&key(HOME)].failed_attempts(), 1);

  // Subsequent non-refresh poll neither retries nor rewrites the database.
  let waiting = controller.poll(false).await.unwrap();
  assert_eq!((fixture.deletes(), store.save_count()), (1, saves_after));
  assert_eq!(fixture.load_state().await, saved);
  assert_action(&waiting, HOME, RecordAction::Delete);
  assert_eq!(
    (
      result(&waiting, HOME).change(),
      result(&waiting, HOME).write_status()
    ),
    (None, None)
  );

  // Periodic provider refresh retries and completes deletion.
  fixture.accept(HOME);
  let retried = controller.poll(true).await.unwrap();
  assert_eq!(fixture.deletes(), 2);
  assert_applied(&retried, HOME, RecordAction::Delete);
  let final_state = fixture.load_state().await;
  assert!(final_state.pending_deletions().is_empty() && final_state.managed().is_empty());
}

#[tokio::test]
async fn a_waiting_failed_deletion_is_cancelled_immediately_by_redeclaration_or_router_failure() {
  // Case 1: re-declaring cancels immediately on a non-refresh poll.
  let fixture = Fixture::new().await;
  let mut controller = fixture.created_by_annotation(Some(false)).await;
  fixture.refuse(HOME, Refusal::Temporary);
  fixture.clear_annotations();
  controller.poll(false).await.unwrap();
  assert_eq!(fixture.deletes(), 1);

  fixture.accept(HOME);
  fixture.set_annotations([Decl::annotation(HOME).no_delete(false)]);
  let redeclared = controller.poll(false).await.unwrap();
  assert_eq!(fixture.deletes(), 1);
  assert_ne!(result(&redeclared, HOME).action(), RecordAction::Delete);
  assert!(fixture.load_state().await.pending_deletions().is_empty());

  // Case 2: RouterOS read failure cancels immediately and clears the user error.
  let fixture = Fixture::new().await;
  let mut controller = fixture.created_by_annotation(Some(false)).await;
  fixture.refuse(HOME, Refusal::Denied);
  fixture.clear_annotations();
  assert!(!controller.poll(false).await.unwrap().errors().is_empty());
  assert_eq!(fixture.deletes(), 1);

  fixture.fail_addresses("router offline");
  let cancelled = controller.poll(false).await.unwrap();
  assert_eq!(fixture.deletes(), 1);
  assert!(cancelled.errors().is_empty(), "{:?}", cancelled.errors());
  assert_warning(&cancelled, &["pending deletion", "cancelled"]);
  assert!(fixture.load_state().await.pending_deletions().is_empty());
}
