//! Declaration validation, cross-source merging, sorting, and request-budget checks.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::time::Duration;

use super::diff;
use super::model::Subdomain;
use super::report::UserError;
use super::state::{Declaration, DesiredRecord, RecordKey, Source};
use super::{CycleOptions, OverlapPolicy};
use crate::provider::{Change, Provider, RequestPlan};

/// A declaration the provider refused, for example an unknown setting key.
///
/// Its record is reported as blocked with this message, and the other records
/// go on; see [`super::DDNSController::with_invalid_inputs`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidDeclaration {
  /// Record the declaration named.
  pub key: RecordKey,
  /// Interface the declaration named.
  pub interface: String,
  /// Where the declaration came from.
  pub source: Source,
  /// Why it was refused, naming the provider.
  pub message: String,
}

/// Check parsed declarations against the provider, keeping the refused ones apart.
///
/// Callers outside the library (for example `rosddns` for CLI and environment
/// mappings) use the same rules through [`Declaration::from_subdomain`].
#[must_use]
pub fn declarations_for(
  subdomains: &[Subdomain],
  provider: &impl Provider,
) -> (Vec<Declaration>, Vec<InvalidDeclaration>) {
  let mut declarations = Vec::with_capacity(subdomains.len());
  let mut invalid = Vec::new();
  for subdomain in subdomains {
    match Declaration::from_subdomain(subdomain, provider) {
      Ok(declaration) => declarations.push(declaration),
      Err(message) => invalid.push(InvalidDeclaration {
        key: RecordKey::new(subdomain.name(), 4),
        interface: subdomain.interface().into(),
        source: subdomain.source(),
        message,
      }),
    }
  }
  (declarations, invalid)
}

/// Check that reading `names` from `provider` and applying `writes` every
/// `interval` fits every request limit the provider declares
/// ([`Provider::request_budget`]).
///
/// One cycle costs [`Provider::estimate_requests`] for those names and writes.
/// Over a limit's window that is `cost * per / interval` requests on average;
/// when that exceeds the limit, every window is throttled and the cycles never
/// keep up, so the cycle is refused. The error states the shortest interval that
/// fits: `cost * per / requests`, rounded up to the millisecond. Integer
/// arithmetic only.
///
/// The controller passes the worst case as `writes` when it applies changes:
/// every declared name written in the same cycle. Whether a cycle writes
/// depends on the addresses and records it finds, so only the worst case can
/// be checked at startup; then no later cycle is refused because of its
/// writes. A write the provider keeps refusing is attempted again after every
/// read, so writes can repeat at the read interval.
pub fn check_request_budget(
  provider: &impl Provider,
  names: &[RecordKey],
  writes: &[Change],
  interval: Duration,
) -> Result<(), String> {
  let cost = provider.estimate_requests(&RequestPlan {
    reads: names,
    writes,
  });
  if cost == 0 {
    return Ok(());
  }
  let cycle = if writes.is_empty() {
    format!("one read of {} records", names.len())
  } else {
    format!(
      "one cycle that reads {} records and applies {} changes",
      names.len(),
      writes.len()
    )
  };
  let mut errors = Vec::new();
  for limit in provider.request_budget() {
    let requests = u128::from(limit.requests.get());
    let per = limit.per.as_nanos();
    let cost = u128::from(cost);
    if cost * per <= requests * interval.as_nanos().max(1) {
      continue;
    }
    let needed = (cost * per).div_ceil(interval.as_nanos().max(1));
    let minimum_ms = (cost * per).div_ceil(requests * 1_000_000);
    let minimum = Duration::from_millis(u64::try_from(minimum_ms).unwrap_or(u64::MAX));
    errors.push(format!(
      "{cycle} from provider {} costs {cost} requests; reading every {} needs about {needed} requests per {}, above its limit of {requests} per {}. The reads fit only when they run at most once every {}. Declare fewer records, or raise the provider's request limit if the provider really allows more",
      provider.name(),
      short_duration(interval),
      short_duration(limit.per),
      short_duration(limit.per),
      short_duration(minimum),
    ));
  }
  if errors.is_empty() {
    Ok(())
  } else {
    Err(format!(
      "The periodic provider reads exceed the request budget: {}",
      errors.join("; ")
    ))
  }
}

/// `5m`, `1s`, `1500ms`: the duration syntax of request limits.
fn short_duration(duration: Duration) -> String {
  let millis = duration.as_millis();
  if millis > 0 && millis.is_multiple_of(3_600_000) {
    format!("{}h", millis / 3_600_000)
  } else if millis > 0 && millis.is_multiple_of(60_000) {
    format!("{}m", millis / 60_000)
  } else if millis > 0 && millis.is_multiple_of(1_000) {
    format!("{}s", millis / 1_000)
  } else {
    format!("{millis}ms")
  }
}

/// The writes of the costliest cycle, for [`check_request_budget`]: a create
/// for every declared name, or none when the cycle does not apply changes.
/// The address is a placeholder; providers count requests, not values.
pub(crate) fn worst_case_writes<'a>(
  options: CycleOptions,
  declared: impl Iterator<Item = &'a RecordKey>,
) -> Vec<Change> {
  if !options.is_applying() {
    return Vec::new();
  }
  declared.map(diff::placeholder_create).collect()
}

/// Sorts declarations by key, source priority (Annotation > CLI > Env), and
/// interface so persisted state and report comparisons do not depend on map
/// iteration order.
pub(crate) fn sort_declarations(declarations: &mut [Declaration]) {
  declarations.sort_by(|a, b| {
    a.key
      .cmp(&b.key)
      .then_with(|| b.source.cmp(&a.source))
      .then_with(|| a.interface.cmp(&b.interface))
  });
}

/// Validates all declarations and merges them into one [`DesiredRecord`] per
/// normalized record key.
///
/// Each declaration is checked for IPv4 support, provider-accepted TTL values,
/// declared provider settings, duplicates within the same source, competing
/// router interfaces, and cross-source overlaps (according to
/// [`CycleOptions::overlap`]). Any declaration already refused by the provider
/// (`invalid_inputs` or `invalid_annotations`) is folded into the same per-key
/// problem list.
///
/// When cross-source merging is allowed, each explicitly supplied field is
/// chosen independently by source priority (`Annotation > CLI > Env`). Explicit
/// `false` and cleared text values (`""`) count as supplied values rather than
/// omissions; provider creation defaults are never copied into desired fields.
/// `NoDelete` defaults to `true` only after merging. The `address` entry in
/// [`DesiredRecord::sources`] records which declaration selected the interface;
/// the numeric IPv4 address is filled in later from the router snapshot.
///
/// A key with configuration problems still gets a [`DesiredRecord`], marked
/// blocked with `no_delete = true` and reported as [`UserError`]s so one bad
/// declaration never prevents reconciling unrelated records.
pub(crate) fn merge_declarations(
  declarations: &[Declaration],
  invalid_inputs: &[InvalidDeclaration],
  invalid_annotations: &[InvalidDeclaration],
  options: CycleOptions,
  provider: &impl Provider,
) -> (Vec<DesiredRecord>, Vec<String>, Vec<UserError>) {
  // 1. Validate each declaration against IPv4 and provider rules and group by key.
  let supported_settings: BTreeSet<&str> =
    provider.settings().iter().map(|spec| spec.key).collect();
  let mut groups: BTreeMap<&RecordKey, Vec<&Declaration>> = BTreeMap::new();
  let mut problems: BTreeMap<&RecordKey, Vec<String>> = BTreeMap::new();
  for declaration in declarations {
    validate_declaration(declaration, provider, &supported_settings, &mut problems);
    groups
      .entry(&declaration.key)
      .or_default()
      .push(declaration);
  }
  for refused in invalid_inputs.iter().chain(invalid_annotations) {
    problems
      .entry(&refused.key)
      .or_default()
      .push(refused.message.clone());
  }

  // 2. Validate per-key conflicts/overlaps and merge fields by source priority.
  let mut desired = Vec::with_capacity(groups.len());
  let mut warnings = Vec::new();
  let mut seen_keys: BTreeSet<&RecordKey> = BTreeSet::new();
  for (key, mut group) in groups {
    seen_keys.insert(key);
    desired.push(merge_key_group(
      key,
      &mut group,
      options,
      &mut problems,
      &mut warnings,
    ));
  }

  // 3. Keep keys whose only declarations were refused by the provider so they
  //    appear as blocked records instead of disappearing silently.
  for refused in invalid_inputs.iter().chain(invalid_annotations) {
    if seen_keys.insert(&refused.key) {
      desired.push(
        DesiredRecord::new(refused.key.clone(), refused.interface.clone()).with_sources(
          BTreeMap::from([
            ("interface".into(), refused.source),
            ("address".into(), refused.source),
          ]),
        ),
      );
    }
  }
  desired.sort_by(|a, b| a.key.cmp(&b.key));

  // 4. Mark any key with configuration problems as blocked and emit UserErrors.
  let mut errors = Vec::new();
  for record in &mut desired {
    if let Some(messages) = problems.remove(&record.key) {
      // Configuration-rejected declarations are never accepted, so they must not
      // lower `no_delete` to `false` and authorize a later deletion in
      // `plan_deletions`. Valid records blocked later only by runtime issues
      // (such as an unavailable interface address) keep their merged policy.
      record.no_delete = true;
      record.sources.remove("no_delete");
      record.blocked = Some(format!("Configuration error: {}", messages.join("; ")));
      errors.extend(messages.into_iter().map(|message| UserError {
        key: Some(record.key.clone()),
        message,
      }));
    }
  }
  (desired, warnings, errors)
}

/// Checks one declaration for IPv4 support, provider TTL validity, and
/// supported provider setting keys.
fn validate_declaration<'a>(
  declaration: &'a Declaration,
  provider: &impl Provider,
  supported_settings: &BTreeSet<&str>,
  problems: &mut BTreeMap<&'a RecordKey, Vec<String>>,
) {
  if declaration.key.ip_version != 4 {
    problems.entry(&declaration.key).or_default().push(format!(
      "{} uses unsupported IPv{}; this increment supports IPv4 only",
      declaration.key.name, declaration.key.ip_version
    ));
  }
  if let Some(ttl) = declaration.ttl
    && let Err(error) = provider.validate_ttl(ttl)
  {
    problems.entry(&declaration.key).or_default().push(format!(
      "Field ttl explicitly supplied by {} for {} is unsupported by provider {}: {error}",
      declaration.source,
      declaration.key.name,
      provider.name()
    ));
  }
  for field in declaration.settings.keys() {
    if !supported_settings.contains(field.as_str()) {
      problems.entry(&declaration.key).or_default().push(format!(
        "Field {field} explicitly supplied by {} for {} is unsupported by provider {}",
        declaration.source,
        declaration.key.name,
        provider.name()
      ));
    }
  }
}

/// Checks duplicates, competing interfaces, and cross-source overlap policy for
/// one record key, then merges explicitly supplied fields by source priority.
fn merge_key_group<'a>(
  key: &'a RecordKey,
  declarations: &mut [&'a Declaration],
  options: CycleOptions,
  problems: &mut BTreeMap<&'a RecordKey, Vec<String>>,
  warnings: &mut Vec<String>,
) -> DesiredRecord {
  declarations.sort_by_key(|declaration| Reverse(declaration.source));
  let first = declarations[0];
  let mut inputs: Option<String> = None;
  let mut sources = BTreeSet::new();
  for declaration in declarations.iter() {
    if !sources.insert(declaration.source) {
      let summary = inputs.get_or_insert_with(|| format_inputs(declarations));
      problems.entry(key).or_default().push(format!(
        "Duplicate declaration for {} IPv{} within source {}: {summary}",
        key.name, key.ip_version, declaration.source
      ));
    }
  }
  let competing = declarations
    .iter()
    .any(|declaration| declaration.interface != first.interface);
  if competing {
    let summary = inputs.get_or_insert_with(|| format_inputs(declarations));
    problems.entry(key).or_default().push(format!(
      "Competing interfaces for {} IPv{}: {summary}",
      key.name, key.ip_version
    ));
  }
  if sources.len() > 1 {
    let summary = inputs.get_or_insert_with(|| format_inputs(declarations));
    if options.overlap == OverlapPolicy::Reject {
      problems.entry(key).or_default().push(format!(
        "Overlapping declarations for {} IPv{}: {summary}; the overlap policy rejects cross-source overlaps",
        key.name, key.ip_version
      ));
    } else if !competing {
      // Competing interfaces are always an error, so nothing is merged then.
      warnings.push(format!(
        "Overlapping declarations for {} IPv{}: {summary}; merging explicitly supplied fields by Annotation > CLI > Env",
        key.name, key.ip_version
      ));
    }
  }
  let mut record = DesiredRecord {
    key: key.clone(),
    interface: first.interface.clone(),
    address: None,
    ttl: None,
    no_delete: true,
    settings: BTreeMap::new(),
    sources: BTreeMap::from([
      ("interface".into(), first.source),
      ("address".into(), first.source),
    ]),
    blocked: None,
  };
  for declaration in declarations.iter() {
    if record.ttl.is_none() && declaration.ttl.is_some() {
      record.ttl = declaration.ttl;
      record.sources.insert("ttl".into(), declaration.source);
    }
    for (field, value) in &declaration.settings {
      if !record.settings.contains_key(field) {
        record.settings.insert(field.clone(), value.clone());
        record.sources.insert(field.clone(), declaration.source);
      }
    }
    if !record.sources.contains_key("no_delete")
      && let Some(no_delete) = declaration.no_delete
    {
      record.no_delete = no_delete;
      record
        .sources
        .insert("no_delete".into(), declaration.source);
    }
  }
  record
}

/// Formats `source on interface, ...` into a single buffer when a conflict or
/// overlap diagnostic needs it.
fn format_inputs(declarations: &[&Declaration]) -> String {
  let mut summary = String::new();
  for (index, declaration) in declarations.iter().enumerate() {
    if index > 0 {
      summary.push_str(", ");
    }
    write!(
      summary,
      "{} on {}",
      declaration.source, declaration.interface
    )
    .expect("writing to String cannot fail");
  }
  summary
}
