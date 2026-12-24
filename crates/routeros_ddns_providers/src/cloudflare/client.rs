//! Cloudflare DNS client for exact-name A record reads and create, update,
//! delete, and batch writes.
//!
//! Authentication uses either a single global email and API key or per-zone
//! bearer tokens, never both. When using tokens, each requested record uses the
//! token whose configured zone is the longest matching DNS suffix for that
//! record name; if that token lacks access or its zone cannot be found, the
//! client does not fall back to another token. Zone IDs are looked up during
//! reads rather than during client construction, so temporary Cloudflare
//! visibility or network failures are retried on later polling cycles instead of
//! being cached as missing zones at startup.
//!
//! See [provider-read lifecycle](../../../../../../architecture.html#provider-reads)
//! and [transport limits](../../../../../../operator-guide.html#transport-security).

use super::api::{CFRecordResponse, CFZone};
use super::auth::CloudflareAuth;
use super::errors::{DNSClientError, DNSProviderError};
use super::request::{
  SETTINGS, create_body, parse_setting, patch_body, record_from, split_id, validate_ttl,
};
use super::wire::{
  classify, classify_write, emit_local_read_error, record_write_error, write_span,
};
use super::zones::zone_lookup_targets;
use super::{
  CLOUDFLARE_BASEURL, CLOUDFLARE_DEFAULT_TTL, PROVIDER_DISPLAY, PROVIDER_NAME, declared_limits,
};
use crate::http::{self, ClientBuildError, RequestGate};
use reqwest::header::HeaderMap;
use reqwest::{Client, Method, Url};
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{
  Change, ChangeOutcome, NewRecord, Provider, ProviderError, ProviderRecord, ReadResult,
  RecordChange, RecordId, RequestLimit, RequestLimits, RequestPlan, SettingSpec, SettingValue,
  WriteCheck,
};
use routeros_ddns::telemetry;
use routeros_ddns::transport::{TransportError, TransportPolicy};
use routeros_ddns::validators;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;
use tracing::Instrument;
use tracing::field::Empty;

/// Cloudflare v4 HTTP client; credentials remain in sensitive authentication headers.
pub struct CloudFlareClient {
  pub(super) inner: Client,
  pub(super) auth: CloudflareAuth,
  pub(super) zones_url: Url,
  /// Zone names by zone identifier, learned from zone lookups; chooses the token
  /// for updates and deletes, which know only the zone identifier.
  zone_names: Mutex<BTreeMap<String, String>>,
  /// Request limits, `Retry-After` blocks and retries for every request.
  pub(super) gate: RequestGate,
}

/// Each request's timeout. The 429 check also counts requests admitted this long
/// before a window, because they can still reach Cloudflare inside it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

impl CloudFlareClient {
  /// Build the client locally, without network discovery.
  ///
  /// `endpoint` defaults to Cloudflare's API base; a custom HTTP(S) base URL with a
  /// host is accepted for controlled fixtures, and its path is preserved. URL
  /// credentials, query and fragment are rejected. Endpoint validation is not a
  /// host allowlist: a custom endpoint receives the credentials.
  ///
  /// `transport` is checked against the endpoint before anything else (see
  /// [`TransportPolicy`]): an extra CA is added to the normal roots, unverified TLS
  /// keeps HTTPS, and plain HTTP needs [`TransportPolicy::Http`].
  ///
  /// <div class="warning">
  ///
  /// An `http://` endpoint sends the credentials without encryption, and
  /// [`TransportPolicy::Unverified`] lets anyone on the path impersonate Cloudflare.
  /// `rosddns` selects them only with `--allow-provider-http` or
  /// `--skip-provider-tls-verify`, and prints a warning.
  ///
  /// </div>
  ///
  /// Redirects are disabled and each request has a 30-second timeout. Requests
  /// respect Cloudflare's documented limits, `Retry-After` and a bounded retry
  /// policy; see [`Self::with_request_limits`] to change the limits.
  pub fn new(
    auth: CloudflareAuth,
    endpoint: Option<&str>,
    transport: TransportPolicy,
  ) -> Result<Self, DNSProviderError> {
    let endpoint = Url::parse(endpoint.unwrap_or(CLOUDFLARE_BASEURL))
      .map_err(|_| Self::build_error("Invalid dns.endpoint URL"))?;
    if !matches!(endpoint.scheme(), "https" | "http")
      || endpoint.host_str().is_none()
      || !endpoint.username().is_empty()
      || endpoint.password().is_some()
      || endpoint.query().is_some()
      || endpoint.fragment().is_some()
    {
      return Err(Self::build_error(
        "dns.endpoint must be an HTTP(S) base URL without credentials, query, or fragment",
      ));
    }
    // Refuse a forbidden transport before this client can send credentials.
    transport
      .validate_endpoint(&endpoint)
      .map_err(|error| match error {
        TransportError::HttpNotPermitted => Self::build_error(
          "The DNS provider endpoint uses http://, which sends provider credentials without TLS encryption; plain HTTP requires an explicit permission",
        ),
        error => Self::build_error(&error.to_string()),
      })?;
    let base = format!("{}/", endpoint.as_str().trim_end_matches('/'));
    let zones_url = Url::parse(&base)
      .and_then(|url| url.join("zones"))
      .map_err(|_| Self::build_error("Invalid dns.endpoint base path"))?;
    let inner = http::build_client(&transport, REQUEST_TIMEOUT).map_err(|error| match error {
      ClientBuildError::Transport(error) => Self::build_error(&error.to_string()),
      ClientBuildError::Http(error) => DNSProviderError::ClientBuildError {
        provider: "cloudflare".into(),
        error: DNSClientError::HTTPClientError(error),
      },
    })?;
    Ok(Self {
      inner,
      auth,
      zones_url,
      zone_names: Mutex::new(BTreeMap::new()),
      gate: RequestGate::new(
        PROVIDER_NAME,
        PROVIDER_DISPLAY,
        declared_limits(),
        &RequestLimits::Declared,
        REQUEST_TIMEOUT,
      )
      .map_err(|error| Self::build_error(&error))?,
    })
  }

  /// Replace the request limits, which default to Cloudflare's documented ones:
  /// 1,200 requests per 5 minutes per user or token and 200 per second per IP.
  ///
  /// Every request waits until it fits every limit in any sliding window, exactly;
  /// a limit only delays requests, it never fails them. [`RequestLimits::Off`]
  /// sends requests as fast as the cycle asks.
  ///
  /// <div class="warning">
  ///
  /// Whatever the choice, the client always honours HTTP 429 and `Retry-After`,
  /// and retries a temporary failure at most 3 times in total. Cloudflare counts
  /// the requests of every client of the same account, and this client sees only
  /// its own: when other tools use the account, choose a lower limit. An HTTP 429
  /// that our own count cannot explain is logged as a warning that says so.
  ///
  /// </div>
  pub fn with_request_limits(mut self, limits: RequestLimits) -> Result<Self, DNSProviderError> {
    self.gate = RequestGate::new(
      PROVIDER_NAME,
      PROVIDER_DISPLAY,
      declared_limits(),
      &limits,
      REQUEST_TIMEOUT,
    )
    .map_err(|error| Self::build_error(&error))?;
    Ok(self)
  }

  /// Keep configuration diagnostics static so malformed secret-bearing input is
  /// not echoed through a URL parser's error text.
  fn build_error(message: &str) -> DNSProviderError {
    DNSProviderError::ClientBuildError {
      provider: "cloudflare".into(),
      error: DNSClientError::ParseError(message.into()),
    }
  }

  /// Acquire the zone-name cache, recovering transparently from poison because
  /// every update is a single map insertion.
  pub(super) fn lock_zone_names(&self) -> MutexGuard<'_, BTreeMap<String, String>> {
    self
      .zone_names
      .lock()
      .unwrap_or_else(PoisonError::into_inner)
  }

  /// Send `POST /zones/{zone_id}/dns_records` with a validated body and decode
  /// the created record.
  async fn send_create(
    &self,
    zone: &CFZone,
    headers: &HeaderMap,
    key: &RecordKey,
    body: &Value,
  ) -> Result<ProviderRecord, ProviderError> {
    let url = self.records_url(&zone.id, &[])?;
    let created: CFRecordResponse = self
      .send(Method::POST, url, headers, Some(body))
      .await
      .map_err(|error| classify_write(error, Some(&zone.name), None))?;
    record_from(&zone.id, key, &created)
  }

  /// Create an A record while reusing `cache` for zone discovery.
  pub(super) async fn create_with_cache(
    &self,
    record: &NewRecord,
    cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> Result<ProviderRecord, ProviderError> {
    let span = write_span("create");
    span.record("rosddns.record.name", record.key.name());
    let result = async {
      let body = create_body(record)?;
      let (zone, headers) = self.zone_for_new(&record.key, cache).await?;
      span.record("rosddns.zone", zone.name.as_str());
      self.send_create(&zone, headers, &record.key, &body).await
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Create an A record in an already resolved zone without repeating zone discovery.
  pub(super) async fn create_in_zone(
    &self,
    record: &NewRecord,
    zone: &CFZone,
    headers: &HeaderMap,
  ) -> Result<ProviderRecord, ProviderError> {
    let span = write_span("create");
    span.record("rosddns.record.name", record.key.name());
    span.record("rosddns.zone", zone.name.as_str());
    let result = async {
      let body = create_body(record)?;
      self.send_create(zone, headers, &record.key, &body).await
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Count unique zone lookups that `name` may trigger inside an estimate, and
  /// return the unambiguous zone name when only one lookup target exists.
  fn estimate_zone_lookups<'a>(
    &'a self,
    name: &'a str,
    lookups: &mut BTreeSet<&'a str>,
    count: &mut usize,
  ) -> Option<&'a str> {
    let configured = match self.auth.for_name(name) {
      Ok((configured, _)) => configured,
      Err(_) => return None,
    };
    let mut single = None;
    let mut total = 0usize;
    for candidate in zone_lookup_targets(name, configured) {
      if total == 0 {
        single = Some(candidate);
      }
      total += 1;
      if lookups.insert(candidate) {
        *count += 1;
      }
    }
    // Only a token (or a two-label name) names the zone unambiguously.
    (total == 1).then_some(single).flatten()
  }
}

impl Provider for CloudFlareClient {
  fn name(&self) -> &str {
    super::PROVIDER_NAME
  }

  /// Reads the exact-name A records of each requested name.
  ///
  /// Names are grouped by the credential that covers them: the longest
  /// label-boundary token zone, or the global API key. Zones are looked up by
  /// name (`GET /zones?name=`), never listed. Each failure stays with the names it
  /// affects: a rejected token fails only the names in its zone, a name no
  /// credential covers fails as [`ProviderError::AccessDenied`], and the other
  /// names are still read. Multiple valid records for one name are all returned;
  /// the controller reports them as ambiguous instead of choosing one.
  async fn read(&self, names: &[RecordKey]) -> Result<ReadResult, ProviderError> {
    let mut result = ReadResult::default();
    let mut groups: BTreeMap<Option<&str>, (&HeaderMap, BTreeSet<RecordKey>)> = BTreeMap::new();

    // 1. Filter out unsupported IP versions and uncovered domains locally,
    //    grouping readable names by the credential that covers them.
    for key in names {
      if key.ip_version() != 4 {
        let error = ProviderError::InvalidRequest {
          detail: format!(
            "Cloudflare reads support IPv4 (A records) only: {}",
            key.name()
          ),
        };
        emit_local_read_error(key, &error);
        result.failures.insert(key.clone(), error);
        continue;
      }
      match self.auth.for_name(key.name()) {
        Ok((zone, headers)) => {
          groups
            .entry(zone)
            .or_insert_with(|| (headers, BTreeSet::new()))
            .1
            .insert(key.clone());
        }
        Err(error) => {
          let error = classify(error, None);
          emit_local_read_error(key, &error);
          result.failures.insert(key.clone(), error);
        }
      }
    }

    // 2. Read each credential group inside its zone span, sharing one zone
    //    lookup cache across all names in the group.
    for (configured, (headers, keys)) in groups {
      // One span per credential: a token covers one zone, the global API key
      // every zone, so its span has no zone.
      let zone_span = tracing::info_span!(
        "rosddns.provider.zone.read",
        rosddns.zone = configured,
        rosddns.record.count = telemetry::count(keys.len()),
      );
      async {
        let mut cache = BTreeMap::new();
        for key in keys {
          let span = tracing::info_span!(
            "rosddns.provider.record.read",
            rosddns.record.name = key.name(),
            rosddns.record.type = "A",
            rosddns.zone = Empty,
            error.type = Empty,
            otel.status_code = Empty,
          );
          let records = async {
            let zone = self
              .zone_for(key.name(), configured, headers, &mut cache)
              .await?;
            span.record("rosddns.zone", zone.name.as_str());
            self.records_for(&key, &zone, headers).await
          }
          .instrument(span.clone())
          .await;
          match records {
            Ok(records) => result.records.extend(records),
            Err(error) => {
              telemetry::record_error(&span, telemetry::provider_error_type(&error));
              result.failures.insert(key, error);
            }
          }
        }
      }
      .instrument(zone_span)
      .await;
    }
    Ok(result)
  }

  /// Create an A record with `POST /zones/{zone_id}/dns_records`.
  ///
  /// An omitted TTL lets Cloudflare apply its automatic TTL (1). Settings are
  /// `proxied` and `comment`; a cleared comment is left out, never sent empty.
  async fn create(&self, record: &NewRecord) -> Result<ProviderRecord, ProviderError> {
    let mut cache = BTreeMap::new();
    self.create_with_cache(record, &mut cache).await
  }

  /// Change only the given fields with `PATCH /zones/{zone_id}/dns_records/{id}`.
  ///
  /// `SettingChange::Remove` of `comment` sends `"comment": null`. A record that
  /// no longer exists (HTTP 404) returns [`ProviderError::NotFound`].
  async fn update(
    &self,
    id: &RecordId,
    change: &RecordChange,
  ) -> Result<ProviderRecord, ProviderError> {
    let span = write_span("update");
    let result = async {
      let (zone_id, record_id) = split_id(id)?;
      let body = Value::Object(patch_body(change)?);
      let (zone, headers) = self.zone_access(zone_id)?;
      span.record("rosddns.zone", zone.as_str());
      let url = self.records_url(zone_id, &[record_id])?;
      let updated: CFRecordResponse = self
        .send(Method::PATCH, url, headers, Some(&body))
        .await
        .map_err(|error| classify_write(error, Some(&zone), Some(id)))?;
      let key = RecordKey::new(updated.name().trim_end_matches('.'), 4);
      span.record("rosddns.record.name", key.name());
      record_from(zone_id, &key, &updated)
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Delete with `DELETE /zones/{zone_id}/dns_records/{id}`; HTTP 404 returns
  /// [`ProviderError::NotFound`], which the library treats as success.
  async fn delete(&self, id: &RecordId) -> Result<(), ProviderError> {
    let span = write_span("delete");
    let result = async {
      let (zone_id, record_id) = split_id(id)?;
      let (zone, headers) = self.zone_access(zone_id)?;
      span.record("rosddns.zone", zone.as_str());
      let url = self.records_url(zone_id, &[record_id])?;
      self
        .send::<Value, Value>(Method::DELETE, url, headers, None)
        .await
        .map_err(|error| classify_write(error, Some(&zone), Some(id)))?;
      Ok(())
    }
    .instrument(span.clone())
    .await;
    record_write_error(&span, &result);
    result
  }

  /// Apply changes with one `POST /zones/{zone_id}/dns_records/batch` per zone.
  ///
  /// <div class="warning">
  ///
  /// Cloudflare runs a batch in its own order: deletes, then patches, then posts,
  /// whatever the order of `changes`. A batch is used only when that order cannot
  /// change the result, that is when no record identifier appears twice, no
  /// created record name appears twice, and every new record's zone is known;
  /// otherwise the changes run one by one, in order.
  /// Cloudflare applies a batch all or nothing: when one change fails, none is
  /// applied, and the batch returns the first error. So that one refused value or
  /// externally deleted record does not fail every record of the zone, a batch
  /// refused with 400, 404 or 422 is sent again one change per request; each
  /// change then gets its own outcome (including `NotFound` for missing records),
  /// and the extra requests go through the limiter. Any other failed batch
  /// (401, 403, 429, 5xx, network) reports its error for each of its changes,
  /// and the library re-reads the affected names before writing again.
  ///
  /// </div>
  async fn apply(&self, changes: &[Change]) -> Result<Vec<ChangeOutcome>, ProviderError> {
    let mut zone_cache: BTreeMap<String, Option<CFZone>> = BTreeMap::new();

    // 1. Group changes by zone while checking that Cloudflare's batch order
    //    (deletes, then patches, then posts) cannot alter the result.
    let Some(zone_groups) = self.group_batch_zones(changes, &mut zone_cache).await else {
      // 2. Fall back to sequential execution when any duplicate ID/name or
      //    unresolved zone makes batching unsafe.
      return Ok(self.apply_sequential(changes, &mut zone_cache).await);
    };

    // 3. Prepare and submit one batch request per zone, recovering refused
    //    batches per change so one invalid or missing record does not fail others.
    let mut outcomes: Vec<Option<ChangeOutcome>> = changes.iter().map(|_| None).collect();
    for group in zone_groups {
      self
        .execute_zone_batch(group, changes, &mut outcomes)
        .await?;
    }

    // 4. Collect outcomes in caller order. Every index belonged to one zone
    //    group and received an outcome during preparation, decoding, or fallback.
    outcomes
      .into_iter()
      .map(|outcome| {
        outcome.ok_or_else(|| {
          ProviderError::Other("Cloudflare batch left a change without an outcome".into())
        })
      })
      .collect()
  }

  fn settings(&self) -> &[SettingSpec] {
    SETTINGS
  }

  /// Parse `proxied` as `true`/`false`, and check a `comment` against the
  /// limits every Cloudflare plan accepts.
  ///
  /// <div class="warning">
  ///
  /// A comment may have at most 100 characters, the Free-plan
  /// limit (paid plans allow 500), and no line break. The client cannot see the
  /// account's plan, so it applies the lowest limit to every account. To keep a
  /// longer comment on a paid plan, do not declare `comment`: undeclared settings
  /// are never changed.
  ///
  /// </div>
  fn parse_setting(&self, key: &str, raw: &str) -> Result<SettingValue, ProviderError> {
    parse_setting(key, raw)
  }

  /// Accept 1 ("automatic") or 60 to 86400 seconds.
  ///
  /// <div class="warning">
  ///
  /// Cloudflare allows 30 to 59 seconds only on Enterprise plans. The client
  /// cannot see the plan, so it refuses them on every account: a refused TTL is
  /// then a configuration error before the first request, not a write failure
  /// in every cycle.
  ///
  /// </div>
  fn validate_ttl(&self, ttl: u32) -> Result<(), ProviderError> {
    validate_ttl(ttl)
  }

  fn default_ttl(&self) -> Option<u32> {
    Some(CLOUDFLARE_DEFAULT_TTL)
  }

  /// Check, without a request, that a credential covers each name: a global API
  /// key covers every name; with tokens, a name outside every configured zone is
  /// [`ProviderError::AccessDenied`]. Rejected tokens and denied zones show up in
  /// the first read, with their own category.
  async fn check_credentials(
    &self,
    names: &[RecordKey],
  ) -> Result<BTreeMap<RecordKey, ProviderError>, ProviderError> {
    Ok(
      names
        .iter()
        .filter(|key| self.auth.for_name(key.name()).is_err())
        .map(|key| {
          (
            key.clone(),
            ProviderError::AccessDenied {
              zone: None,
              detail: format!(
                "no Cloudflare credentials are configured for a zone containing {}; add a `token:ZONE:TOKEN` entry for its zone to ROSDDNS_DNS_PROVIDER_CREDENTIALS",
                key.name()
              ),
            },
          )
        })
        .collect(),
    )
  }

  /// Cloudflare's documented limits, or the ones set with
  /// [`CloudFlareClient::with_request_limits`]; empty when the limiter is off.
  fn request_budget(&self) -> Vec<RequestLimit> {
    self.gate.limits()
  }

  /// Prove write access once per zone of `names` with the TXT record
  /// `_rosddns-write-check.<zone>`: read it; delete a leftover of an interrupted
  /// run; otherwise create it and delete it again.
  ///
  /// <div class="warning">
  ///
  /// This writes to every zone of the declared names at each start: one read and
  /// at most two writes per zone. Only that name is read or changed. A name
  /// whose zone cannot be found is left out: its reads already report why.
  ///
  /// </div>
  async fn check_writes(&self, names: &[RecordKey]) -> Result<WriteCheck, ProviderError> {
    self.check_writes_for(names).await
  }

  /// 20 seconds: with the declared 1,200 requests per 5 minutes, a cycle can
  /// then spend up to 80 requests.
  fn read_interval(&self) -> Duration {
    Duration::from_secs(20)
  }

  /// An upper bound of the requests `plan` sends, retries not included.
  ///
  /// - Each read costs one records request, plus one zone lookup per candidate zone
  ///   not looked up yet in the same plan: the configured zone of a token, or every
  ///   parent name for a global API key (the real read stops at the first match).
  /// - Writes cost one batch request per zone when [`Provider::apply`] can batch
  ///   them (no record identifier twice), otherwise one request per change; a new
  ///   record's zone lookups count like a read's, and a new record whose zone is
  ///   not known yet counts as a zone of its own.
  fn estimate_requests(&self, plan: &RequestPlan<'_>) -> u32 {
    let mut lookups: BTreeSet<&str> = BTreeSet::new();
    let mut count: usize = 0;

    // 1. Count exact-name record reads plus any new zone lookups they require.
    for key in plan.reads {
      self.estimate_zone_lookups(key.name(), &mut lookups, &mut count);
      count += 1;
    }

    // 2. Count write requests: one batch per distinct zone when batchable,
    //    otherwise one individual request per change.
    let mut ids: BTreeSet<&RecordId> = BTreeSet::new();
    let mut create_names = BTreeSet::new();
    let mut batchable = true;
    let mut zones = BTreeSet::new();
    for (index, change) in plan.writes.iter().enumerate() {
      match change {
        Change::Create(record) => {
          if let Ok(normalized) = validators::domains::normalize_domain(record.key.name()) {
            batchable &= create_names.insert(normalized);
          }
          let zone = self.estimate_zone_lookups(record.key.name(), &mut lookups, &mut count);
          zones.insert(zone.map_or_else(|| format!("new:{index}"), |zone| format!("name:{zone}")));
        }
        Change::Update(id, _) | Change::Delete(id) => {
          batchable &= ids.insert(id);
          let zone = split_id(id).map(|(zone, _)| zone).unwrap_or("");
          let name = self.lock_zone_names().get(zone).cloned();
          zones.insert(name.map_or_else(|| format!("id:{zone}"), |name| format!("name:{name}")));
        }
      }
    }
    count += if batchable {
      zones.len()
    } else {
      plan.writes.len()
    };
    u32::try_from(count).unwrap_or(u32::MAX)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use routeros_ddns::provider::SettingChange;

  #[derive(Clone, Debug)]
  struct RecordedSpan {
    name: &'static str,
    parent: Option<&'static str>,
    fields: BTreeMap<String, String>,
  }

  #[derive(Default)]
  struct FieldRecorder(BTreeMap<String, String>);

  impl tracing::field::Visit for FieldRecorder {
    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
      self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
      self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
      self.0.insert(field.name().to_string(), value.to_string());
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
      self
        .0
        .insert(field.name().to_string(), format!("{value:?}"));
    }
  }

  struct ActiveSpan {
    name: &'static str,
    parent: Option<&'static str>,
    refs: usize,
    recorder: FieldRecorder,
  }

  struct SpanCollector {
    next_id: std::sync::atomic::AtomicU64,
    active: Mutex<std::collections::HashMap<u64, ActiveSpan>>,
    stack: Mutex<Vec<u64>>,
    finished: std::sync::Arc<Mutex<Vec<RecordedSpan>>>,
  }

  impl SpanCollector {
    fn new() -> (Self, std::sync::Arc<Mutex<Vec<RecordedSpan>>>) {
      let finished = std::sync::Arc::new(Mutex::new(Vec::new()));
      (
        Self {
          next_id: std::sync::atomic::AtomicU64::new(1),
          active: Mutex::new(std::collections::HashMap::new()),
          stack: Mutex::new(Vec::new()),
          finished: std::sync::Arc::clone(&finished),
        },
        finished,
      )
    }
  }

  impl tracing::Subscriber for SpanCollector {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
      true
    }

    fn new_span(&self, attrs: &tracing::span::Attributes<'_>) -> tracing::span::Id {
      let id = self
        .next_id
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
      let mut recorder = FieldRecorder::default();
      attrs.record(&mut recorder);
      let parent_id = if let Some(parent) = attrs.parent() {
        Some(parent.into_u64())
      } else if attrs.is_contextual() {
        self.stack.lock().unwrap().last().copied()
      } else {
        None
      };
      let mut active = self.active.lock().unwrap();
      let parent = parent_id.and_then(|pid| active.get(&pid).map(|span| span.name));
      active.insert(
        id,
        ActiveSpan {
          name: attrs.metadata().name(),
          parent,
          refs: 1,
          recorder,
        },
      );
      tracing::span::Id::from_u64(id)
    }

    fn record(&self, span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
      if let Some(entry) = self.active.lock().unwrap().get_mut(&span.into_u64()) {
        values.record(&mut entry.recorder);
      }
    }

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, _event: &tracing::Event<'_>) {}

    fn enter(&self, span: &tracing::span::Id) {
      self.stack.lock().unwrap().push(span.into_u64());
    }

    fn exit(&self, span: &tracing::span::Id) {
      let mut stack = self.stack.lock().unwrap();
      if let Some(pos) = stack.iter().rposition(|&id| id == span.into_u64()) {
        stack.remove(pos);
      }
    }

    fn clone_span(&self, id: &tracing::span::Id) -> tracing::span::Id {
      if let Some(entry) = self.active.lock().unwrap().get_mut(&id.into_u64()) {
        entry.refs += 1;
      }
      id.clone()
    }

    fn try_close(&self, id: tracing::span::Id) -> bool {
      let mut active = self.active.lock().unwrap();
      let key = id.into_u64();
      if let Some(entry) = active.get_mut(&key) {
        entry.refs = entry.refs.saturating_sub(1);
        if entry.refs > 0 {
          return false;
        }
      }
      if let Some(entry) = active.remove(&key) {
        self.finished.lock().unwrap().push(RecordedSpan {
          name: entry.name,
          parent: entry.parent,
          fields: entry.recorder.0,
        });
      }
      true
    }
  }

  fn test_client(endpoint: &str) -> CloudFlareClient {
    CloudFlareClient::new(
      "token:test.example:unit-test-token".parse().unwrap(),
      Some(endpoint),
      TransportPolicy::Http,
    )
    .unwrap()
    .with_request_limits(RequestLimits::Off)
    .unwrap()
  }

  #[tokio::test]
  async fn local_read_and_write_validation_failures_record_error_spans() {
    let client = test_client("http://127.0.0.1:1/client/v4");
    client
      .lock_zone_names()
      .insert("zone-test".into(), "test.example".into());

    let (collector, finished) = SpanCollector::new();
    let _guard = tracing::subscriber::set_default(collector);

    // 1. Local read failures: unsupported IPv6 and uncovered domain.
    let read_result = client
      .read(&[
        RecordKey::new("v6.test.example", 6),
        RecordKey::new("other.unconfigured.example", 4),
      ])
      .await
      .unwrap();
    assert_eq!(read_result.failures.len(), 2);

    // 2. Local batch validation failure inside `apply` (invalid setting on an update).
    let outcomes = client
      .apply(&[Change::Update(
        RecordId::new("zone-test/rec-1"),
        RecordChange {
          settings: BTreeMap::from([(
            "tags".to_string(),
            SettingChange::Set(SettingValue::Text("bad".into())),
          )]),
          ..RecordChange::default()
        },
      )])
      .await
      .unwrap();
    assert!(matches!(
      outcomes[0],
      Err(ProviderError::InvalidSetting { .. })
    ));

    // 3. Direct update and delete with malformed record identifiers.
    assert!(matches!(
      client
        .update(&RecordId::new("malformed-id"), &RecordChange::default())
        .await,
      Err(ProviderError::InvalidRequest { .. })
    ));
    assert!(matches!(
      client.delete(&RecordId::new("malformed-id")).await,
      Err(ProviderError::InvalidRequest { .. })
    ));

    let spans = finished.lock().unwrap();
    let read_spans: Vec<&RecordedSpan> = spans
      .iter()
      .filter(|span| span.name == "rosddns.provider.record.read")
      .collect();
    assert_eq!(read_spans.len(), 2, "{spans:?}");
    assert_eq!(
      read_spans[0].fields.get("error.type").map(String::as_str),
      Some("invalid_request")
    );
    assert_eq!(
      read_spans[0]
        .fields
        .get("otel.status_code")
        .map(String::as_str),
      Some("error")
    );
    assert_eq!(
      read_spans[1].fields.get("error.type").map(String::as_str),
      Some("access_denied")
    );
    assert_eq!(
      read_spans[1]
        .fields
        .get("otel.status_code")
        .map(String::as_str),
      Some("error")
    );

    let write_spans: Vec<&RecordedSpan> = spans
      .iter()
      .filter(|span| span.name == "rosddns.provider.write")
      .collect();
    assert_eq!(write_spans.len(), 3, "{spans:?}");
    assert_eq!(
      write_spans[0].fields.get("error.type").map(String::as_str),
      Some("invalid_setting")
    );
    assert_eq!(
      write_spans[0]
        .fields
        .get("rosddns.zone")
        .map(String::as_str),
      Some("test.example")
    );
    assert_eq!(
      write_spans[0]
        .fields
        .get("otel.status_code")
        .map(String::as_str),
      Some("error")
    );
    for span in &write_spans[1..] {
      assert_eq!(
        span.fields.get("error.type").map(String::as_str),
        Some("invalid_request")
      );
      assert_eq!(
        span.fields.get("otel.status_code").map(String::as_str),
        Some("error")
      );
    }
  }

  #[tokio::test]
  async fn check_writes_runs_zone_lookup_inside_zone_span_and_records_errors() {
    use std::io::{BufRead, BufReader, Write};

    // One-shot server returning HTTP 401 on GET /client/v4/zones so zone_for
    // fails deterministically without retries.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
      let (mut stream, _) = listener.accept().unwrap();
      {
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        loop {
          line.clear();
          match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) if line == "\r\n" || line == "\n" => break,
            Ok(_) => {}
          }
        }
      }
      let body = b"{\"success\":false,\"errors\":[{\"code\":10000,\"message\":\"Auth error\"}]}";
      let response = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
      );
      stream.write_all(response.as_bytes()).unwrap();
      stream.write_all(body).unwrap();
      stream.flush().unwrap();
    });

    let client = test_client(&format!("http://{addr}/client/v4"));
    let (collector, finished) = SpanCollector::new();
    let _guard = tracing::subscriber::set_default(collector);

    let WriteCheck::Checked(failures) = client
      .check_writes(&[
        RecordKey::new("a.test.example", 4),
        RecordKey::new("b.uncovered.example", 4),
      ])
      .await
      .unwrap()
    else {
      panic!("Cloudflare supports check_writes");
    };
    server.join().unwrap();

    assert_eq!(failures.len(), 2);
    let spans = finished.lock().unwrap();
    let http_span = spans
      .iter()
      .find(|span| span.name == "http.client.request")
      .expect("zone lookup HTTP span");
    assert_eq!(
      http_span.parent,
      Some("rosddns.provider.zone.write_check"),
      "zone lookup HTTP span must run inside rosddns.provider.zone.write_check: {spans:?}"
    );

    let zone_spans: Vec<&RecordedSpan> = spans
      .iter()
      .filter(|span| span.name == "rosddns.provider.zone.write_check")
      .collect();
    assert_eq!(zone_spans.len(), 2, "{spans:?}");
    assert!(
      zone_spans.iter().any(|span| {
        span.fields.get("rosddns.zone").map(String::as_str) == Some("test.example")
          && span.fields.get("error.type").map(String::as_str) == Some("credentials_rejected")
          && span.fields.get("otel.status_code").map(String::as_str) == Some("error")
      }),
      "{zone_spans:?}"
    );
    assert!(
      zone_spans.iter().any(|span| {
        !span.fields.contains_key("rosddns.zone")
          && span.fields.get("error.type").map(String::as_str) == Some("access_denied")
          && span.fields.get("otel.status_code").map(String::as_str) == Some("error")
      }),
      "{zone_spans:?}"
    );
  }
}
