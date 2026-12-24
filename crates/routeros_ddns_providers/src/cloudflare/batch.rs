//! Cloudflare per-zone batch preparation, response matching, execution, and
//! sequential fallback helpers.

use super::api::{CFBatchResult, CFRecordResponse, CFZone};
use super::client::CloudFlareClient;
use super::errors::DNSClientError;
use super::request::{create_body, patch_body, record_from, split_id};
use super::wire::{classify, duplicate, emit_local_write_error};
use reqwest::Method;
use reqwest::header::HeaderMap;
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{Change, ChangeOutcome, Provider, ProviderError, RecordId};
use routeros_ddns::telemetry;
use routeros_ddns::validators;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use tracing::Instrument;
use tracing::field::Empty;

/// One delete entry queued for a zone batch, with its original index and record identifier.
struct BatchDelete<'a> {
  index: usize,
  record_id: &'a str,
  body: Value,
}

/// One patch entry queued for a zone batch, with its original index and record identifier.
struct BatchPatch<'a> {
  index: usize,
  record_id: &'a str,
  body: Value,
}

/// One create entry queued for a zone batch, with its original index and normalized DNS name.
struct BatchPost<'a> {
  index: usize,
  key: &'a RecordKey,
  normalized_name: String,
  body: Value,
}

/// Validated changes ready to be sent in one `/zones/{zone_id}/dns_records/batch` call.
pub(super) struct PreparedBatch<'a> {
  deletes: Vec<BatchDelete<'a>>,
  patches: Vec<BatchPatch<'a>>,
  posts: Vec<BatchPost<'a>>,
  /// Indices of the valid changes included in this batch, in caller order.
  indices: Vec<usize>,
}

/// Borrowing view of a [`PreparedBatch`] serialized directly as JSON without
/// cloning any inner [`Value`] payloads.
#[derive(Serialize)]
struct BatchRequestBody<'a> {
  deletes: Vec<&'a Value>,
  patches: Vec<&'a Value>,
  posts: Vec<&'a Value>,
}

impl PreparedBatch<'_> {
  fn is_empty(&self) -> bool {
    self.indices.is_empty()
  }

  fn request_body(&self) -> BatchRequestBody<'_> {
    BatchRequestBody {
      deletes: self.deletes.iter().map(|item| &item.body).collect(),
      patches: self.patches.iter().map(|item| &item.body).collect(),
      posts: self.posts.iter().map(|item| &item.body).collect(),
    }
  }
}

/// Changes that belong to one Cloudflare zone and can be submitted in one batch.
pub(super) struct ZoneGroup<'a> {
  zone: CFZone,
  headers: &'a HeaderMap,
  indices: Vec<usize>,
}

/// How [`CloudFlareClient::apply_change`] resolves the zone for a [`Change::Create`].
pub(super) enum CreateTarget<'a> {
  /// Reuse a zone and credentials already resolved for this batch.
  Resolved {
    zone: &'a CFZone,
    headers: &'a HeaderMap,
  },
  /// Look up the zone on demand, sharing a cache across changes in the call.
  Discover(&'a mut BTreeMap<String, Option<CFZone>>),
}

/// Build the batch payload for one zone, recording any per-change build error
/// directly on its outcome slot (and on a failed `rosddns.provider.write` span)
/// without aborting the valid changes in that zone.
fn prepare_zone_batch<'a>(
  zone_name: &str,
  changes: &'a [Change],
  indices: &[usize],
  outcomes: &mut [Option<ChangeOutcome>],
) -> PreparedBatch<'a> {
  let (mut deletes, mut patches, mut posts) = (Vec::new(), Vec::new(), Vec::new());
  let mut batch_indices = Vec::with_capacity(indices.len());
  for &index in indices {
    match &changes[index] {
      Change::Delete(id) => match split_id(id) {
        Ok((_, record_id)) => {
          deletes.push(BatchDelete {
            index,
            record_id,
            body: serde_json::json!({"id": record_id}),
          });
          batch_indices.push(index);
        }
        Err(error) => {
          emit_local_write_error("delete", zone_name, None, &error);
          outcomes[index] = Some(Err(error));
        }
      },
      Change::Update(id, change) => match prepare_patch(id, change) {
        Ok((record_id, body)) => {
          patches.push(BatchPatch {
            index,
            record_id,
            body,
          });
          batch_indices.push(index);
        }
        Err(error) => {
          emit_local_write_error("update", zone_name, None, &error);
          outcomes[index] = Some(Err(error));
        }
      },
      Change::Create(record) => match prepare_post(record) {
        Ok((normalized_name, body)) => {
          posts.push(BatchPost {
            index,
            key: &record.key,
            normalized_name,
            body,
          });
          batch_indices.push(index);
        }
        Err(error) => {
          emit_local_write_error("create", zone_name, Some(record.key.name()), &error);
          outcomes[index] = Some(Err(error));
        }
      },
    }
  }
  PreparedBatch {
    deletes,
    patches,
    posts,
    indices: batch_indices,
  }
}

fn prepare_patch<'a>(
  id: &'a RecordId,
  change: &routeros_ddns::provider::RecordChange,
) -> Result<(&'a str, Value), ProviderError> {
  let (_, record_id) = split_id(id)?;
  let mut body = patch_body(change)?;
  body.insert("id".into(), record_id.into());
  Ok((record_id, Value::Object(body)))
}

fn prepare_post(
  record: &routeros_ddns::provider::NewRecord,
) -> Result<(String, Value), ProviderError> {
  let body = create_body(record)?;
  let normalized_name = validators::domains::normalize_domain(record.key.name()).map_err(|_| {
    ProviderError::InvalidRequest {
      detail: format!("Invalid Cloudflare record name: {}", record.key.name()),
    }
  })?;
  Ok((normalized_name, body))
}

fn batch_mismatch(reason: &str) -> ProviderError {
  ProviderError::Other(
    format!("Cloudflare batch result does not match the request: {reason}").into(),
  )
}

/// Match a Cloudflare batch response back to the requested changes by record
/// identity (identifier for deletes and patches, normalized name for posts).
///
/// Any length mismatch, missing expected entry, duplicate entry, or invalid
/// identifier/name fails the whole batch cleanly without cross-wiring any record.
fn decode_batch_result(
  zone_id: &str,
  batch: &PreparedBatch<'_>,
  result: &CFBatchResult,
) -> Result<Vec<(usize, ChangeOutcome)>, ProviderError> {
  if result.deletes.len() != batch.deletes.len()
    || result.patches.len() != batch.patches.len()
    || result.posts.len() != batch.posts.len()
  {
    return Err(batch_mismatch("response counts differ from the request"));
  }

  let mut decoded = Vec::with_capacity(batch.indices.len());
  decode_batch_deletes(&batch.deletes, &result.deletes, &mut decoded)?;
  decode_batch_patches(zone_id, &batch.patches, &result.patches, &mut decoded)?;
  decode_batch_posts(zone_id, &batch.posts, &result.posts, &mut decoded)?;
  Ok(decoded)
}

/// Verify returned delete identifiers whenever Cloudflare includes them and
/// append one `Ok(None)` outcome per requested delete.
fn decode_batch_deletes(
  expected: &[BatchDelete<'_>],
  returned: &[super::api::CFDeleted],
  decoded: &mut Vec<(usize, ChangeOutcome)>,
) -> Result<(), ProviderError> {
  if returned.iter().any(|deleted| deleted.id.is_some()) {
    let mut returned_ids: BTreeSet<&str> = BTreeSet::new();
    for deleted in returned {
      let Some(id) = deleted.id.as_deref().filter(|id| !id.is_empty()) else {
        return Err(batch_mismatch(
          "missing or empty record identifier in deletes",
        ));
      };
      if !returned_ids.insert(id) {
        return Err(batch_mismatch("duplicate record identifier in deletes"));
      }
    }
    for item in expected {
      if !returned_ids.remove(item.record_id) {
        return Err(batch_mismatch(
          "missing expected record identifier in deletes",
        ));
      }
    }
    if !returned_ids.is_empty() {
      return Err(batch_mismatch("unexpected record identifier in deletes"));
    }
  }
  for item in expected {
    decoded.push((item.index, Ok(None)));
  }
  Ok(())
}

/// Match patched records by record identifier rather than array position.
fn decode_batch_patches(
  zone_id: &str,
  expected: &[BatchPatch<'_>],
  returned: &[CFRecordResponse],
  decoded: &mut Vec<(usize, ChangeOutcome)>,
) -> Result<(), ProviderError> {
  let mut returned_patches: BTreeMap<&str, &CFRecordResponse> = BTreeMap::new();
  for record in returned {
    if record.id().is_empty() || returned_patches.insert(record.id(), record).is_some() {
      return Err(batch_mismatch(
        "missing or duplicate record identifier in patches",
      ));
    }
  }
  for item in expected {
    let Some(record) = returned_patches.remove(item.record_id) else {
      return Err(batch_mismatch(
        "missing expected record identifier in patches",
      ));
    };
    let normalized = validators::domains::normalize_domain(record.name())
      .map_err(|_| batch_mismatch("invalid record name in patches"))?;
    let key = RecordKey::new(normalized, 4);
    decoded.push((item.index, record_from(zone_id, &key, record).map(Some)));
  }
  if !returned_patches.is_empty() {
    return Err(batch_mismatch("unexpected record identifier in patches"));
  }
  Ok(())
}

/// Match created records by normalized DNS name and verify every returned
/// identifier is present and unique so managed IDs cannot be cross-wired.
fn decode_batch_posts(
  zone_id: &str,
  expected: &[BatchPost<'_>],
  returned: &[CFRecordResponse],
  decoded: &mut Vec<(usize, ChangeOutcome)>,
) -> Result<(), ProviderError> {
  let mut returned_posts: BTreeMap<String, &CFRecordResponse> = BTreeMap::new();
  let mut post_ids: BTreeSet<&str> = BTreeSet::new();
  for record in returned {
    if record.id().is_empty() || !post_ids.insert(record.id()) {
      return Err(batch_mismatch(
        "missing or duplicate record identifier in posts",
      ));
    }
    let normalized = validators::domains::normalize_domain(record.name())
      .map_err(|_| batch_mismatch("invalid record name in posts"))?;
    if returned_posts.insert(normalized, record).is_some() {
      return Err(batch_mismatch("duplicate record name in posts"));
    }
  }
  for item in expected {
    let Some(record) = returned_posts.remove(&item.normalized_name) else {
      return Err(batch_mismatch("missing expected record name in posts"));
    };
    decoded.push((item.index, record_from(zone_id, item.key, record).map(Some)));
  }
  if !returned_posts.is_empty() {
    return Err(batch_mismatch("unexpected record name in posts"));
  }
  Ok(())
}

impl CloudFlareClient {
  /// Execute one change as an individual API request.
  ///
  /// Both sequential fallback and per-change batch recovery reuse this helper so
  /// creates, updates, and deletes follow one consistent execution path.
  pub(super) async fn apply_change(
    &self,
    change: &Change,
    create_target: &mut CreateTarget<'_>,
  ) -> ChangeOutcome {
    match change {
      Change::Create(record) => match create_target {
        CreateTarget::Resolved { zone, headers } => {
          self.create_in_zone(record, zone, headers).await.map(Some)
        }
        CreateTarget::Discover(zone_cache) => {
          self.create_with_cache(record, zone_cache).await.map(Some)
        }
      },
      Change::Update(id, change) => self.update(id, change).await.map(Some),
      Change::Delete(id) => self.delete(id).await.map(|()| None),
    }
  }

  /// Run each change as its own request in caller order, sharing `zone_cache`
  /// across creates in the same zone.
  pub(super) async fn apply_sequential(
    &self,
    changes: &[Change],
    zone_cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> Vec<ChangeOutcome> {
    let mut target = CreateTarget::Discover(zone_cache);
    let mut outcomes = Vec::with_capacity(changes.len());
    for change in changes {
      outcomes.push(self.apply_change(change, &mut target).await);
    }
    outcomes
  }

  /// Group `changes` by Cloudflare zone when batching is safe.
  ///
  /// Cloudflare executes a batch as deletes, then patches, then posts regardless
  /// of caller order. Returns `None` when a record identifier appears twice, a
  /// created record name appears twice, or any change's zone cannot be resolved,
  /// signalling that `apply` must fall back to sequential execution.
  pub(super) async fn group_batch_zones<'a>(
    &'a self,
    changes: &[Change],
    zone_cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> Option<Vec<ZoneGroup<'a>>> {
    let mut seen_ids: BTreeSet<&RecordId> = BTreeSet::new();
    let mut seen_create_names = BTreeSet::new();
    let mut zones: BTreeMap<String, ZoneGroup<'a>> = BTreeMap::new();

    for (index, change) in changes.iter().enumerate() {
      let (zone, headers) = match change {
        Change::Create(record) => {
          if let Ok(normalized) = validators::domains::normalize_domain(record.key.name())
            && !seen_create_names.insert(normalized)
          {
            return None;
          }
          self.zone_for_new(&record.key, zone_cache).await.ok()?
        }
        Change::Update(id, _) | Change::Delete(id) => {
          if !seen_ids.insert(id) {
            return None;
          }
          let (zone_id, _) = split_id(id).ok()?;
          let (name, headers) = self.zone_access(zone_id).ok()?;
          (
            CFZone {
              id: zone_id.into(),
              name,
            },
            headers,
          )
        }
      };
      zones
        .entry(zone.id.clone())
        .or_insert_with(|| ZoneGroup {
          zone,
          headers,
          indices: Vec::new(),
        })
        .indices
        .push(index);
    }

    Some(zones.into_values().collect())
  }

  /// Prepare and send one zone's batch request, falling back to per-change
  /// requests on HTTP 400, 404, or 422 so one refused or deleted record does
  /// not fail the remaining healthy changes in that zone.
  pub(super) async fn execute_zone_batch(
    &self,
    group: ZoneGroup<'_>,
    changes: &[Change],
    outcomes: &mut [Option<ChangeOutcome>],
  ) -> Result<(), ProviderError> {
    // 1. Validate each change locally so one invalid setting fails only its own
    //    slot while healthy changes in the same zone still run as a batch.
    let batch = prepare_zone_batch(&group.zone.name, changes, &group.indices, outcomes);
    if batch.is_empty() {
      return Ok(());
    }

    // 2. Open the zone batch span and send the batch request.
    let body = batch.request_body();
    let span = tracing::info_span!(
      "rosddns.provider.batch",
      rosddns.zone = group.zone.name.as_str(),
      rosddns.change.creates = telemetry::count(batch.posts.len()),
      rosddns.change.updates = telemetry::count(batch.patches.len()),
      rosddns.change.deletes = telemetry::count(batch.deletes.len()),
      error.type = Empty,
      otel.status_code = Empty,
    );
    let url = match self.records_url(&group.zone.id, &["batch"]) {
      Ok(url) => url,
      Err(error) => {
        telemetry::record_error(&span, telemetry::provider_error_type(&error));
        return Err(error);
      }
    };

    // 3. Match returned records by identity, or recover on refusal/failure.
    match self
      .send::<CFBatchResult, _>(Method::POST, url, group.headers, Some(&body))
      .instrument(span.clone())
      .await
    {
      Ok(result) => match decode_batch_result(&group.zone.id, &batch, &result) {
        Ok(decoded) => {
          for (index, outcome) in decoded {
            outcomes[index] = Some(outcome);
          }
        }
        Err(error) => {
          telemetry::record_error(&span, "invalid_response");
          for &index in &batch.indices {
            outcomes[index] = Some(Err(duplicate(&error)));
          }
        }
      },
      // A 400/422 refusal is usually one bad value, and a 404 means at least
      // one referenced record was deleted externally. Cloudflare applied
      // nothing, so replay the valid batch changes one by one inside this span.
      Err(DNSClientError::BadStatusCode { status_code, .. })
        if matches!(status_code.as_u16(), 400 | 404 | 422) =>
      {
        telemetry::record_error(&span, status_code.as_str());
        async {
          let mut target = CreateTarget::Resolved {
            zone: &group.zone,
            headers: group.headers,
          };
          for &index in &batch.indices {
            outcomes[index] = Some(self.apply_change(&changes[index], &mut target).await);
          }
        }
        .instrument(span.clone())
        .await;
      }
      Err(error) => {
        let error = classify(error, Some(&group.zone.name));
        telemetry::record_error(&span, telemetry::provider_error_type(&error));
        for &index in &batch.indices {
          outcomes[index] = Some(Err(duplicate(&error)));
        }
      }
    }
    Ok(())
  }
}
