//! Cloudflare zone discovery, credential lookup, exact-name record reads, and
//! per-zone write-permission probing.

use super::api::{CFRecordResponse, CFZone};
use super::client::CloudFlareClient;
use super::request::record_from;
use super::wire::{classify, classify_write, clone_unit_result, duplicate};
use reqwest::Method;
use reqwest::header::HeaderMap;
use routeros_ddns::ddns::state::RecordKey;
use routeros_ddns::provider::{ProviderError, ProviderRecord, WriteCheck};
use routeros_ddns::telemetry;
use routeros_ddns::validators;
use serde_json::Value;
use std::collections::BTreeMap;
use tracing::Instrument;
use tracing::field::Empty;

/// First label of the write-check TXT record, `_rosddns-write-check.<zone>`.
const WRITE_CHECK_LABEL: &str = "_rosddns-write-check";

/// Text of the write-check TXT record.
const WRITE_CHECK_CONTENT: &str = "rosddns write check; safe to delete";

/// Zero-allocation iterator over candidate zone names to look up for a record.
pub(super) enum ZoneTargets<'a> {
  /// A per-zone API token pins the lookup to its single configured zone.
  Configured(Option<&'a str>),
  /// A global API key tries parent DNS suffixes with at least two labels.
  Suffixes(Option<&'a str>),
}

impl<'a> Iterator for ZoneTargets<'a> {
  type Item = &'a str;

  fn next(&mut self) -> Option<Self::Item> {
    match self {
      Self::Configured(zone) => zone.take(),
      Self::Suffixes(rest) => {
        let current = (*rest)?;
        if !current.contains('.') {
          *rest = None;
          return None;
        }
        *rest = current.split_once('.').map(|(_, tail)| tail);
        Some(current)
      }
    }
  }
}

/// Parent DNS names of `name` with at least two labels, from longest to shortest.
pub(super) fn zone_candidates(name: &str) -> ZoneTargets<'_> {
  ZoneTargets::Suffixes(Some(name))
}

/// Candidate zones to query for `name`: the configured token zone when known,
/// otherwise every parent suffix returned by [`zone_candidates`].
pub(super) fn zone_lookup_targets<'a>(
  name: &'a str,
  configured: Option<&'a str>,
) -> ZoneTargets<'a> {
  match configured {
    Some(zone) => ZoneTargets::Configured(Some(zone)),
    None => zone_candidates(name),
  }
}

impl CloudFlareClient {
  /// Look up one zone by its exact name; `None` when these credentials see no such zone.
  ///
  /// Uses `GET /zones?name=<zone>`. It never lists the account's zones (privacy rule
  /// of the provider contract), so a global API key costs one request per candidate.
  pub(super) async fn zone_by_name(
    &self,
    zone: &str,
    headers: &HeaderMap,
  ) -> Result<Option<CFZone>, ProviderError> {
    let mut url = self.zones_url.clone();
    url.query_pairs_mut().append_pair("name", zone);
    let zones: Vec<CFZone> = self
      .paginate(url, headers)
      .await
      .map_err(|error| classify(error, Some(zone)))?;
    let mut matching = Vec::new();
    for mut candidate in zones {
      candidate.name = validators::domains::normalize_domain(&candidate.name)
        .map_err(|_| ProviderError::Other("Cloudflare returned an invalid zone name".into()))?;
      if candidate.id.is_empty() {
        return Err(ProviderError::Other(
          "Cloudflare returned an empty zone ID".into(),
        ));
      }
      if candidate.name == zone {
        matching.push(candidate);
      }
    }
    let mut iter = matching.into_iter();
    match (iter.next(), iter.next()) {
      (None, _) => Ok(None),
      (Some(zone), None) => {
        self
          .lock_zone_names()
          .insert(zone.id.clone(), zone.name.clone());
        Ok(Some(zone))
      }
      (Some(_), Some(_)) => Err(ProviderError::Other(
        format!("Ambiguous Cloudflare zone {zone}").into(),
      )),
    }
  }

  /// Find the zone that contains `name`, trying the longest candidate first.
  ///
  /// With a token the zone is the configured one. With a global API key each
  /// parent name with at least two labels is looked up by name until one exists;
  /// `cache` keeps the answers of this operation, so names in one zone share lookups.
  pub(super) async fn zone_for(
    &self,
    name: &str,
    configured: Option<&str>,
    headers: &HeaderMap,
    cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> Result<CFZone, ProviderError> {
    for candidate in zone_lookup_targets(name, configured) {
      if !cache.contains_key(candidate) {
        let zone = self.zone_by_name(candidate, headers).await?;
        cache.insert(candidate.to_string(), zone);
      }
      if let Some(Some(zone)) = cache.get(candidate) {
        return Ok(zone.clone());
      }
    }
    Err(ProviderError::AccessDenied {
      zone: configured.map(str::to_string),
      detail: format!("no Cloudflare zone visible to these credentials contains {name}"),
    })
  }

  /// Zone and borrowed credentials for a new record's name, reusing `cache`
  /// across lookups within the same call.
  pub(super) async fn zone_for_new(
    &self,
    key: &RecordKey,
    cache: &mut BTreeMap<String, Option<CFZone>>,
  ) -> Result<(CFZone, &HeaderMap), ProviderError> {
    let (configured, headers) = self
      .auth
      .for_name(key.name())
      .map_err(|error| classify(error, None))?;
    let zone = self
      .zone_for(key.name(), configured, headers, cache)
      .await?;
    Ok((zone, headers))
  }

  /// Borrowed credentials and cached zone name for a zone identifier seen earlier.
  ///
  /// A global API key covers every zone. A token is chosen by zone name, which the
  /// client learns from zone lookups; an update or delete before any read or create
  /// in that zone therefore fails with [`ProviderError::AccessDenied`]. The library
  /// always reads a record before it changes it.
  pub(super) fn zone_access(&self, zone_id: &str) -> Result<(String, &HeaderMap), ProviderError> {
    let name = self.lock_zone_names().get(zone_id).cloned();
    let lookup = name.as_deref().unwrap_or("");
    match (self.auth.for_name(lookup), name) {
      (Ok((None, headers)), name) => Ok((name.unwrap_or_default(), headers)),
      (Ok((Some(_), headers)), Some(name)) => Ok((name, headers)),
      _ => Err(ProviderError::AccessDenied {
        zone: None,
        detail: format!("Cloudflare zone {zone_id} has not been looked up; read the record first"),
      }),
    }
  }

  /// Read the exact-name A records of one name in one zone.
  pub(super) async fn records_for(
    &self,
    key: &RecordKey,
    zone: &CFZone,
    headers: &HeaderMap,
  ) -> Result<Vec<ProviderRecord>, ProviderError> {
    let mut url = self.records_url(&zone.id, &[])?;
    url
      .query_pairs_mut()
      .append_pair("name.exact", key.name())
      .append_pair("type", "A")
      .append_pair("match", "all");
    let found: Vec<CFRecordResponse> = self
      .paginate(url, headers)
      .await
      .map_err(|error| classify(error, Some(&zone.name)))?;
    let mut records = Vec::new();
    for record in found {
      if record.r#type() != "A"
        || !record
          .name()
          .trim_end_matches('.')
          .eq_ignore_ascii_case(key.name())
      {
        continue;
      }
      records.push(record_from(&zone.id, key, &record)?);
    }
    Ok(records)
  }

  /// Probe write permission on one zone by creating (when absent) and deleting
  /// the TXT record `_rosddns-write-check.<zone>`.
  pub(super) async fn probe_zone_writes(
    &self,
    zone: &CFZone,
    headers: &HeaderMap,
  ) -> Result<(), ProviderError> {
    let name = format!("{WRITE_CHECK_LABEL}.{}", zone.name);
    let mut url = self.records_url(&zone.id, &[])?;
    url
      .query_pairs_mut()
      .append_pair("name.exact", &name)
      .append_pair("type", "TXT")
      .append_pair("match", "all");
    let found: Vec<CFRecordResponse> = self
      .paginate(url, headers)
      .await
      .map_err(|error| classify(error, Some(&zone.name)))?;
    let mut probes: Vec<String> = found
      .iter()
      .filter(|record| {
        record.r#type() == "TXT"
          && record
            .name()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&name)
      })
      .map(|record| record.id().to_string())
      .collect();
    if probes.is_empty() {
      let body = serde_json::json!({
        "type": "TXT",
        "name": name,
        "content": format!("\"{WRITE_CHECK_CONTENT}\""),
      });
      let url = self.records_url(&zone.id, &[])?;
      let created: CFRecordResponse = self
        .send(Method::POST, url, headers, Some(&body))
        .await
        .map_err(|error| classify_write(error, Some(&zone.name), None))?;
      probes.push(created.id().to_string());
    }
    for id in probes {
      let url = self.records_url(&zone.id, &[&id])?;
      self
        .send::<Value, Value>(Method::DELETE, url, headers, None)
        .await
        .map_err(|error| classify_write(error, Some(&zone.name), None))?;
    }
    Ok(())
  }

  /// Run [`Self::probe_zone_writes`] at most once per zone identifier, reusing
  /// the cached outcome for later names in the same zone.
  async fn check_zone_writes_cached(
    &self,
    zone: &CFZone,
    headers: &HeaderMap,
    checked_zones: &mut BTreeMap<String, Result<(), ProviderError>>,
  ) -> Result<(), ProviderError> {
    if let Some(previous) = checked_zones.get(&zone.id) {
      return clone_unit_result(previous);
    }
    let result = self.probe_zone_writes(zone, headers).await;
    checked_zones.insert(zone.id.clone(), clone_unit_result(&result));
    result
  }

  /// Prove write access once per zone of `names`; see
  /// [`routeros_ddns::provider::Provider::check_writes`].
  pub(super) async fn check_writes_for(
    &self,
    names: &[RecordKey],
  ) -> Result<WriteCheck, ProviderError> {
    let mut failures = BTreeMap::new();
    let mut token_groups: BTreeMap<&str, (&HeaderMap, Vec<RecordKey>)> = BTreeMap::new();
    let mut global_keys: Option<(&HeaderMap, Vec<RecordKey>)> = None;

    // 1. Group names by credential so local auth failures and network lookups
    //    each record their outcome inside a `rosddns.provider.zone.write_check` span.
    for key in names {
      match self.auth.for_name(key.name()) {
        Ok((Some(configured), headers)) => {
          token_groups
            .entry(configured)
            .or_insert_with(|| (headers, Vec::new()))
            .1
            .push(key.clone());
        }
        Ok((None, headers)) => {
          global_keys
            .get_or_insert_with(|| (headers, Vec::new()))
            .1
            .push(key.clone());
        }
        Err(error) => {
          let error = classify(error, None);
          let span = tracing::info_span!(
            "rosddns.provider.zone.write_check",
            rosddns.zone = Empty,
            error.type = Empty,
            otel.status_code = Empty,
          );
          span.in_scope(|| telemetry::record_error(&span, telemetry::provider_error_type(&error)));
          failures.insert(key.clone(), error);
        }
      }
    }

    let mut zone_cache: BTreeMap<String, Option<CFZone>> = BTreeMap::new();
    let mut checked_zones: BTreeMap<String, Result<(), ProviderError>> = BTreeMap::new();

    // 2. Probe each token-scoped zone once and fan out any failure to its keys.
    for (configured, (headers, keys)) in token_groups {
      let Some(first) = keys.first() else {
        continue;
      };
      let span = tracing::info_span!(
        "rosddns.provider.zone.write_check",
        rosddns.zone = configured,
        error.type = Empty,
        otel.status_code = Empty,
      );
      let checked = async {
        let zone = self
          .zone_for(first.name(), Some(configured), headers, &mut zone_cache)
          .await?;
        self
          .check_zone_writes_cached(&zone, headers, &mut checked_zones)
          .await
      }
      .instrument(span.clone())
      .await;
      if let Err(error) = checked {
        telemetry::record_error(&span, telemetry::provider_error_type(&error));
        for key in keys {
          failures.insert(key, duplicate(&error));
        }
      }
    }

    // 3. Probe each zone discovered under a global API key, reusing cached results
    //    whenever multiple names resolve to the same zone.
    if let Some((headers, keys)) = global_keys {
      for key in keys {
        let span = tracing::info_span!(
          "rosddns.provider.zone.write_check",
          rosddns.zone = Empty,
          error.type = Empty,
          otel.status_code = Empty,
        );
        let checked = async {
          let zone = self
            .zone_for(key.name(), None, headers, &mut zone_cache)
            .await?;
          span.record("rosddns.zone", zone.name.as_str());
          self
            .check_zone_writes_cached(&zone, headers, &mut checked_zones)
            .await
        }
        .instrument(span.clone())
        .await;
        if let Err(error) = checked {
          telemetry::record_error(&span, telemetry::provider_error_type(&error));
          failures.insert(key, error);
        }
      }
    }

    Ok(WriteCheck::Checked(failures))
  }
}
