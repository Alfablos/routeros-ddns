//! RouterOS REST reads adapted to declarations and IPv4 availability snapshots.
//!
//! An annotation syntax error is invalid input and a failed read is a read
//! failure; in both cases the controller keeps the last accepted annotations as
//! stale and blocks only their records.
//! A successful snapshot can still mark individual interfaces unavailable.
//! See [polling recovery](../../../../operator-guide.html#polling-recovery) and
//! [transport security](../../../../operator-guide.html#transport-security).

use super::{ROS_API_ADDRESS_PATH, ROS_API_INTERFACE_PATH};
use crate::ddns::state::RouterSnapshot;
use crate::ddns::{Interface, RouterReadError, RouterReader, Subdomain};
use crate::routeros::Error;
use crate::routeros::address::ROSIpAddress;
use crate::routeros::auth::ROSAuth;
use crate::routeros::interface::ROSInterface;
use crate::telemetry;
use crate::transport::{TransportError, TransportPolicy};
use reqwest::{Client as HttpClient, Method};
use serde::de::DeserializeOwned;
use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::time::Duration;
use tracing::Instrument;

/// A read-only RouterOS REST client; all requests use GET.
///
/// HTTPS verifies server identity by default. The caller must explicitly select
/// unverified TLS or plain HTTP; neither is an automatic fallback.
#[derive(Debug)]
pub struct ROSClient {
  endpoint: String,
  auth: ROSAuth,
  client: HttpClient,
}

impl ROSClient {
  /// Builds a client with Basic authentication and a 30-second timeout.
  ///
  /// Validates the endpoint/transport pair and loads any additional PEM CA roots
  /// before requests. Additional roots preserve normal trust and hostname checks.
  /// Invalid settings or unreadable/malformed CA files are construction errors.
  /// HTTPS-only remains enforced on redirects, including in unverified mode.
  /// Runtime TLS failures follow the normal recoverable read-error path.
  /// Construction does not connect or verify server reachability.
  pub fn new(ros_auth: ROSAuth, transport: TransportPolicy) -> Result<Self, Error> {
    let invalid = |error: TransportError| Error::TransportConfig(format!("RouterOS {error}"));
    let url =
      url::Url::parse(ros_auth.endpoint()).map_err(|_| invalid(TransportError::InvalidEndpoint))?;
    transport.validate_endpoint(&url).map_err(invalid)?;
    let endpoint = url.as_str().trim_end_matches('/').to_owned();
    crate::transport::install_crypto_provider();
    let builder = HttpClient::builder().timeout(Duration::from_secs(30));
    let client = apply_transport(builder, &transport)
      .map_err(invalid)?
      .build()
      .map_err(|error| Error::HTTPClientBuildError(error.to_string()))?;
    Ok(Self {
      endpoint,
      auth: ros_auth,
      client,
    })
  }

  /// Reads address rows without selecting a usable address or interpreting availability.
  pub async fn get_addresses(&self) -> Result<Vec<ROSIpAddress>, Error> {
    self.get(ROS_API_ADDRESS_PATH).await
  }

  /// Index by name only after rejecting duplicates, avoiding arbitrary overwrite.
  async fn get_interfaces(&self) -> Result<HashMap<String, ROSInterface>, Error> {
    let interfaces: Vec<ROSInterface> = self.get(ROS_API_INTERFACE_PATH).await?;
    let mut by_name = HashMap::with_capacity(interfaces.len());
    for interface in interfaces {
      let name = interface.name().to_owned();
      if by_name.insert(name.clone(), interface).is_some() {
        return Err(Error::DuplicateInterfaceNameDetectedError(name));
      }
    }
    Ok(by_name)
  }

  /// Parses complete interface comments into annotation-source declarations.
  ///
  /// Text outside `@ddns(...)` tags is ignored; malformed recognized annotations
  /// fail rather than silently dropping requested records. This read does not merge
  /// with CLI/environment declarations or validate provider field capabilities.
  pub async fn get_annotated_interface_mapping(
    &self,
  ) -> Result<HashMap<Interface, Vec<Subdomain>>, Error> {
    let mut mapping = HashMap::new();
    for interface in self.get_interfaces().await?.into_values() {
      if let Some(declarations) = interface.parse_domains().map_err(Error::ParseError)? {
        mapping.extend(declarations);
      }
    }
    Ok(mapping)
  }

  /// Keep the network operation GET-only; status and JSON failures remain errors
  /// rather than being misrepresented as successful empty snapshots.
  ///
  /// Each request is recorded in `http.client.request.duration` and has an HTTP
  /// client span (see [`crate::telemetry`]) with the
  /// router's host and the REST path; the URL never holds credentials, which
  /// travel in the `Authorization` header.
  async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, Error> {
    let url = format!("{}{path}", self.endpoint);
    let parsed = url::Url::parse(&url).ok();
    let template = parsed.as_ref().map_or(path, url::Url::path);
    let host = parsed
      .as_ref()
      .and_then(url::Url::host_str)
      .unwrap_or_default();
    let port = parsed.as_ref().and_then(url::Url::port_or_known_default);
    let span = telemetry::http_client_span(Method::GET.as_str(), host, port, template, 1);
    let started = std::time::Instant::now();
    let mut status = None;
    let mut error_type = None;
    let result = async {
      #[allow(clippy::disallowed_methods)] // RouterOS client owns its own HTTP span and metrics.
      let response = self
        .client
        .get(&url)
        // reqwest marks this header as sensitive.
        .basic_auth(self.auth.username(), Some(self.auth.password()))
        .send()
        .await;
      if let Ok(response) = &response {
        telemetry::record_http_status(&span, response.status().as_u16());
        status = Some(response.status().as_u16());
      }
      let response = response
        .and_then(reqwest::Response::error_for_status)
        .map_err(|source| {
          if source.status().is_none() {
            let kind = telemetry::transport_error_type(&source);
            telemetry::record_error(&span, kind);
            error_type = Some(kind);
          }
          // Strip reqwest's internal URL so a redirected target with query
          // parameters or credentials cannot leak into logs or stored errors.
          Error::HTTPClientError {
            source: source.without_url(),
            url: url.clone(),
            method: Method::GET,
          }
        })?;
      response.json().await.map_err(|source| {
        telemetry::record_error(&span, "invalid_response");
        error_type = Some("invalid_response");
        Error::ROSApiError {
          source: source.without_url(),
          path: path.to_owned(),
          method: Method::GET,
        }
      })
    }
    .instrument(span.clone())
    .await;
    telemetry::metrics::record_http_request(
      Method::GET.as_str(),
      host,
      port,
      template,
      status,
      error_type,
      started.elapsed(),
    );
    result
  }
}

impl RouterReader for ROSClient {
  /// Annotation parse errors and duplicate interface names are invalid input;
  /// transport/status/deserialization errors are recoverable read failures.
  async fn annotations(&self) -> Result<Vec<Subdomain>, RouterReadError> {
    self
      .get_annotated_interface_mapping()
      .await
      .map(|mapping| mapping.into_values().flatten().collect())
      .map_err(|error| match error {
        Error::ParseError(_) | Error::DuplicateInterfaceNameDetectedError(_) => {
          RouterReadError::Invalid(error.to_string())
        }
        _ => RouterReadError::Read(error.to_string()),
      })
  }

  /// Reads interfaces then address rows and constructs a successful availability map.
  ///
  /// Missing/disabled interfaces or addresses, invalid IPv4 values and multiple rows
  /// on one interface are unavailable, not whole-read failures. Multiple rows remain
  /// ambiguous even if one is disabled; no arbitrary first-address selection occurs.
  /// Address rows referring to unknown interfaces are ignored. Failure of either
  /// REST read (including duplicate interface discovery) fails the complete snapshot.
  async fn addresses(&self) -> Result<RouterSnapshot, RouterReadError> {
    let interfaces = self
      .get_interfaces()
      .await
      .map_err(|error| RouterReadError::Read(error.to_string()))?;
    let addresses = self
      .get_addresses()
      .await
      .map_err(|error| RouterReadError::Read(error.to_string()))?;
    let mut snapshot = RouterSnapshot::default();
    for (name, interface) in &interfaces {
      let reason = if interface.enabled() {
        format!("Interface {name} has no IPv4 address")
      } else {
        format!("Interface {name} is disabled")
      };
      snapshot.unavailable.insert(name.clone(), reason);
    }
    let mut counts = BTreeMap::new();
    for address in addresses {
      let name = address.interface();
      let Some(interface) = interfaces.get(name) else {
        continue;
      };
      let count = counts.entry(name.to_owned()).or_insert(0);
      *count += 1;
      if *count > 1 {
        snapshot.addresses.remove(name);
        snapshot.unavailable.insert(
          name.to_owned(),
          format!("Interface {name} has multiple IPv4 addresses; only one is supported"),
        );
      } else if !interface.enabled() {
        continue;
      } else if !address.enabled() {
        snapshot.unavailable.insert(
          name.to_owned(),
          format!("The IPv4 address on interface {name} is disabled"),
        );
      } else {
        match address.address().parse::<Ipv4Addr>() {
          Ok(ip) => {
            snapshot.addresses.insert(name.to_owned(), ip.to_string());
            snapshot.unavailable.remove(name);
          }
          Err(_) => {
            snapshot.unavailable.insert(
              name.to_owned(),
              format!("Interface {name} has an invalid IPv4 address"),
            );
          }
        }
      }
    }
    Ok(snapshot)
  }
}

/// Apply a transport policy to a `reqwest` client builder.
///
/// HTTPS-only stays enforced (also on redirects) unless the policy is
/// [`TransportPolicy::Http`]. TLS uses [`TransportPolicy::rustls_config`], the one
/// configuration every connection shares, so the trusted roots never come from
/// the operating system. [`TransportPolicy::Http`] gets the built-in roots:
/// without a configuration, `reqwest` builds one from the operating system's
/// store and fails when `SSL_CERT_FILE` names an unreadable file. Kept private on
/// purpose: a public `reqwest` helper would tie the library's API to `reqwest`
/// versions; providers keep their own copy.
fn apply_transport(
  builder: reqwest::ClientBuilder,
  transport: &TransportPolicy,
) -> Result<reqwest::ClientBuilder, TransportError> {
  let builder = builder.https_only(!matches!(transport, TransportPolicy::Http));
  let tls = match transport.rustls_config()? {
    Some(tls) => tls,
    None => TransportPolicy::default()
      .rustls_config()?
      .expect("the default policy verifies TLS"),
  };
  Ok(builder.tls_backend_preconfigured(tls))
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn constructor_rejects_endpoint_credentials_query_and_fragment_without_leaking_them() {
    for endpoint in [
      "https://admin:secret@192.168.88.1",
      "https://admin@192.168.88.1",
      "https://192.168.88.1?token=secret",
      "https://192.168.88.1#frag",
      "https://192.168.88.1#frag-secret",
    ] {
      let auth = ROSAuth::new(endpoint.into(), "reader".into(), "router-pass".into());
      let error = ROSClient::new(auth, TransportPolicy::default()).unwrap_err();
      assert!(matches!(error, Error::TransportConfig(_)), "{error}");
      let text = error.to_string();
      for sensitive in [
        "admin",
        "secret",
        "token",
        "frag-secret",
        "router-pass",
        "192.168.88.1",
      ] {
        assert!(
          !text.contains(sensitive),
          "ROSClient::new error for {endpoint} leaked {sensitive}: {text}"
        );
      }
    }
  }
}
