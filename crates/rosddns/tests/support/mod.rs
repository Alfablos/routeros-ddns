#![allow(dead_code)] // Each integration-test binary uses a different subset of this helper.

use axum::extract::Request as HttpRequest;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Json, Router};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use parking_lot::Mutex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Request {
  pub method: String,
  pub path: String,
  pub query: Option<String>,
  pub authorization: Option<String>,
  pub headers: BTreeMap<String, String>,
}

impl Request {
  pub fn url(&self) -> url::Url {
    let mut url = url::Url::parse(&format!("http://localhost{}", self.path)).unwrap();
    url.set_query(self.query.as_deref());
    url
  }

  fn from_http(request: &HttpRequest) -> Self {
    let headers: BTreeMap<_, _> = request
      .headers()
      .iter()
      .map(|(name, value)| (name.as_str().to_owned(), value.to_str().unwrap().to_owned()))
      .collect();
    Self {
      method: request.method().as_str().to_owned(),
      path: request.uri().path().to_owned(),
      query: request.uri().query().map(str::to_owned),
      authorization: headers.get("authorization").cloned(),
      headers,
    }
  }
}

#[derive(Clone, Copy, Debug)]
pub enum Certificate {
  Valid,
  HostnameMismatch,
  Expired,
  SelfSigned,
}

impl Certificate {
  fn files(self) -> (&'static str, &'static str) {
    match self {
      Self::Valid => ("localhost.pem", "localhost-key.pem"),
      Self::HostnameMismatch => ("hostname-mismatch.pem", "hostname-mismatch-key.pem"),
      Self::Expired => ("expired.pem", "expired-key.pem"),
      Self::SelfSigned => ("self-signed.pem", "self-signed-key.pem"),
    }
  }

  fn pem(self) -> (Vec<u8>, Vec<u8>) {
    let (cert, key) = self.files();
    (
      std::fs::read(asset_path(cert)).unwrap(),
      std::fs::read(asset_path(key)).unwrap(),
    )
  }

  async fn tls_config(self) -> RustlsConfig {
    let (cert, key) = self.pem();
    let loaded = RustlsConfig::from_pem(cert, key).await.unwrap();
    let mut config = loaded.get_inner().as_ref().clone();
    // HTTP/2 ignores Connection: close. Use HTTP/1 so rotation tests establish
    // a new TLS connection instead of reusing an already authenticated session.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    RustlsConfig::from_config(Arc::new(config))
  }
}

pub fn asset_path(name: &str) -> PathBuf {
  PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    .join("tests/assets")
    .join(name)
}

/// A real Axum server on its own current-thread Tokio runtime. Constructors wait
/// for the server's listening notification, and Drop signals shutdown and joins
/// that thread. Neither operation depends on the test's runtime being polled.
/// Handlers may capture shared state to change responses between requests.
pub struct TestServer {
  address: SocketAddr,
  requests: Arc<Mutex<Vec<Request>>>,
  handle: Handle<SocketAddr>,
  tls: Option<RustlsConfig>,
  thread: Option<JoinHandle<()>>,
}

impl TestServer {
  pub fn http(handler: impl Fn(Request) -> (u16, Value) + Send + Sync + 'static) -> Self {
    Self::start(None, move |request| {
      let (status, body) = handler(request);
      (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    })
  }

  pub fn https(
    certificate: Certificate,
    handler: impl Fn(Request) -> (u16, Value) + Send + Sync + 'static,
  ) -> Self {
    Self::https_response(certificate, move |request| {
      let (status, body) = handler(request);
      (StatusCode::from_u16(status).unwrap(), Json(body)).into_response()
    })
  }

  pub fn https_response(
    certificate: Certificate,
    handler: impl Fn(Request) -> Response + Send + Sync + 'static,
  ) -> Self {
    Self::start(Some(certificate), handler)
  }

  fn start(
    certificate: Option<Certificate>,
    handler: impl Fn(Request) -> Response + Send + Sync + 'static,
  ) -> Self {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let collected = requests.clone();
    let handler = Arc::new(handler);
    let app = Router::new().fallback(move |request: HttpRequest| {
      let collected = collected.clone();
      let handler = handler.clone();
      async move {
        let request = Request::from_http(&request);
        collected.lock().push(request.clone());
        let mut response = handler(request);
        // Force every request through a fresh handshake, including after a
        // certificate reload. This also keeps shutdown independent of pooling.
        response
          .headers_mut()
          .insert(header::CONNECTION, "close".parse().unwrap());
        response
      }
    });
    let handle = Handle::new();
    let serving = handle.clone();
    let (ready, incoming) = mpsc::sync_channel(1);
    let thread = thread::spawn(move || {
      let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
      runtime.block_on(async move {
        let tls = match certificate {
          Some(certificate) => Some(certificate.tls_config().await),
          None => None,
        };
        let listening = serving.clone();
        let ready_tls = tls.clone();
        tokio::spawn(async move {
          let bound = listening
            .listening()
            .await
            .expect("fixture server failed to bind");
          assert_eq!(bound, address);
          ready.send(ready_tls).unwrap();
        });
        match tls {
          Some(tls) => axum_server::from_tcp_rustls(listener, tls)
            .unwrap()
            .handle(serving)
            .serve(app.into_make_service())
            .await
            .unwrap(),
          None => axum_server::from_tcp(listener)
            .unwrap()
            .handle(serving)
            .serve(app.into_make_service())
            .await
            .unwrap(),
        }
      });
    });
    // A failure deadline, not a polling sleep or a successful sequencing delay.
    let tls = incoming
      .recv_timeout(Duration::from_secs(10))
      .expect("fixture server did not become ready");
    Self {
      address,
      requests,
      handle,
      tls,
      thread: Some(thread),
    }
  }

  pub fn address(&self) -> SocketAddr {
    self.address
  }

  pub fn base(&self) -> String {
    format!(
      "{}://{}",
      if self.tls.is_some() { "https" } else { "http" },
      self.address
    )
  }

  pub fn requests(&self) -> Vec<Request> {
    self.requests.lock().clone()
  }

  /// The next request uses the replacement certificate. Existing responses have
  /// Connection: close, so a successful earlier observation cannot reuse TLS.
  pub async fn reload_certificate(&self, certificate: Certificate) {
    let config = certificate.tls_config().await;
    self
      .tls
      .as_ref()
      .expect("cannot reload an HTTP fixture")
      .reload_from_config(config.get_inner());
  }
}

impl Drop for TestServer {
  fn drop(&mut self) {
    self.handle.shutdown();
    if let Some(thread) = self.thread.take() {
      let result = thread.join();
      if !thread::panicking() {
        result.unwrap();
      }
    }
  }
}

/// Cloudflare credentials in the `DNS_PROVIDER_CREDENTIALS` syntax, from the old
/// `method` + `zones` shape used by these fixtures: `global_api_key` with
/// `{"global": "EMAIL:KEY"}`, or `api_token` with `{"zone": "TOKEN", ...}`.
pub fn cloudflare_credentials(method: &str, zones: &Value) -> String {
  let zones = zones.as_object().expect("credential zones are an object");
  match method {
    "global_api_key" => format!("global:{}", zones["global"].as_str().unwrap()),
    "api_token" => zones
      .iter()
      .map(|(zone, token)| format!("token:{zone}:{}", token.as_str().unwrap()))
      .collect::<Vec<_>>()
      .join(","),
    other => panic!("unknown Cloudflare method {other}"),
  }
}
