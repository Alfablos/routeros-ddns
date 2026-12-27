//! Optional lightweight read-only HTTP API server for inspecting live state,
//! write history, and portable store exports.
//!
//! The server stays disabled unless `--http-listen` / `ROSDDNS_HTTP_LISTEN` /
//! `[http] listen` is configured. Every inspection endpoint is strictly
//! read-only:
//!
//! - `GET /health` returns `{"status":"ok"}`.
//! - `GET /state` returns the current [`CurrentState`] snapshot as JSON.
//! - `GET /history` returns all recorded [`HistoryEntry`] rows as JSON.
//! - `GET /export` returns a pretty-printed [`routeros_ddns::db::StoreExport`]
//!   JSON document.
//! - `POST /export` (with optional `?path=<relative_path>`) writes a portable
//!   JSON export atomically inside the configured `--http-export-dir` directory.
//!   When no export directory is configured, `POST /export` fails closed with
//!   `403 Forbidden`.
//!
//! See the [read-only HTTP API guide](../../../operator-guide.html#http-api).

use crate::configuration::HttpApiConfig;
use axum::extract::rejection::QueryRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use routeros_ddns::db::{DEFAULT_EXPORT_PATH, Store, export_store};
use routeros_ddns::ddns::state::{CurrentState, HistoryEntry};
use serde::{Deserialize, Serialize};
use std::fs;
use std::future::Future;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;

/// Startup or runtime failure of the read-only HTTP API server.
#[derive(Debug, thiserror::Error)]
pub enum HttpApiError {
  /// Binding the TCP listener to the configured socket address failed.
  #[error("Cannot bind HTTP API listener on {addr}: {source}")]
  Bind {
    /// Socket address requested by the operator.
    addr: SocketAddr,
    /// Underlying I/O error from `TcpListener::bind`.
    #[source]
    source: std::io::Error,
  },
  /// The configured `--http-export-dir` cannot be used as an export directory.
  #[error(
    "Invalid HTTP export directory `{}` (--http-export-dir / ROSDDNS_HTTP_EXPORT_DIR / [http] export_dir): {reason}",
    path.display()
  )]
  InvalidExportDir {
    /// Directory path supplied in configuration.
    path: PathBuf,
    /// Plain-English explanation of why the directory was rejected.
    reason: String,
  },
  /// The HTTP server stopped unexpectedly because of a transport error.
  #[error("HTTP API server error: {0}")]
  Serve(#[source] std::io::Error),
}

/// Bound read-only HTTP API server ready to accept requests until a shutdown
/// signal completes.
///
/// Binding happens eagerly in [`HttpServer::bind`] so port conflicts and
/// invalid export directories fail startup before reconciliation begins.
pub struct HttpServer {
  listener: TcpListener,
  local_addr: SocketAddr,
  export_dir: Option<PathBuf>,
  router: Router,
}

impl HttpServer {
  /// Validate any configured export directory, bind the TCP listener, and build
  /// the read-only HTTP router backed by `store`.
  pub async fn bind<S: Store + 'static>(
    config: &HttpApiConfig,
    store: Arc<S>,
  ) -> Result<Self, HttpApiError> {
    // 1. Validate and canonicalize `export_dir` before opening the socket so a
    //    misconfigured path fails startup immediately with an operator error.
    let export_dir = match &config.export_dir {
      Some(dir) => Some(validate_export_dir(dir)?),
      None => None,
    };

    // 2. Bind eagerly so port conflicts surface during startup rather than
    //    asynchronously after the polling loop has started.
    let listener = TcpListener::bind(config.listen)
      .await
      .map_err(|source| HttpApiError::Bind {
        addr: config.listen,
        source,
      })?;
    let local_addr = listener.local_addr().map_err(|source| HttpApiError::Bind {
      addr: config.listen,
      source,
    })?;
    let router = build_router(store, export_dir.clone());

    Ok(Self {
      listener,
      local_addr,
      export_dir,
      router,
    })
  }

  /// Actual bound socket address (useful when binding to port `0` in tests).
  #[must_use]
  pub fn local_addr(&self) -> SocketAddr {
    self.local_addr
  }

  /// Canonicalized directory permitted for `POST /export`, or `None` when disk
  /// exports are disabled.
  #[must_use]
  pub fn export_dir(&self) -> Option<&Path> {
    self.export_dir.as_deref()
  }

  /// Run the HTTP server until `shutdown` resolves, then drain in-flight
  /// requests and exit.
  pub async fn serve<F>(self, shutdown: F) -> Result<(), HttpApiError>
  where
    F: Future<Output = ()> + Send + 'static,
  {
    axum::serve(self.listener, self.router)
      .with_graceful_shutdown(shutdown)
      .await
      .map_err(HttpApiError::Serve)
  }
}

/// Shared handler state. Implements `Clone` without requiring `S: Clone`.
struct ApiState<S> {
  store: Arc<S>,
  export_dir: Option<PathBuf>,
}

impl<S> Clone for ApiState<S> {
  fn clone(&self) -> Self {
    Self {
      store: Arc::clone(&self.store),
      export_dir: self.export_dir.clone(),
    }
  }
}

/// JSON body returned by `GET /health`.
#[derive(Serialize)]
struct HealthResponse {
  status: &'static str,
}

/// Query string accepted by `POST /export`.
#[derive(Deserialize)]
struct ExportQuery {
  path: Option<String>,
}

/// JSON body returned by `POST /export` after writing the export file.
#[derive(Serialize)]
struct ExportWriteResponse {
  path: String,
}

/// Structured JSON body returned for all HTTP error responses.
#[derive(Serialize)]
struct ErrorResponse {
  error: String,
}

/// Error mapped into a JSON HTTP response with an explicit status code.
struct ApiError {
  status: StatusCode,
  message: String,
}

impl ApiError {
  fn bad_request(message: impl Into<String>) -> Self {
    Self {
      status: StatusCode::BAD_REQUEST,
      message: message.into(),
    }
  }

  fn forbidden(message: impl Into<String>) -> Self {
    Self {
      status: StatusCode::FORBIDDEN,
      message: message.into(),
    }
  }

  fn internal(message: impl Into<String>) -> Self {
    Self {
      status: StatusCode::INTERNAL_SERVER_ERROR,
      message: message.into(),
    }
  }
}

impl IntoResponse for ApiError {
  fn into_response(self) -> Response {
    (
      self.status,
      Json(ErrorResponse {
        error: self.message,
      }),
    )
      .into_response()
  }
}

/// Validated relative export path alongside its normalized forward-slash
/// representation returned to HTTP callers.
struct ValidatedExportPath {
  relative: PathBuf,
  display: String,
}

/// Build the axum router exposing the read-only inspection endpoints and the
/// optional `POST /export` endpoint.
fn build_router<S: Store + 'static>(store: Arc<S>, export_dir: Option<PathBuf>) -> Router {
  let state = ApiState { store, export_dir };
  Router::new()
    .route("/health", get(health))
    .route("/state", get(get_state::<S>))
    .route("/history", get(get_history::<S>))
    .route("/export", get(get_export::<S>).post(post_export::<S>))
    .with_state(state)
}

/// Confirm that the configured export directory exists and is a directory,
/// returning its canonical path.
fn validate_export_dir(dir: &Path) -> Result<PathBuf, HttpApiError> {
  let canonical = fs::canonicalize(dir).map_err(|err| HttpApiError::InvalidExportDir {
    path: dir.to_path_buf(),
    reason: format!("directory does not exist or cannot be accessed: {err}"),
  })?;
  let meta = fs::metadata(&canonical).map_err(|err| HttpApiError::InvalidExportDir {
    path: dir.to_path_buf(),
    reason: format!("cannot inspect directory metadata: {err}"),
  })?;
  if !meta.is_dir() {
    return Err(HttpApiError::InvalidExportDir {
      path: dir.to_path_buf(),
      reason: "path is not a directory".into(),
    });
  }
  Ok(canonical)
}

/// `GET /health`: lightweight liveness probe.
async fn health() -> Json<HealthResponse> {
  Json(HealthResponse { status: "ok" })
}

/// `GET /state`: return the current reconciliation snapshot as JSON.
async fn get_state<S: Store + 'static>(
  State(state): State<ApiState<S>>,
) -> Result<Json<CurrentState>, ApiError> {
  state.store.load().await.map(Json).map_err(|err| {
    tracing::error!("HTTP API failed to load state from store: {err}");
    ApiError::internal("failed to load state from store")
  })
}

/// `GET /history`: return every recorded write history entry as JSON.
async fn get_history<S: Store + 'static>(
  State(state): State<ApiState<S>>,
) -> Result<Json<Vec<HistoryEntry>>, ApiError> {
  state.store.history().await.map(Json).map_err(|err| {
    tracing::error!("HTTP API failed to load history from store: {err}");
    ApiError::internal("failed to load history from store")
  })
}

/// `GET /export`: return the portable versioned store export as pretty-printed JSON.
async fn get_export<S: Store + 'static>(
  State(state): State<ApiState<S>>,
) -> Result<Response, ApiError> {
  let export = export_store(state.store.as_ref()).await.map_err(|err| {
    tracing::error!("HTTP API failed to export store: {err}");
    ApiError::internal("failed to export store")
  })?;
  let json = export.to_json_pretty().map_err(|err| {
    tracing::error!("HTTP API failed to serialize store export: {err}");
    ApiError::internal("failed to serialize store export")
  })?;
  Ok(
    (
      StatusCode::OK,
      [(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
      )],
      json,
    )
      .into_response(),
  )
}

/// `POST /export`: write a portable store export atomically inside the
/// configured export directory.
async fn post_export<S: Store + 'static>(
  State(state): State<ApiState<S>>,
  query: Result<Query<ExportQuery>, QueryRejection>,
) -> Result<Json<ExportWriteResponse>, ApiError> {
  // 1. Fail closed whenever disk export is not explicitly enabled.
  let Some(export_dir) = state.export_dir else {
    return Err(ApiError::forbidden(
      "disk export is disabled; configure --http-export-dir or ROSDDNS_HTTP_EXPORT_DIR to enable POST /export",
    ));
  };

  // 2. Extract and strictly validate the optional relative target path before
  //    reading from the store or touching the filesystem.
  let Query(query) = query.map_err(|err| ApiError::bad_request(err.body_text()))?;
  let validated = validate_relative_export_path(query.path.as_deref())?;

  // 3. Export the store snapshot asynchronously, then confine the path and
  //    write atomically on a blocking worker thread so disk I/O never stalls
  //    the single-threaded Tokio runtime.
  let export = export_store(state.store.as_ref()).await.map_err(|err| {
    tracing::error!("HTTP API failed to export store for disk write: {err}");
    ApiError::internal("failed to export store")
  })?;
  let relative = validated.relative;
  tokio::task::spawn_blocking(move || -> Result<(), ApiError> {
    let target = resolve_confined_export_target(&export_dir, &relative)?;
    export.write_to_file(Some(&target)).map_err(|err| {
      tracing::error!(
        "HTTP API failed to write export to {}: {err}",
        target.display()
      );
      ApiError::internal("failed to write export file")
    })?;
    Ok(())
  })
  .await
  .map_err(|err| {
    tracing::error!("HTTP API export write task failed: {err}");
    ApiError::internal("export write task failed")
  })??;

  Ok(Json(ExportWriteResponse {
    path: validated.display,
  }))
}

/// Validate and normalize the optional `?path=` parameter for `POST /export`.
///
/// Rejects empty or whitespace-only values, NUL bytes, absolute paths, parent
/// directory traversals (`..`), trailing slashes, and directory-only paths
/// (such as `.` or `sub/.`). Returns a clean relative path guaranteed to end
/// with a normal filename component.
fn validate_relative_export_path(raw: Option<&str>) -> Result<ValidatedExportPath, ApiError> {
  let raw = match raw {
    Some(path) => path,
    None => DEFAULT_EXPORT_PATH,
  };
  if raw.trim().is_empty() {
    return Err(ApiError::bad_request("export path must not be empty"));
  }
  if raw.contains('\0') {
    return Err(ApiError::bad_request(
      "export path must not contain NUL bytes",
    ));
  }
  if raw.ends_with('/') || raw.ends_with('\\') {
    return Err(ApiError::bad_request(
      "export path must name a file, not a directory",
    ));
  }

  // `Path::components()` normalizes away trailing `/.` segments, so inspect
  // raw slash-delimited segments first to reject directory-only endings like
  // `.` or `sub/.`.
  if let Some(last) = raw.split('/').next_back()
    && (last.is_empty() || last == "." || last == "..")
  {
    return Err(ApiError::bad_request(
      "export path must end with a file name",
    ));
  }

  let path = Path::new(raw);
  if path.is_absolute() {
    return Err(ApiError::bad_request("export path must be relative"));
  }

  let mut relative = PathBuf::new();
  let mut segments = Vec::new();
  for component in path.components() {
    match component {
      Component::Normal(part) => {
        let Some(text) = part.to_str() else {
          return Err(ApiError::bad_request("export path must be valid UTF-8"));
        };
        relative.push(part);
        segments.push(text);
      }
      Component::CurDir => {}
      Component::ParentDir => {
        return Err(ApiError::bad_request("export path must not contain '..'"));
      }
      Component::RootDir | Component::Prefix(_) => {
        return Err(ApiError::bad_request("export path must be relative"));
      }
    }
  }

  if segments.is_empty() {
    return Err(ApiError::bad_request("export path must name a file"));
  }

  Ok(ValidatedExportPath {
    relative,
    display: segments.join("/"),
  })
}

/// Resolve `relative` inside `export_dir` while blocking symlink escapes and
/// writes into missing or non-directory parents.
///
/// Steps:
/// 1. Re-canonicalize `export_dir` and confirm it is still a directory.
/// 2. Join `relative` onto the canonical base and canonicalize its parent
///    directory (failing with `400 Bad Request` if the parent does not exist).
/// 3. Verify that the canonical parent stays inside `canonical_base` so a
///    symlinked subdirectory cannot redirect writes outside `export_dir`.
/// 4. If the final target already exists, inspect `symlink_metadata` and
///    refuse symlinks or directories so an attacker cannot plant a symlink
///    target pointing outside `export_dir`.
fn resolve_confined_export_target(export_dir: &Path, relative: &Path) -> Result<PathBuf, ApiError> {
  // 1. Re-verify the export root directory itself.
  let canonical_base = fs::canonicalize(export_dir).map_err(|err| {
    tracing::error!(
      "HTTP API export directory {} is not accessible: {err}",
      export_dir.display()
    );
    ApiError::internal("configured export directory is not accessible")
  })?;
  let base_meta = fs::metadata(&canonical_base).map_err(|err| {
    tracing::error!(
      "HTTP API export directory {} metadata error: {err}",
      canonical_base.display()
    );
    ApiError::internal("configured export directory is not accessible")
  })?;
  if !base_meta.is_dir() {
    tracing::error!(
      "HTTP API export directory {} is not a directory",
      canonical_base.display()
    );
    return Err(ApiError::internal(
      "configured export directory is not a directory",
    ));
  }

  // 2. Split parent and final filename after joining onto the canonical base.
  let candidate = canonical_base.join(relative);
  let parent = candidate
    .parent()
    .ok_or_else(|| ApiError::bad_request("export path must name a file"))?;
  let file_name = candidate
    .file_name()
    .ok_or_else(|| ApiError::bad_request("export path must name a file"))?;

  // 3. Canonicalize the parent directory and verify confinement inside
  //    `canonical_base`. Missing parent directories are rejected rather than
  //    created automatically.
  let canonical_parent = match fs::canonicalize(parent) {
    Ok(dir) => dir,
    Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
      return Err(ApiError::bad_request(
        "export target parent directory does not exist",
      ));
    }
    Err(err) => {
      tracing::error!(
        "HTTP API could not resolve export parent directory {}: {err}",
        parent.display()
      );
      return Err(ApiError::internal(
        "failed to resolve export parent directory",
      ));
    }
  };
  if !canonical_parent.starts_with(&canonical_base) {
    return Err(ApiError::bad_request(
      "export path escapes the configured export directory",
    ));
  }
  let parent_meta = fs::metadata(&canonical_parent).map_err(|err| {
    tracing::error!(
      "HTTP API could not inspect export parent directory {}: {err}",
      canonical_parent.display()
    );
    ApiError::internal("failed to inspect export parent directory")
  })?;
  if !parent_meta.is_dir() {
    return Err(ApiError::bad_request(
      "export target parent path is not a directory",
    ));
  }

  // 4. Refuse overwriting an existing symlink or directory at the target path.
  let target = canonical_parent.join(file_name);
  match fs::symlink_metadata(&target) {
    Ok(meta) => {
      let file_type = meta.file_type();
      if file_type.is_symlink() {
        return Err(ApiError::bad_request(
          "export target must not be a symbolic link",
        ));
      }
      if file_type.is_dir() {
        return Err(ApiError::bad_request(
          "export target must be a file, not a directory",
        ));
      }
    }
    Err(err) if err.kind() == ErrorKind::NotFound => {}
    Err(err) => {
      tracing::error!(
        "HTTP API could not inspect export target {}: {err}",
        target.display()
      );
      return Err(ApiError::internal("failed to inspect export target"));
    }
  }

  Ok(target)
}
