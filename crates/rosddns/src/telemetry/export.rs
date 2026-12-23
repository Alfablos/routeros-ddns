//! The OpenTelemetry providers and exporters behind [`Settings`].

use std::fmt::Debug;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use opentelemetry::KeyValue;
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::tonic_types::metadata::MetadataMap;
use opentelemetry_otlp::tonic_types::transport::{ClientTlsConfig, Identity};
use opentelemetry_otlp::{
  ExporterBuildError, LogExporter, MetricExporter, SpanExporter, WithExportConfig, WithHttpConfig,
  WithTonicConfig,
};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::{OTelSdkError, OTelSdkResult};
use opentelemetry_sdk::logs::{LogBatch, SdkLoggerProvider};
use opentelemetry_sdk::metrics::data::ResourceMetrics;
use opentelemetry_sdk::metrics::exporter::PushMetricExporter;
use opentelemetry_sdk::metrics::{Aggregation, Instrument, SdkMeterProvider, Stream, Temporality};
use opentelemetry_sdk::resource::{EnvResourceDetector, TelemetryResourceDetector};
use opentelemetry_sdk::trace::{SdkTracerProvider, SpanData};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use routeros_ddns::transport::{ClientIdentity, TransportPolicy};
use secrecy::ExposeSecret;
use tracing::Subscriber;
use tracing_subscriber::Layer;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::registry::LookupSpan;

use super::settings::{Export, Protocol, Settings, Signal};
use super::{Environment, TelemetryError};
use crate::logging;

/// The longest the program waits at its end for the last telemetry.
const SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);

/// Metric name and instrumentation scope of the `/proc/self/io` counter in
/// `opentelemetry-instrumentation-process`.
const PROCESS_DISK_IO: &str = "process.disk.io";
const PROCESS_METER_SCOPE: &str = "opentelemetry-instrumentation-process";

/// Whether `/proc/self/io` can be read on this host.
///
/// Kernels built without `CONFIG_TASK_IO_ACCOUNTING` (such as MikroTik RouterOS)
/// do not expose `/proc/self/io`, and restricted containers may deny access.
#[cfg(target_os = "linux")]
fn process_io_available() -> bool {
  std::fs::File::open("/proc/self/io").is_ok()
}

/// Off Linux, `opentelemetry-instrumentation-process` is a no-op.
#[cfg(not(target_os = "linux"))]
fn process_io_available() -> bool {
  true
}

/// Drop `process.disk.io` through an SDK view so its callback is never
/// registered on kernels that do not expose `/proc/self/io`.
fn drop_process_disk_io(instrument: &Instrument) -> Option<Stream> {
  if instrument.name() == PROCESS_DISK_IO && instrument.scope().name() == PROCESS_METER_SCOPE {
    Stream::builder()
      .with_aggregation(Aggregation::Drop)
      .build()
      .ok()
  } else {
    None
  }
}

/// A running SDK provider paired with the exporter's current failure state.
struct SignalProvider<P> {
  provider: P,
  failing: Arc<AtomicBool>,
}

/// The running exports. [`Telemetry::shutdown`] sends what is still queued.
pub struct Telemetry {
  /// What the operator must know; the caller prints it.
  pub warnings: Vec<String>,
  traces: Option<SignalProvider<SdkTracerProvider>>,
  metrics: Option<SignalProvider<SdkMeterProvider>>,
  logs: Option<SignalProvider<SdkLoggerProvider>>,
}

/// Check the variables and start the exports they ask for. `root_bundle` replaces
/// the built-in Mozilla roots, as for every other connection of the program.
///
/// Call it inside the tokio runtime, which carries the gRPC connections, and
/// before any library creates an instrument: an instrument made earlier stays
/// without a provider for the whole run. No connection is made here, so a
/// collector that does not answer does not stop the start.
pub fn start(
  environment: &Environment,
  root_bundle: Option<PathBuf>,
) -> Result<Telemetry, TelemetryError> {
  let settings = Settings::new(environment)?;
  let runtime = tokio::runtime::Handle::current();
  // The blocking HTTP client must be neither built nor dropped on a runtime thread.
  let mut telemetry = std::thread::spawn(move || {
    let _context = runtime.enter();
    build(settings, root_bundle)
  })
  .join()
  .map_err(|_| TelemetryError("the OTLP exporters could not be built".to_string()))??;
  if let Some(metrics) = &telemetry.metrics {
    #[allow(clippy::disallowed_methods)] // This is the executable, which installs it.
    opentelemetry::global::set_meter_provider(metrics.provider.clone());
    // Must run after set_meter_provider: the crate binds its meter on first use.
    if let Err(error) = opentelemetry_instrumentation_process::init() {
      telemetry.warnings.push(format!(
        "Process metrics could not be initialised: {error}. Application metrics are still exported."
      ));
    }
  }
  Ok(telemetry)
}

/// The exporters first, because they can fail; then the providers, which start
/// their threads.
fn build(settings: Settings, root_bundle: Option<PathBuf>) -> Result<Telemetry, TelemetryError> {
  let roots = root_bundle.as_ref();
  let traces = settings
    .traces
    .as_ref()
    .map(|export| span_exporter(export, roots))
    .transpose()?;
  let metrics = settings
    .metrics
    .as_ref()
    .map(|export| metric_exporter(export, roots))
    .transpose()?;
  let logs = settings
    .logs
    .as_ref()
    .map(|export| log_exporter(export, roots))
    .transpose()?;
  let resource = Resource::builder_empty()
    .with_detectors(&[
      Box::new(TelemetryResourceDetector),
      Box::new(EnvResourceDetector::new()),
    ])
    .with_service_name(settings.service_name)
    .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
    .build();
  Ok(Telemetry {
    warnings: settings.warnings,
    traces: traces.map(|exporter| {
      let (reported, failing) = Reported::new(Signal::Traces, exporter);
      let provider = SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_batch_exporter(reported)
        .build();
      SignalProvider { provider, failing }
    }),
    metrics: metrics.map(|exporter| {
      let (reported, failing) = Reported::new(Signal::Metrics, exporter);
      let mut builder = SdkMeterProvider::builder()
        .with_resource(resource.clone())
        .with_periodic_exporter(reported);
      if !process_io_available() {
        builder = builder.with_view(drop_process_disk_io);
      }
      SignalProvider {
        provider: builder.build(),
        failing,
      }
    }),
    logs: logs.map(|exporter| {
      let (reported, failing) = Reported::new(Signal::Logs, exporter);
      let provider = SdkLoggerProvider::builder()
        .with_resource(resource.clone())
        .with_batch_exporter(reported)
        .build();
      SignalProvider { provider, failing }
    }),
  })
}

/// Build the `tracing_opentelemetry` layer for workspace spans only.
///
/// `tracing-opentelemetry` copies `tracing` events into span events and flips
/// the span status to `Error` on any `ERROR` event inside `on_event`, which
/// would copy raw error text into Tempo spans and mark `rosddns.cycle` failed
/// on confined `UserError`s. Filtering the layer to spans only prevents
/// `on_event` from running while keeping `on_enter` context activation intact
/// so `OpenTelemetryTracingBridge` still correlates OTLP logs with the active
/// span. Automatic error-to-status and error-to-exception mapping are also
/// disabled so spans carry only explicitly recorded `error.type` and
/// `otel.status_code`.
pub(crate) fn otel_tracing_layer<S, T>(tracer: T) -> impl Layer<S> + use<S, T>
where
  S: Subscriber + for<'a> LookupSpan<'a>,
  T: opentelemetry::trace::Tracer + 'static,
  T::Span: Send + Sync,
{
  let targets = logging::own_targets(LevelFilter::INFO);
  tracing_opentelemetry::layer()
    .with_tracer(tracer)
    .with_error_events_to_status(false)
    .with_error_events_to_exceptions(false)
    .with_error_records_to_exceptions(false)
    .with_error_fields_to_exceptions(false)
    .with_filter(
      tracing_subscriber::filter::filter_fn(move |metadata| {
        metadata.is_span() && targets.would_enable(metadata.target(), metadata.level())
      })
      .with_max_level_hint(LevelFilter::INFO),
    )
}

impl Telemetry {
  /// Build the subscriber layers that feed OTLP exports: `INFO`-level spans of
  /// this workspace, and log events from this workspace at `level` plus any
  /// `extra` targets that are not on the OTLP export path.
  ///
  /// Other crates are excluded by default, and crates on the OTLP export path
  /// are always excluded from OTLP logs: the HTTP and gRPC stacks log while
  /// sending telemetry, so exporting their events would trigger an infinite
  /// feedback loop.
  pub fn layer<S>(
    &self,
    level: LevelFilter,
    extra: &[(String, LevelFilter)],
  ) -> impl Layer<S> + use<S>
  where
    S: Subscriber + for<'a> LookupSpan<'a> + Send + Sync,
  {
    let traces = self
      .traces
      .as_ref()
      .map(|traces| otel_tracing_layer(traces.provider.tracer("rosddns")));
    let logs = self.logs.as_ref().map(|logs| {
      OpenTelemetryTracingBridge::new(&logs.provider)
        .with_filter(logging::otlp_log_targets(level, extra))
    });
    Layer::and_then(traces, logs)
  }

  /// Send what is queued and stop, within [`SHUTDOWN_LIMIT`] for all signals.
  ///
  /// Each provider stops on a thread of its own, because the call blocks and the
  /// runtime must go on to carry gRPC. They are not tokio blocking tasks: the
  /// runtime waits for those when it ends, and the limit would not hold.
  pub async fn shutdown(self) {
    type Stop = Box<dyn FnOnce() -> OTelSdkResult + Send>;
    struct SignalStop {
      stop: Stop,
      failing: Arc<AtomicBool>,
    }
    let Self {
      traces,
      metrics,
      logs,
      ..
    } = self;
    let stops: [(Signal, Option<SignalStop>); 3] = [
      (
        Signal::Traces,
        traces.map(|traces| SignalStop {
          stop: Box::new(move || traces.provider.shutdown_with_timeout(SHUTDOWN_LIMIT)),
          failing: traces.failing,
        }),
      ),
      (
        Signal::Metrics,
        metrics.map(|metrics| SignalStop {
          stop: Box::new(move || metrics.provider.shutdown_with_timeout(SHUTDOWN_LIMIT)),
          failing: metrics.failing,
        }),
      ),
      (
        Signal::Logs,
        logs.map(|logs| SignalStop {
          stop: Box::new(move || logs.provider.shutdown_with_timeout(SHUTDOWN_LIMIT)),
          failing: logs.failing,
        }),
      ),
    ];
    let running: Vec<_> = stops
      .into_iter()
      .filter_map(|(signal, stop)| {
        let SignalStop { stop, failing } = stop?;
        let (done, result) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || done.send(stop()));
        Some((signal, result, failing))
      })
      .collect();
    let deadline = tokio::time::Instant::now() + SHUTDOWN_LIMIT;
    for (signal, result, failing) in running {
      match tokio::time::timeout_at(deadline, result).await {
        Err(_) | Ok(Ok(Err(OTelSdkError::Timeout(_)))) => {
          tracing::warn!(
            "The last {} could not be sent within {} seconds.",
            signal.name(),
            SHUTDOWN_LIMIT.as_secs()
          );
        }
        Ok(Ok(Ok(()))) if !failing.load(Ordering::Acquire) => {}
        Ok(Ok(Ok(()))) | Ok(Ok(Err(_))) | Ok(Err(_)) => {
          tracing::warn!("The last {} could not be sent.", signal.name());
        }
      }
    }
  }
}

/// Wrapper around an OpenTelemetry exporter that logs the first export failure
/// and the subsequent recovery once, rather than warning on every failed batch.
///
/// The SDK logs every failed export on its own, which would flood the log when
/// a collector is down. This wrapper reports the failure once, suppresses
/// repeated SDK errors, and shares `failing` with [`Telemetry::shutdown`] so a
/// failed final flush is still reported on exit.
#[derive(Debug)]
struct Reported<E> {
  signal: Signal,
  exporter: E,
  failing: Arc<AtomicBool>,
}

impl<E> Reported<E> {
  fn new(signal: Signal, exporter: E) -> (Self, Arc<AtomicBool>) {
    let failing = Arc::new(AtomicBool::new(false));
    let reported = Self {
      signal,
      exporter,
      failing: Arc::clone(&failing),
    };
    (reported, failing)
  }

  fn report(&self, result: OTelSdkResult) -> OTelSdkResult {
    let signal = self.signal.name();
    match result {
      Ok(()) => {
        if self.failing.swap(false, Ordering::AcqRel) {
          tracing::info!("The export of {signal} works again.");
        }
        Ok(())
      }
      Err(OTelSdkError::AlreadyShutdown) => Err(OTelSdkError::AlreadyShutdown),
      Err(error) => {
        if !self.failing.swap(true, Ordering::AcqRel) {
          let error = match error {
            OTelSdkError::InternalFailure(text) => text,
            error => error.to_string(),
          };
          tracing::warn!(
            "Could not export {signal}: {error}.{} DNS updates go on; {signal} are lost until the export works again.",
            hint(&error)
          );
        }
        Ok(())
      }
    }
  }
}

/// What to check, when the text of the exporter does not say it.
///
/// A proxy in front of a collector can answer a gRPC call that has wrong
/// credentials with a plain HTTP error, which arrives as `Internal` or `Unknown`.
/// A connection that breaks is `Unknown` too, but its text gives the cause.
fn hint(error: &str) -> &'static str {
  const REFUSED: [&str; 6] = [
    "gRPC code: Unauthenticated",
    "gRPC code: PermissionDenied",
    "gRPC code: Internal",
    "gRPC code: Unknown",
    "status code: 401",
    "status code: 403",
  ];
  if error.contains("network error") {
    " Check that the endpoint answers, and its TLS certificate."
  } else if !error.contains("transport error") && REFUSED.iter().any(|text| error.contains(text)) {
    " Check the credentials in OTEL_EXPORTER_OTLP_HEADERS."
  } else {
    ""
  }
}

impl<E: opentelemetry_sdk::trace::SpanExporter> opentelemetry_sdk::trace::SpanExporter
  for Reported<E>
{
  async fn export(&self, batch: Vec<SpanData>) -> OTelSdkResult {
    self.report(self.exporter.export(batch).await)
  }

  fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
    self.exporter.shutdown_with_timeout(timeout)
  }

  fn force_flush(&self) -> OTelSdkResult {
    self.exporter.force_flush()
  }

  fn set_resource(&mut self, resource: &Resource) {
    self.exporter.set_resource(resource);
  }
}

impl<E: PushMetricExporter> PushMetricExporter for Reported<E> {
  async fn export(&self, metrics: &ResourceMetrics) -> OTelSdkResult {
    self.report(self.exporter.export(metrics).await)
  }

  fn force_flush(&self) -> OTelSdkResult {
    self.exporter.force_flush()
  }

  fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
    self.exporter.shutdown_with_timeout(timeout)
  }

  fn temporality(&self) -> Temporality {
    self.exporter.temporality()
  }
}

impl<E: opentelemetry_sdk::logs::LogExporter> opentelemetry_sdk::logs::LogExporter for Reported<E> {
  async fn export(&self, batch: LogBatch<'_>) -> OTelSdkResult {
    self.report(self.exporter.export(batch).await)
  }

  fn shutdown_with_timeout(&self, timeout: Duration) -> OTelSdkResult {
    self.exporter.shutdown_with_timeout(timeout)
  }

  fn set_resource(&mut self, resource: &Resource) {
    self.exporter.set_resource(resource);
  }
}

fn span_exporter(
  export: &Export,
  root_bundle: Option<&PathBuf>,
) -> Result<SpanExporter, TelemetryError> {
  match export.protocol {
    Protocol::Grpc => grpc(SpanExporter::builder().with_tonic(), export, root_bundle)?.build(),
    _ => http(SpanExporter::builder().with_http(), export, root_bundle)?.build(),
  }
  .map_err(|error| build_error(export, &error))
}

fn metric_exporter(
  export: &Export,
  root_bundle: Option<&PathBuf>,
) -> Result<MetricExporter, TelemetryError> {
  match export.protocol {
    Protocol::Grpc => grpc(MetricExporter::builder().with_tonic(), export, root_bundle)?.build(),
    _ => http(MetricExporter::builder().with_http(), export, root_bundle)?.build(),
  }
  .map_err(|error| build_error(export, &error))
}

fn log_exporter(
  export: &Export,
  root_bundle: Option<&PathBuf>,
) -> Result<LogExporter, TelemetryError> {
  match export.protocol {
    Protocol::Grpc => grpc(LogExporter::builder().with_tonic(), export, root_bundle)?.build(),
    _ => http(LogExporter::builder().with_http(), export, root_bundle)?.build(),
  }
  .map_err(|error| build_error(export, &error))
}

fn build_error(export: &Export, error: &ExporterBuildError) -> TelemetryError {
  TelemetryError(format!(
    "the exporter for {} could not be built: {error}",
    export.signal.name()
  ))
}

/// The settings of a gRPC exporter. Without explicit roots tonic trusts no server
/// at all, so TLS always gets them.
fn grpc<B: WithExportConfig + WithTonicConfig>(
  builder: B,
  export: &Export,
  root_bundle: Option<&PathBuf>,
) -> Result<B, TelemetryError> {
  let mut headers = HeaderMap::new();
  for (name, value) in &export.headers {
    let name = HeaderName::try_from(name).map_err(|_| header_error(export))?;
    let mut value =
      HeaderValue::from_str(value.expose_secret()).map_err(|_| header_error(export))?;
    value.set_sensitive(true);
    headers.insert(name, value);
  }
  let builder = builder
    .with_protocol(opentelemetry_otlp::Protocol::Grpc)
    .with_endpoint(&export.endpoint)
    .with_timeout(export.timeout)
    .with_metadata(MetadataMap::from_headers(headers));
  if !export.is_tls() {
    return Ok(builder);
  }
  let (policy, identity) = tls(export, root_bundle)?;
  let roots = policy
    .trusted_roots()
    .map_err(|error| tls_error(export, &error))?;
  let mut config = ClientTlsConfig::new().trust_anchors(roots.roots);
  if let Some(identity) = identity {
    config = config.identity(Identity::from_pem(
      identity.certificate_pem(),
      identity.key_pem().expose_secret(),
    ));
  }
  Ok(builder.with_tls_config(config))
}

/// The settings of an HTTP exporter. The client is ours, because the default one
/// trusts the roots of the operating system, which the container image lacks.
fn http<B: WithExportConfig + WithHttpConfig>(
  builder: B,
  export: &Export,
  root_bundle: Option<&PathBuf>,
) -> Result<B, TelemetryError> {
  let (policy, identity) = tls(export, root_bundle)?;
  let config = policy
    .rustls_config_with_identity(identity.as_ref())
    .map_err(|error| tls_error(export, &error))?;
  let mut client = reqwest::blocking::Client::builder().timeout(export.timeout);
  if let Some(config) = config {
    client = client.tls_backend_preconfigured(config);
  }
  let client = client.build().map_err(|_| {
    TelemetryError(format!(
      "the HTTP client for {} could not be built",
      export.signal.name()
    ))
  })?;
  Ok(
    builder
      .with_protocol(match export.protocol {
        Protocol::HttpJson => opentelemetry_otlp::Protocol::HttpJson,
        _ => opentelemetry_otlp::Protocol::HttpBinary,
      })
      .with_endpoint(&export.endpoint)
      .with_timeout(export.timeout)
      .with_http_client(client)
      .with_headers(
        export
          .headers
          .iter()
          .map(|(name, value)| (name.clone(), value.expose_secret().to_string()))
          .collect(),
      ),
  )
}

/// The trust rules of the program for one export, and its client certificate.
fn tls(
  export: &Export,
  root_bundle: Option<&PathBuf>,
) -> Result<(TransportPolicy, Option<ClientIdentity>), TelemetryError> {
  let identity = export
    .client_identity
    .as_ref()
    .map(|(certificate, key)| ClientIdentity::read(certificate, key))
    .transpose()
    .map_err(|error| tls_error(export, &error))?;
  let policy = TransportPolicy::Verified {
    ca_cert: export.certificate.clone(),
    root_bundle: root_bundle.cloned(),
  };
  Ok((policy, identity))
}

fn tls_error(export: &Export, error: &routeros_ddns::transport::TransportError) -> TelemetryError {
  TelemetryError(format!(
    "TLS for the export of {} (OTEL_EXPORTER_OTLP_*CERTIFICATE, OTEL_EXPORTER_OTLP_*CLIENT_KEY): {error}",
    export.signal.name()
  ))
}

fn header_error(export: &Export) -> TelemetryError {
  TelemetryError(format!(
    "a header for the export of {} is malformed",
    export.signal.name()
  ))
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::{Arc, Mutex};

  fn failure(text: &str) -> OTelSdkResult {
    Err(OTelSdkError::InternalFailure(text.into()))
  }

  /// The messages `emit` logs.
  fn messages(emit: impl FnOnce()) -> Vec<String> {
    struct Capture(Arc<Mutex<Vec<String>>>);
    impl<S: Subscriber> Layer<S> for Capture {
      fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
      ) {
        struct Message<'a>(&'a Mutex<Vec<String>>);
        impl tracing::field::Visit for Message<'_> {
          fn record_debug(&mut self, _field: &tracing::field::Field, value: &dyn Debug) {
            self.0.lock().unwrap().push(format!("{value:?}"));
          }
        }
        event.record(&mut Message(&self.0));
      }
    }
    use tracing_subscriber::layer::SubscriberExt as _;
    let found = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&found)));
    tracing::subscriber::with_default(subscriber, emit);
    Arc::into_inner(found).unwrap().into_inner().unwrap()
  }

  #[test]
  fn a_failing_export_is_logged_once_and_its_recovery_once() {
    let (reported, _) = Reported::new(Signal::Traces, ());
    let logged = messages(|| {
      for result in [
        Ok(()),
        failure("down"),
        failure("down"),
        Ok(()),
        Ok(()),
        failure("down"),
      ] {
        // The SDK must not log the failure again.
        assert!(reported.report(result).is_ok());
      }
    });
    assert_eq!(logged.len(), 3, "{logged:?}");
    assert!(logged[0].contains("Could not export traces"), "{logged:?}");
    assert!(logged[1].contains("works again"), "{logged:?}");
    assert!(logged[2].contains("Could not export traces"), "{logged:?}");
  }

  #[test]
  fn a_refused_credential_points_to_the_headers() {
    for error in [
      "TonicTracesClient export failed with gRPC code: Unauthenticated",
      "TonicTracesClient export failed with gRPC code: Internal",
      "HTTP export failed with status code: 401",
    ] {
      assert!(
        hint(error).contains("OTEL_EXPORTER_OTLP_HEADERS"),
        "{error}"
      );
    }
    for error in [
      "TonicTracesClient export failed with gRPC code: Unavailable",
      "TonicTracesClient export failed with gRPC code: Unknown: transport error: received fatal alert: CertificateRequired",
    ] {
      assert_eq!(hint(error), "", "{error}");
    }
    assert!(hint("HTTP export failed: network error").contains("endpoint"));
  }

  #[test]
  fn drop_process_disk_io_skips_the_callback_and_keeps_other_metrics() {
    use opentelemetry::metrics::MeterProvider as _;
    use opentelemetry_sdk::metrics::InMemoryMetricExporter;

    let exporter = InMemoryMetricExporter::default();
    let provider = SdkMeterProvider::builder()
      .with_periodic_exporter(exporter.clone())
      .with_view(drop_process_disk_io)
      .build();
    let meter = provider.meter(PROCESS_METER_SCOPE);

    let disk_io_ran = Arc::new(AtomicBool::new(false));
    let disk_io_flag = Arc::clone(&disk_io_ran);
    let _disk_io = meter
      .u64_observable_counter(PROCESS_DISK_IO)
      .with_callback(move |instrument| {
        disk_io_flag.store(true, Ordering::SeqCst);
        instrument.observe(1, &[]);
      })
      .build();

    let _memory = meter
      .u64_observable_gauge("process.memory.usage")
      .with_callback(|instrument| {
        instrument.observe(42, &[]);
      })
      .build();

    provider.force_flush().unwrap();
    let exported = exporter.get_finished_metrics().unwrap();
    let names: Vec<_> = exported
      .iter()
      .flat_map(|resource| resource.scope_metrics())
      .flat_map(|scope| scope.metrics())
      .map(|metric| metric.name().to_string())
      .collect();

    assert!(
      !disk_io_ran.load(Ordering::SeqCst),
      "dropped process.disk.io callback must not run"
    );
    assert!(
      !names.iter().any(|name| name == PROCESS_DISK_IO),
      "process.disk.io must not be exported: {names:?}"
    );
    assert!(
      names.iter().any(|name| name == "process.memory.usage"),
      "other process metrics must still be exported: {names:?}"
    );

    provider.shutdown().unwrap();
  }

  /// Router reader returning one healthy IPv4 interface.
  struct StaticRouter;

  impl routeros_ddns::ddns::RouterReader for StaticRouter {
    async fn annotations(
      &self,
    ) -> Result<Vec<routeros_ddns::ddns::Subdomain>, routeros_ddns::ddns::RouterReadError> {
      Ok(Vec::new())
    }

    async fn addresses(
      &self,
    ) -> Result<routeros_ddns::ddns::state::RouterSnapshot, routeros_ddns::ddns::RouterReadError>
    {
      let mut addresses = std::collections::BTreeMap::new();
      addresses.insert("wan".to_string(), "198.51.100.10".to_string());
      Ok(routeros_ddns::ddns::state::RouterSnapshot::new(
        addresses,
        std::collections::BTreeMap::new(),
      ))
    }
  }

  /// Provider that refuses reads with a remote error message, producing a
  /// confined `UserError` inside a completed reconciliation cycle.
  struct RefusingProvider {
    remote_error: &'static str,
  }

  impl routeros_ddns::provider::Provider for RefusingProvider {
    fn name(&self) -> &'static str {
      "refusing"
    }

    async fn read(
      &self,
      names: &[routeros_ddns::ddns::state::RecordKey],
    ) -> Result<routeros_ddns::provider::ReadResult, routeros_ddns::provider::ProviderError> {
      let failures = names
        .iter()
        .cloned()
        .map(|key| {
          (
            key,
            routeros_ddns::provider::ProviderError::CredentialsRejected {
              detail: self.remote_error.to_string(),
            },
          )
        })
        .collect();
      Ok(routeros_ddns::provider::ReadResult {
        records: Vec::new(),
        failures,
      })
    }

    async fn create(
      &self,
      _record: &routeros_ddns::provider::NewRecord,
    ) -> Result<routeros_ddns::provider::ProviderRecord, routeros_ddns::provider::ProviderError>
    {
      unreachable!("blocked record must not be created")
    }

    async fn update(
      &self,
      _id: &routeros_ddns::provider::RecordId,
      _change: &routeros_ddns::provider::RecordChange,
    ) -> Result<routeros_ddns::provider::ProviderRecord, routeros_ddns::provider::ProviderError>
    {
      unreachable!("blocked record must not be updated")
    }

    async fn delete(
      &self,
      _id: &routeros_ddns::provider::RecordId,
    ) -> Result<(), routeros_ddns::provider::ProviderError> {
      unreachable!("blocked record must not be deleted")
    }
  }

  #[tokio::test]
  async fn cycle_user_error_stays_out_of_span_events_and_status_while_correlating_otlp_logs() {
    use opentelemetry::logs::AnyValue;
    use opentelemetry::trace::Status;
    use opentelemetry_sdk::logs::InMemoryLogExporter;
    use opentelemetry_sdk::trace::InMemorySpanExporter;
    use routeros_ddns::db::SurrealStore;
    use routeros_ddns::ddns::state::{Declaration, RecordKey, Source};
    use routeros_ddns::ddns::{CycleOptions, DDNSController};
    use tracing::instrument::WithSubscriber as _;
    use tracing_subscriber::layer::SubscriberExt as _;

    const REMOTE_ERROR: &str = "remote-server-secret-error-payload";

    let span_exporter = InMemorySpanExporter::default();
    let log_exporter = InMemoryLogExporter::default();
    let tracer_provider = SdkTracerProvider::builder()
      .with_simple_exporter(span_exporter.clone())
      .build();
    let logger_provider = SdkLoggerProvider::builder()
      .with_simple_exporter(log_exporter.clone())
      .build();
    let telemetry = Telemetry {
      warnings: Vec::new(),
      traces: Some(SignalProvider {
        provider: tracer_provider.clone(),
        failing: Arc::new(AtomicBool::new(false)),
      }),
      metrics: None,
      logs: Some(SignalProvider {
        provider: logger_provider.clone(),
        failing: Arc::new(AtomicBool::new(false)),
      }),
    };

    let subscriber = tracing_subscriber::registry().with(telemetry.layer(LevelFilter::INFO, &[]));

    let store = Arc::new(SurrealStore::memory().await.unwrap());
    let router = Arc::new(StaticRouter);
    let provider = Arc::new(RefusingProvider {
      remote_error: REMOTE_ERROR,
    });
    let mut options = CycleOptions::default();
    options.annotations = false;
    options.apply_changes = false;
    options.write_check = false;
    let declarations = vec![Declaration::new(
      RecordKey::new("blocked.example.com", 4),
      "wan",
      Source::CLI,
    )];
    let mut controller = DDNSController::new(store, router, provider, options, declarations)
      .await
      .unwrap();

    let report = controller
      .poll_with(true, |result| {
        if let Ok(report) = result {
          crate::report::emit(report, None, false, true);
        }
      })
      .with_subscriber(subscriber)
      .await
      .unwrap();
    assert!(
      report
        .errors()
        .iter()
        .any(|error| error.message().contains(REMOTE_ERROR)),
      "expected a UserError with the remote text: {:?}",
      report.errors()
    );

    tracer_provider.force_flush().unwrap();
    logger_provider.force_flush().unwrap();

    let spans = span_exporter.get_finished_spans().unwrap();
    let cycle = spans
      .iter()
      .find(|span| span.name == "rosddns.cycle")
      .expect("rosddns.cycle span must be recorded");
    assert!(
      cycle.events.is_empty(),
      "rosddns.cycle must not copy tracing events into span events: {:?}",
      cycle.events
    );
    assert_eq!(
      cycle.status,
      Status::Unset,
      "confined UserErrors must not flip rosddns.cycle to Status::Error"
    );
    assert!(
      !cycle
        .attributes
        .iter()
        .any(|attribute| attribute.key.as_str() == "error.type"),
      "completed cycle must not set error.type: {:?}",
      cycle.attributes
    );
    for span in &spans {
      let dumped = format!(
        "{} {:?} {:?} {:?}",
        span.name, span.attributes, span.events, span.status
      );
      assert!(
        !dumped.contains(REMOTE_ERROR),
        "raw error text leaked into span {}: {dumped}",
        span.name
      );
    }

    let logs = log_exporter.get_emitted_logs().unwrap();
    let error_log = logs
      .iter()
      .find(|entry| {
        matches!(
          entry.record.body(),
          Some(AnyValue::String(text)) if text.as_str().contains(REMOTE_ERROR)
        )
      })
      .expect("OTLP log bridge must receive the UserError log record");
    let trace_context = error_log
      .record
      .trace_context()
      .expect("OTLP log record must carry trace context from rosddns.cycle");
    assert_eq!(trace_context.trace_id, cycle.span_context.trace_id());
    assert_eq!(trace_context.span_id, cycle.span_context.span_id());

    telemetry.shutdown().await;
  }

  /// Span exporter that fails or succeeds immediately according to `should_fail`.
  #[derive(Debug, Clone)]
  struct SwitchableSpanExporter {
    should_fail: Arc<AtomicBool>,
    attempts: Arc<std::sync::atomic::AtomicUsize>,
  }

  impl opentelemetry_sdk::trace::SpanExporter for SwitchableSpanExporter {
    async fn export(&self, _batch: Vec<SpanData>) -> OTelSdkResult {
      self.attempts.fetch_add(1, Ordering::SeqCst);
      if self.should_fail.load(Ordering::SeqCst) {
        Err(OTelSdkError::InternalFailure("connection refused".into()))
      } else {
        Ok(())
      }
    }
  }

  /// Collect messages emitted while `future` runs.
  async fn messages_async(future: impl std::future::Future<Output = ()>) -> Vec<String> {
    struct Capture(Arc<Mutex<Vec<String>>>);
    impl<S: Subscriber> Layer<S> for Capture {
      fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
      ) {
        struct Message<'a>(&'a Mutex<Vec<String>>);
        impl tracing::field::Visit for Message<'_> {
          fn record_debug(&mut self, _field: &tracing::field::Field, value: &dyn Debug) {
            self.0.lock().unwrap().push(format!("{value:?}"));
          }
        }
        event.record(&mut Message(&self.0));
      }
    }
    use tracing::instrument::WithSubscriber as _;
    use tracing_subscriber::layer::SubscriberExt as _;
    let found = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(Capture(Arc::clone(&found)));
    future.with_subscriber(subscriber).await;
    Arc::into_inner(found).unwrap().into_inner().unwrap()
  }

  #[tokio::test]
  async fn shutdown_warns_when_final_export_fails_immediately_even_after_earlier_failure() {
    use opentelemetry::trace::Tracer as _;

    let should_fail = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (reported, failing) = Reported::new(
      Signal::Traces,
      SwitchableSpanExporter {
        should_fail: Arc::clone(&should_fail),
        attempts: Arc::clone(&attempts),
      },
    );
    let provider = SdkTracerProvider::builder()
      .with_batch_exporter(reported)
      .build();
    let tracer = provider.tracer("test");

    // First export fails before shutdown so `failing` is already true.
    tracer.in_span("first", |_| {});
    provider.force_flush().unwrap();
    assert!(failing.load(Ordering::Acquire));

    // Queue a final span that fails immediately during shutdown.
    tracer.in_span("final", |_| {});
    let telemetry = Telemetry {
      warnings: Vec::new(),
      traces: Some(SignalProvider { provider, failing }),
      metrics: None,
      logs: None,
    };

    let started = std::time::Instant::now();
    let logged = messages_async(telemetry.shutdown()).await;
    assert!(
      started.elapsed() < Duration::from_secs(2),
      "immediate failure should not wait for the shutdown timeout"
    );
    assert!(
      attempts.load(Ordering::SeqCst) >= 2,
      "expected both the earlier export and the final flush to run"
    );
    assert!(
      logged
        .iter()
        .any(|line| line.contains("The last traces could not be sent.")),
      "expected shutdown warning after immediate final flush failure: {logged:?}"
    );
  }

  #[tokio::test]
  async fn shutdown_stays_quiet_when_final_export_recovers() {
    use opentelemetry::trace::Tracer as _;

    let should_fail = Arc::new(AtomicBool::new(true));
    let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (reported, failing) = Reported::new(
      Signal::Traces,
      SwitchableSpanExporter {
        should_fail: Arc::clone(&should_fail),
        attempts: Arc::clone(&attempts),
      },
    );
    let provider = SdkTracerProvider::builder()
      .with_batch_exporter(reported)
      .build();
    let tracer = provider.tracer("test");

    // Earlier export fails, then the collector recovers before shutdown.
    tracer.in_span("first", |_| {});
    provider.force_flush().unwrap();
    assert!(failing.load(Ordering::Acquire));

    should_fail.store(false, Ordering::SeqCst);
    tracer.in_span("final", |_| {});
    let telemetry = Telemetry {
      warnings: Vec::new(),
      traces: Some(SignalProvider { provider, failing }),
      metrics: None,
      logs: None,
    };

    let logged = messages_async(telemetry.shutdown()).await;
    assert!(
      !logged
        .iter()
        .any(|line| line.contains("The last traces could not be sent")),
      "recovered final flush must not warn about lost telemetry: {logged:?}"
    );
  }
}
