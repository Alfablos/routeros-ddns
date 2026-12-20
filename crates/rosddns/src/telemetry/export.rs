//! The OpenTelemetry providers and exporters behind [`Settings`].

use std::fmt::Debug;
use std::path::PathBuf;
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

/// The running exports. [`Telemetry::shutdown`] sends what is still queued.
pub struct Telemetry {
  /// What the operator must know; the caller prints it.
  pub warnings: Vec<String>,
  traces: Option<SdkTracerProvider>,
  metrics: Option<SdkMeterProvider>,
  logs: Option<SdkLoggerProvider>,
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
  if let Some(provider) = &telemetry.metrics {
    #[allow(clippy::disallowed_methods)] // This is the executable, which installs it.
    opentelemetry::global::set_meter_provider(provider.clone());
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
      SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_batch_exporter(Reported::new(Signal::Traces, exporter))
        .build()
    }),
    metrics: metrics.map(|exporter| {
      let mut builder = SdkMeterProvider::builder()
        .with_resource(resource.clone())
        .with_periodic_exporter(Reported::new(Signal::Metrics, exporter));
      if !process_io_available() {
        builder = builder.with_view(drop_process_disk_io);
      }
      builder.build()
    }),
    logs: logs.map(|exporter| {
      SdkLoggerProvider::builder()
        .with_resource(resource.clone())
        .with_batch_exporter(Reported::new(Signal::Logs, exporter))
        .build()
    }),
  })
}

impl Telemetry {
  /// The subscriber layers that feed the exports: spans of this workspace at any
  /// log level, and its log events at the operator's `level`, as on stdout.
  ///
  /// Other crates are left out. The HTTP and gRPC stacks log while they send
  /// telemetry, so exporting their events would create new ones without end.
  pub fn layer<S>(
    &self,
    level: LevelFilter,
    extra: &[(String, LevelFilter)],
  ) -> impl Layer<S> + use<S>
  where
    S: Subscriber + for<'a> LookupSpan<'a> + Send + Sync,
  {
    let traces = self.traces.as_ref().map(|provider| {
      tracing_opentelemetry::layer()
        .with_tracer(provider.tracer("rosddns"))
        .with_filter(logging::own_targets(LevelFilter::INFO))
    });
    let logs = self.logs.as_ref().map(|provider| {
      OpenTelemetryTracingBridge::new(provider).with_filter(logging::otlp_log_targets(level, extra))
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
    let Self {
      traces,
      metrics,
      logs,
      ..
    } = self;
    let stops: [(Signal, Option<Stop>); 3] = [
      (
        Signal::Traces,
        traces.map(|provider| -> Stop {
          Box::new(move || provider.shutdown_with_timeout(SHUTDOWN_LIMIT))
        }),
      ),
      (
        Signal::Metrics,
        metrics.map(|provider| -> Stop {
          Box::new(move || provider.shutdown_with_timeout(SHUTDOWN_LIMIT))
        }),
      ),
      (
        Signal::Logs,
        logs.map(|provider| -> Stop {
          Box::new(move || provider.shutdown_with_timeout(SHUTDOWN_LIMIT))
        }),
      ),
    ];
    let running: Vec<_> = stops
      .into_iter()
      .filter_map(|(signal, stop)| {
        let stop = stop?;
        let (done, result) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || done.send(stop()));
        Some((signal, result))
      })
      .collect();
    let deadline = tokio::time::Instant::now() + SHUTDOWN_LIMIT;
    for (signal, result) in running {
      if !matches!(
        tokio::time::timeout_at(deadline, result).await,
        Ok(Ok(Ok(())))
      ) {
        tracing::warn!(
          "The last {} could not be sent within {} seconds.",
          signal.name(),
          SHUTDOWN_LIMIT.as_secs()
        );
      }
    }
  }
}

/// An exporter that logs a failure once, and once its end.
///
/// The SDK logs every failed export, so a collector that is down would fill the
/// log. This wrapper reports the failure itself and hides it from the SDK.
#[derive(Debug)]
struct Reported<E> {
  signal: Signal,
  exporter: E,
  failing: AtomicBool,
}

impl<E> Reported<E> {
  fn new(signal: Signal, exporter: E) -> Self {
    Self {
      signal,
      exporter,
      failing: AtomicBool::new(false),
    }
  }

  fn report(&self, result: OTelSdkResult) -> OTelSdkResult {
    let signal = self.signal.name();
    match result {
      Ok(()) => {
        if self.failing.swap(false, Ordering::Relaxed) {
          tracing::info!("The export of {signal} works again.");
        }
        Ok(())
      }
      Err(OTelSdkError::AlreadyShutdown) => Err(OTelSdkError::AlreadyShutdown),
      Err(error) => {
        if !self.failing.swap(true, Ordering::Relaxed) {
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
    let reported = Reported::new(Signal::Traces, ());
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
}
