//! Log output on stdout: the `tracing` subscriber of the executable.
//!
//! Every line keeps the format the application has always printed:
//! `<UTC timestamp> <LEVEL> [<target>] <message>`, for example
//! `2026-12-11T16:48:19.642Z INFO  [rosddns] rosddns 0.1.0 (database schema 3)`.
//! The level is padded to five characters and coloured when stdout is a
//! terminal; `CLICOLOR`, `CLICOLOR_FORCE` and `NO_COLOR` work as before.
//! Spans are not printed.
//!
//! The operator's level applies to the crates of this workspace. Other crates
//! (the database engine, the HTTP and TLS stacks) print only warnings and
//! errors, and nothing when the operator's level is lower than `warn`.
//! The same subscriber feeds the OTLP export (`telemetry`), with the events and
//! spans of this workspace only.
//! Crates that log through `log` instead of `tracing` reach the subscriber
//! through `tracing-log` and follow the same rule.

use std::fmt::Write as _;

use colored::Colorize as _;
use time::OffsetDateTime;
use time::format_description::FormatItem;
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::Layer as _;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt as _;

use crate::telemetry::Telemetry;

/// The crates of this workspace, which log at the operator's level.
const OWN_TARGETS: [&str; 5] = [
  "rosddns",
  "rosddns_config",
  "routeros_ddns",
  "routeros_ddns_providers",
  "sliding_log_limiter",
];

/// Warns at every failed export. `telemetry` logs the first failure and the
/// recovery, so these lines would only repeat it.
const OTLP_EXPORTER: &str = "opentelemetry-otlp";

/// Millisecond UTC timestamps, as `2026-12-11T16:48:19.642Z`.
const TIMESTAMP: &[FormatItem<'static>] = time::macros::format_description!(
  "[year]-[month]-[day]T[hour]:[minute]:[second].[subsecond digits:3]Z"
);

/// The `tracing` level of the operator's `--log-level` value.
///
/// The option keeps the parser of `log::LevelFilter`, so it accepts and
/// refuses the same values, with the same message, as before.
pub fn level(level: log::LevelFilter) -> LevelFilter {
  match level {
    log::LevelFilter::Off => LevelFilter::OFF,
    log::LevelFilter::Error => LevelFilter::ERROR,
    log::LevelFilter::Warn => LevelFilter::WARN,
    log::LevelFilter::Info => LevelFilter::INFO,
    log::LevelFilter::Debug => LevelFilter::DEBUG,
    log::LevelFilter::Trace => LevelFilter::TRACE,
  }
}

/// Install the subscriber: stdout with `level` for this workspace's crates, and the
/// layers of `telemetry`.
///
/// Also routes `log` records of other crates into `tracing`. Fails when a
/// subscriber or a `log` logger is already installed.
pub fn init(
  level: LevelFilter,
  #[cfg_attr(not(feature = "otlp"), allow(unused_variables))] telemetry: &Telemetry,
) -> Result<(), tracing_subscriber::util::TryInitError> {
  let subscriber = tracing_subscriber::registry();
  #[cfg(feature = "otlp")]
  let subscriber = subscriber.with(telemetry.layer(level));
  subscriber
    .with(
      tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .event_format(LineFormat)
        .with_writer(std::io::stdout)
        .with_filter(filter(level)),
    )
    .try_init()
}

/// `level` for this workspace's crates; for any other crate the lower of
/// `level` and `warn`.
pub fn filter(level: LevelFilter) -> Targets {
  let others = if level > LevelFilter::WARN {
    LevelFilter::WARN
  } else {
    level
  };
  own_targets(level)
    .with_default(others)
    .with_target(OTLP_EXPORTER, others.min(LevelFilter::ERROR))
}

/// `level` for this workspace's crates and nothing from any other crate.
pub fn own_targets(level: LevelFilter) -> Targets {
  OWN_TARGETS.iter().fold(Targets::new(), |targets, target| {
    targets.with_target(*target, level)
  })
}

/// The application's line format (see the module documentation).
pub struct LineFormat;

impl<S, N> FormatEvent<S, N> for LineFormat
where
  S: Subscriber + for<'a> LookupSpan<'a>,
  N: for<'a> FormatFields<'a> + 'static,
{
  fn format_event(
    &self,
    _context: &FmtContext<'_, S, N>,
    mut writer: Writer<'_>,
    event: &Event<'_>,
  ) -> std::fmt::Result {
    let timestamp = OffsetDateTime::now_utc()
      .format(TIMESTAMP)
      .map_err(|_| std::fmt::Error)?;
    let metadata = event.metadata();
    let mut fields = Fields::default();
    event.record(&mut fields);
    // `log` records carry their own target in a field (tracing-log).
    let target = fields.log_target.as_deref().unwrap_or(metadata.target());
    writeln!(
      writer,
      "{timestamp} {} [{target}] {}{}",
      level_text(*metadata.level()),
      fields.message,
      fields.others
    )
  }
}

/// The level padded to five characters, coloured as before.
fn level_text(level: Level) -> String {
  let padded = format!("{:<5}", level.to_string());
  match level {
    Level::ERROR => padded.red().to_string(),
    Level::WARN => padded.yellow().to_string(),
    Level::INFO => padded.cyan().to_string(),
    Level::DEBUG => padded.purple().to_string(),
    Level::TRACE => padded.normal().to_string(),
  }
}

/// The message of an event, and its other fields as ` key=value`.
#[derive(Default)]
struct Fields {
  message: String,
  others: String,
  log_target: Option<String>,
}

impl Visit for Fields {
  fn record_str(&mut self, field: &Field, value: &str) {
    match field.name() {
      "message" => self.message.push_str(value),
      "log.target" => self.log_target = Some(value.to_string()),
      name if name.starts_with("log.") => {}
      name => {
        if value.is_empty() || value.chars().any(|c| c.is_whitespace() || c == '"') {
          let _ = write!(self.others, " {name}={value:?}");
        } else {
          let _ = write!(self.others, " {name}={value}");
        }
      }
    }
  }

  fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
    match field.name() {
      "message" => {
        let _ = write!(self.message, "{value:?}");
      }
      name if name.starts_with("log.") => {}
      name => {
        let _ = write!(self.others, " {name}={value:?}");
      }
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::{Arc, Mutex};

  /// A writer that keeps everything written to it.
  #[derive(Clone, Default)]
  struct Buffer(Arc<Mutex<Vec<u8>>>);

  impl std::io::Write for Buffer {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(bytes);
      Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  /// Run `emit` under the stdout layer with `level`; return the printed lines.
  fn capture(level: LevelFilter, emit: impl FnOnce()) -> Vec<String> {
    colored::control::set_override(false);
    let buffer = Buffer::default();
    let writer = buffer.clone();
    let subscriber = tracing_subscriber::registry().with(
      tracing_subscriber::fmt::layer()
        .with_ansi(false)
        .event_format(LineFormat)
        .with_writer(move || writer.clone())
        .with_filter(filter(level)),
    );
    tracing::subscriber::with_default(subscriber, emit);
    let text = String::from_utf8(buffer.0.lock().unwrap().clone()).unwrap();
    text.lines().map(str::to_string).collect()
  }

  /// The line without its timestamp, after checking the timestamp's shape.
  fn without_timestamp(line: &str) -> &str {
    let (timestamp, rest) = line.split_once(' ').unwrap();
    assert_eq!(timestamp.len(), "2026-12-11T16:48:19.642Z".len(), "{line}");
    assert!(
      timestamp.ends_with('Z') && timestamp.as_bytes()[10] == b'T',
      "{line}"
    );
    assert!(timestamp.as_bytes()[19] == b'.', "{line}");
    rest
  }

  #[test]
  fn a_line_has_the_timestamp_the_padded_level_the_target_and_the_message() {
    let lines = capture(LevelFilter::INFO, || {
      tracing::info!(target: "rosddns", "rosddns {}", "0.1.0");
      tracing::warn!(target: "routeros_ddns::ddns", "a warning");
      tracing::error!(target: "rosddns_config::configuration", "an error");
    });
    let lines: Vec<&str> = lines.iter().map(|line| without_timestamp(line)).collect();
    assert_eq!(
      lines,
      [
        "INFO  [rosddns] rosddns 0.1.0",
        "WARN  [routeros_ddns::ddns] a warning",
        "ERROR [rosddns_config::configuration] an error",
      ]
    );
  }

  #[test]
  fn other_crates_print_only_warnings_even_at_debug() {
    let lines = capture(LevelFilter::DEBUG, || {
      tracing::debug!(target: "rosddns", "ours");
      tracing::debug!(target: "routeros_ddns_providers::cloudflare", "ours too");
      tracing::info!(target: "surrealdb::core", "theirs");
      tracing::warn!(target: "hyper_util::client", "their warning");
    });
    let lines: Vec<&str> = lines.iter().map(|line| without_timestamp(line)).collect();
    assert_eq!(
      lines,
      [
        "DEBUG [rosddns] ours",
        "DEBUG [routeros_ddns_providers::cloudflare] ours too",
        "WARN  [hyper_util::client] their warning",
      ]
    );
  }

  #[test]
  fn the_warnings_of_the_exporter_are_left_to_our_own_report() {
    let lines = capture(LevelFilter::DEBUG, || {
      tracing::warn!(target: "opentelemetry-otlp", "at every attempt");
      tracing::warn!(target: "opentelemetry_sdk", "queue full");
    });
    let lines: Vec<&str> = lines.iter().map(|line| without_timestamp(line)).collect();
    assert_eq!(lines, ["WARN  [opentelemetry_sdk] queue full"]);
  }

  #[test]
  fn below_warn_the_operator_level_applies_to_every_crate() {
    let lines = capture(LevelFilter::ERROR, || {
      tracing::warn!(target: "rosddns", "hidden");
      tracing::warn!(target: "hyper_util::client", "hidden too");
      tracing::error!(target: "hyper_util::client", "shown");
    });
    let lines: Vec<&str> = lines.iter().map(|line| without_timestamp(line)).collect();
    assert_eq!(lines, ["ERROR [hyper_util::client] shown"]);
    assert!(capture(LevelFilter::OFF, || tracing::error!(target: "rosddns", "x")).is_empty());
  }

  #[test]
  fn fields_other_than_the_message_follow_it_and_spans_are_not_printed() {
    let lines = capture(LevelFilter::INFO, || {
      let span = tracing::info_span!(target: "rosddns", "rosddns.cycle", attempt = 1);
      let _entered = span.enter();
      tracing::info!(target: "rosddns", zone = "example.com", "read");
    });
    let lines: Vec<&str> = lines.iter().map(|line| without_timestamp(line)).collect();
    assert_eq!(lines, ["INFO  [rosddns] read zone=example.com"]);
  }
}
