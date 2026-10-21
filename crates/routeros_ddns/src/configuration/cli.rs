use crate::dns::providers::ProviderCliAuth;
use crate::routeros::RouterOSCliConfig;
use clap::builder::PossibleValue;
use clap::{Args, ValueEnum};
use clap::{Parser, Subcommand};
use std::fmt::{Display, Formatter};

#[derive(Parser)]
#[command(
  about = "Read-only RouterOS-to-Cloudflare DNS reconciliation.",
  long_about = None
)]
pub struct CLIConfig {
  #[command(flatten)]
  pub ros_config: RouterOSCliConfig,
  #[arg(short, long, value_name = "PROVIDER", aliases = ["dns-provider"])]
  pub provider: Option<String>,
  /// Override the read-only DNS API base URL (Cloudflare v4 by default).
  #[arg(long, value_name = "URL")]
  pub dns_endpoint: Option<String>,
  /// Permit plaintext HTTP to the DNS provider API (sends provider credentials unencrypted).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
  pub allow_provider_http: Option<bool>,
  #[command(flatten)]
  pub(crate) provider_auth: Option<ProviderCliAuth>,
  /// Log verbosity.
  #[arg(long, short = 'v', value_name = "LEVEL", alias = "verbosity")]
  pub log_level: Option<log::LevelFilter>,

  /// Repeatable. Mapping between interface and DNS record. ONLY RECORDS of type A are supported. INTERFACE:DNS_RECORD(S)
  /// Example: pppoe1:my.domain.com pppoe1:first.domain.com,second.domain.com
  #[arg(long, short = 'm', value_name = "INTERFACE:DNS_RECORD(S)", aliases = ["iface-mapping", "mapping", "map"])]
  pub interface_mapping: Vec<String>,
  /// Reject declarations of the same record from different sources (default: true).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true")]
  pub strict: Option<bool>,
  /// Merge explicitly supplied fields by source priority in non-strict mode (default: true).
  #[arg(long, value_name = "BOOLEAN", num_args = 0..=1, default_missing_value = "true")]
  pub priority_fallback: Option<bool>,
  #[command(flatten)]
  pub db_config: DBConfig,
  /// Keep polling. Defaults to false for preview, true without a subcommand.
  #[arg(long, value_name = "BOOLEAN", global = true)]
  pub r#loop: Option<bool>,
  #[command(subcommand)]
  pub command: Option<Cmd>,
}

#[derive(Subcommand, Clone)]
pub enum Cmd {
  /// Show proposed DNS changes without changing DNS or the persistent database.
  #[command(visible_aliases = ["dry-run", "diff"])]
  Preview,
  /// Dump configuration with credentials redacted to stdout (default) or a file.
  DumpConfig {
    /// The path where to save the JSON configuration
    #[arg(short = 'o', long, value_name = "PATH")]
    path: Option<String>,
  },
}

/// Storage location plus whether internal storage was explicitly requested.
///
/// Configuration validation may infer `External` from connection options when
/// the location is `InternalDefault`. The same options conflict with an explicit
/// `Internal` choice. Both internal variants use the same embedded engine once
/// that validation has completed.
#[derive(Clone, ValueEnum)]
pub enum DBLocation {
  /// Connect to an independently running SurrealDB service.
  External,
  // The user passed "internal" as a parameter
  Internal,
  // The user did not pass a parameter, so we use the default value
  InternalDefault,
}

impl DBLocation {
  pub fn as_str(&self) -> &str {
    match self {
      Self::External => "external",
      Self::Internal => "internal",
      Self::InternalDefault => "internal-default",
    }
  }
}

impl Display for DBLocation {
  fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
    f.write_str(self.as_str())
  }
}

/// Optional CLI database settings, before environment merging and validation.
///
/// `None` preserves omission so configuration can distinguish inferred choices
/// from explicit requests. This type is input configuration, not persisted state.
///
/// This group deliberately disables Clap's automatic command descriptions:
/// these Rustdoc paragraphs describe a Rust input type, not the whole program.
/// The top-level CLI owns its operator-facing `--help` description.
#[derive(Args)]
#[command(about = None, long_about = None)]
pub struct DBConfig {
  #[arg(long, visible_aliases = ["database-type"])]
  pub db_type: Option<DBLocation>,
  #[arg(long, visible_aliases = ["database-user", "db-username", "database-username"])]
  pub db_user: Option<String>,
  /// Authentication scope for an external database.
  #[arg(long, visible_aliases = ["database-auth-type", "database-authentication-type"], value_parser = [PossibleValue::new("root"), PossibleValue::new("database"), PossibleValue::new("namespace")])]
  pub db_auth_type: Option<String>,
  #[arg(long, visible_aliases = ["database-endpoint"])]
  pub db_endpoint: Option<String>,
  #[arg(long, visible_aliases = ["database-passord", "db-pass", "database-password"])]
  pub db_password: Option<String>,
  #[arg(long, visible_aliases = ["db", "db-name", "database-name", "dbname"])]
  pub database: Option<String>,
  #[arg(long, visible_aliases = ["database-namespace", "ns"])]
  pub db_namespace: Option<String>,
}
