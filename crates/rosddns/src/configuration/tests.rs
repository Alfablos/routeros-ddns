use super::*;
use crate::configuration::cli::DBLocation;
use clap::Parser;
use routeros_ddns::db::{AuthScope, DEFAULT_DATABASE, DEFAULT_NAMESPACE, DatabaseOptions};
use routeros_ddns::provider::RequestLimit;
use secrecy::ExposeSecret;
use std::env::VarError;
use std::num::NonZeroU32;

fn auth_cli() -> CLIConfig {
  CLIConfig {
    provider: Some("cloudflare".into()),
    ..Default::default()
  }
}

/// Environment lookup with baseline RouterOS endpoint and Cloudflare credentials.
fn env<'a>(
  values: &'a [(&str, &str)],
) -> impl Fn(&str) -> std::result::Result<String, VarError> + 'a {
  move |key| {
    values
      .iter()
      .find(|(name, _)| *name == key)
      .map(|(_, value)| (*value).to_owned())
      .or_else(|| (key == "ROSDDNS_ROUTEROS_ENDPOINT").then(|| "https://router.example.com".into()))
      .or_else(|| {
        (key == "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
          .then(|| "global:operator@example.com:env-key".into())
      })
      .ok_or(VarError::NotPresent)
  }
}

/// Environment lookup containing only `values`, with no baseline defaults.
fn bare_env<'a>(
  values: &'a [(&str, &str)],
) -> impl Fn(&str) -> std::result::Result<String, VarError> + 'a {
  move |key| {
    values
      .iter()
      .find(|(name, _)| *name == key)
      .map(|(_, value)| (*value).to_owned())
      .ok_or(VarError::NotPresent)
  }
}

fn parse_env(cli: &CLIConfig, values: &[(&str, &str)]) -> Result<AppConfig> {
  parse_with_env(cli, &env(values)).map(|(config, _)| config)
}

fn cfg(cli: &CLIConfig, values: &[(&str, &str)]) -> AppConfig {
  parse_env(cli, values).unwrap()
}

fn env_cfg(values: &[(&str, &str)]) -> AppConfig {
  cfg(&auth_cli(), values)
}

fn err_env(values: &[(&str, &str)], subjects: &[&str]) {
  assert_message(parse_env(&auth_cli(), values), subjects);
}

fn verified(ca: Option<&str>, bundle: Option<&str>) -> TransportPolicy {
  TransportPolicy::Verified {
    ca_cert: ca.map(Into::into),
    root_bundle: bundle.map(Into::into),
  }
}

fn database(cli: &CLIConfig, values: &[(&str, &str)]) -> Result<ResolvedDatabaseConfig> {
  parse_db_config(&parse_env(cli, values)?.database)
}

fn external_db(cli: &CLIConfig, values: &[(&str, &str)]) -> Result<DatabaseOptions> {
  let mut all = vec![
    ("ROSDDNS_DATABASE_USER", "db_user"),
    ("ROSDDNS_DATABASE_PASSWORD", "secret"),
  ];
  all.extend_from_slice(values);
  database_options(&database(cli, &all)?)
}

fn transport_of(options: &DatabaseOptions) -> &TransportPolicy {
  match options {
    DatabaseOptions::External(external) => &external.transport,
    DatabaseOptions::Memory => panic!("external options selected memory"),
  }
}

fn assert_message<T>(result: Result<T>, subjects: &[&str]) {
  let error = match result {
    Err(ConfigError::Message(message)) => message.to_lowercase(),
    Err(other) => panic!("expected a configuration validation error, got {other}"),
    Ok(_) => panic!("invalid configuration was accepted"),
  };
  for subject in subjects {
    assert!(error.contains(subject), "missing {subject:?} in {error:?}");
  }
}

fn assert_provider_http_refused<T>(result: Result<T>) {
  let raw = match &result {
    Err(ConfigError::Message(message)) => message.clone(),
    _ => String::new(),
  };
  assert_message(
    result,
    &["http://", "allow-provider-http", "allow_provider_http"],
  );
  for secret in ["cli-key", "operator@example.com", "provider.example.com"] {
    assert!(!raw.contains(secret), "error exposed {secret}: {raw}");
  }
}

/// Exhaustive transport policy matrices for RouterOS and the DNS provider,
/// cross-peer independence, and credential-safe URL validation.
#[test]
fn routeros_and_provider_transport_matrices_enforce_every_combination() {
  for strict in ["true", "false"] {
    for scheme in ["https", "http"] {
      for allow in [false, true] {
        for skip in [false, true] {
          for ca in [false, true] {
            let endpoint = format!("{scheme}://router.example.com");
            let mut values = vec![
              ("ROSDDNS_ROUTEROS_ENDPOINT", endpoint.as_str()),
              ("ROSDDNS_STRICT", strict),
              (
                "ROSDDNS_ROUTEROS_ALLOW_HTTP",
                if allow { "true" } else { "false" },
              ),
              (
                "ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
                if skip { "true" } else { "false" },
              ),
            ];
            if ca {
              values.push(("ROSDDNS_ROUTEROS_CA_CERT", "router-ca.pem"));
            }
            let result = parse_env(&auth_cli(), &values);
            let expected = match (scheme, allow, skip, ca) {
              ("https", false, false, false) => Some(TransportPolicy::default()),
              ("https", false, false, true) => Some(verified(Some("router-ca.pem"), None)),
              ("https", false, true, false) => Some(TransportPolicy::Unverified),
              ("http", true, false, false) => Some(TransportPolicy::Http),
              _ => None,
            };
            match expected {
              Some(policy) => assert_eq!(result.unwrap().ros_transport, policy),
              None => {
                let subjects: &[&str] = match (scheme, allow, skip, ca) {
                  (_, true, true, _) => &["allow-ros-http", "skip-ros-tls-verify"],
                  (_, true, false, true) => &["allow-ros-http", "ros-ca-cert"],
                  (_, false, true, true) => &["skip-ros-tls-verify", "ros-ca-cert"],
                  ("http", false, _, _) => &["http", "allow-ros-http"],
                  ("https", true, false, false) => &["allow-ros-http", "https"],
                  _ => unreachable!("unexpected invalid combination {scheme} {allow} {skip} {ca}"),
                };
                assert_message(result, subjects);
              }
            }
          }
        }
      }
    }
  }

  let https = (
    "ROSDDNS_DNS_ENDPOINT",
    "https://provider.example.com/client/v4",
  );
  let http = (
    "ROSDDNS_DNS_ENDPOINT",
    "http://provider.example.com/client/v4",
  );
  let ca = ("ROSDDNS_PROVIDER_CA_CERT", "/etc/ssl/provider-ca.pem");
  let skip = ("ROSDDNS_PROVIDER_SKIP_TLS_VERIFY", "true");
  let allow = ("ROSDDNS_ALLOW_PROVIDER_HTTP", "true");

  for (values, policy, plain_http) in [
    (&[][..], TransportPolicy::default(), false),
    (&[https][..], TransportPolicy::default(), false),
    (
      &[https, ca][..],
      verified(Some("/etc/ssl/provider-ca.pem"), None),
      false,
    ),
    (&[https, skip][..], TransportPolicy::Unverified, false),
    (&[skip][..], TransportPolicy::Unverified, false),
    (&[http, allow][..], TransportPolicy::Http, true),
  ] {
    let config = env_cfg(values);
    assert_eq!(config.provider_transport, policy);
    assert_eq!(config.provider_plain_http(), plain_http);
  }

  for (values, subjects) in [
    (&[https, allow][..], &["allow-provider-http", "https"][..]),
    (&[allow][..], &["allow-provider-http", "https"][..]),
    (&[http][..], &["http://", "allow-provider-http"][..]),
    (&[http, skip][..], &["http://", "allow-provider-http"][..]),
    (&[http, ca][..], &["http://", "allow-provider-http"][..]),
    (
      &[http, allow, skip][..],
      &["allow-provider-http", "skip-provider-tls-verify"][..],
    ),
    (
      &[http, allow, ca][..],
      &["allow-provider-http", "provider-ca-cert"][..],
    ),
    (
      &[https, skip, ca][..],
      &["skip-provider-tls-verify", "provider-ca-cert"][..],
    ),
  ] {
    for strict in [true, false] {
      let mut cli = auth_cli();
      cli.strict = Some(strict);
      assert_message(parse_env(&cli, values), subjects);
    }
  }

  assert!(matches!(
    env_cfg(&[("ROSDDNS_ROUTEROS_ENDPOINT", "HTTPS://router.example.com")]).ros_transport,
    TransportPolicy::Verified { .. }
  ));
  let mut cli_http = auth_cli();
  cli_http.dns_endpoint = Some("http://provider.example.com/client/v4".into());
  assert_provider_http_refused(parse_env(&cli_http, &[]));
  assert_provider_http_refused(parse_env(
    &auth_cli(),
    &[(
      "ROSDDNS_DNS_ENDPOINT",
      "HTTP://provider.example.com/client/v4",
    )],
  ));

  let both_http = [
    ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
    http,
  ];
  let mut ros_only = auth_cli();
  ros_only.ros_config.allow_ros_http = Some(true);
  assert_provider_http_refused(parse_env(&ros_only, &both_http));
  let mut prov_only = auth_cli();
  prov_only.allow_provider_http = Some(true);
  assert_message(parse_env(&prov_only, &both_http), &["allow-ros-http"]);

  for (policy, url) in [
    (
      TransportPolicy::default(),
      "https://user:secret@router.example.com/rest?query=value#fragment",
    ),
    (
      TransportPolicy::Http,
      "https://user:secret@router.example.com",
    ),
  ] {
    let err = policy
      .validate_endpoint(&url::Url::parse(url).unwrap())
      .unwrap_err()
      .to_string();
    for secret in ["user", "secret", "value"] {
      assert!(!err.contains(secret), "{err}");
    }
  }
}

/// `SSL_CERT_FILE` becomes the root bundle of every verified connection, and a
/// CA option still adds to it.
#[test]
fn ssl_cert_file_is_the_root_bundle_of_every_verified_connection() {
  let mut cli = auth_cli();
  cli.ros_config.ros_ca_cert = Some("router-ca.pem".into());
  let config = cfg(&cli, &[("SSL_CERT_FILE", "/etc/ssl/bundle.pem")]);
  assert_eq!(
    config.root_bundle,
    Some(PathBuf::from("/etc/ssl/bundle.pem"))
  );
  assert_eq!(
    config.ros_transport,
    verified(Some("router-ca.pem"), Some("/etc/ssl/bundle.pem"))
  );
  assert_eq!(
    config.provider_transport,
    verified(None, Some("/etc/ssl/bundle.pem"))
  );

  let default_cfg = env_cfg(&[]);
  assert_eq!(default_cfg.root_bundle, None);
  assert_eq!(default_cfg.ros_transport, TransportPolicy::default());
  err_env(
    &[("SSL_CERT_FILE", " ")],
    &["ssl_cert_file must not be empty"],
  );
}

#[test]
fn routeros_transport_conflicts_across_cli_and_environment_are_fatal() {
  for strict in [true, false] {
    let mut cli = auth_cli();
    cli.strict = Some(strict);
    cli.ros_config.ros_ca_cert = Some("cli-ca.pem".into());
    assert_message(
      parse_env(&cli, &[("ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY", "true")]),
      &["skip-ros-tls-verify", "ros-ca-cert"],
    );
    cli.ros_config.ros_ca_cert = None;
    cli.ros_config.skip_ros_tls_verify = Some(true);
    assert_message(
      parse_env(&cli, &[("ROSDDNS_ROUTEROS_CA_CERT", "env-ca.pem")]),
      &["skip-ros-tls-verify", "ros-ca-cert"],
    );
    cli.ros_config.skip_ros_tls_verify = None;
    cli.ros_config.allow_ros_http = Some(true);
    for (key, value, option, not_given) in [
      (
        "ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
        "true",
        "skip-ros-tls-verify",
        "ros-ca-cert",
      ),
      (
        "ROSDDNS_ROUTEROS_CA_CERT",
        "env-ca.pem",
        "ros-ca-cert",
        "skip-ros-tls-verify",
      ),
    ] {
      let result = parse_env(
        &cli,
        &[
          ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
          (key, value),
        ],
      );
      if let Err(ConfigError::Message(message)) = &result {
        assert!(!message.contains(not_given), "{message}");
      }
      assert_message(result, &["allow-ros-http", option]);
    }
  }
}

#[test]
fn transport_cli_precedence_flags_and_invalid_inputs_are_enforced() {
  let mut cli = auth_cli();
  let skip_env = [("ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY", "true")];
  assert_eq!(
    cfg(&cli, &skip_env).ros_transport,
    TransportPolicy::Unverified
  );
  cli.ros_config.skip_ros_tls_verify = Some(false);
  assert_eq!(
    cfg(&cli, &skip_env).ros_transport,
    TransportPolicy::default()
  );

  let http_env = [
    ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
    ("ROSDDNS_ROUTEROS_ALLOW_HTTP", "true"),
  ];
  assert_eq!(env_cfg(&http_env).ros_transport, TransportPolicy::Http);
  cli.ros_config.skip_ros_tls_verify = None;
  cli.ros_config.allow_ros_http = Some(false);
  assert_message(parse_env(&cli, &http_env), &["allow-ros-http"]);

  cli.ros_config.allow_ros_http = None;
  cli.ros_config.ros_ca_cert = Some("cli-ca.pem".into());
  assert_eq!(
    cfg(&cli, &[("ROSDDNS_ROUTEROS_CA_CERT", "env-ca.pem")]).ros_transport,
    verified(Some("cli-ca.pem"), None)
  );

  let prov_http = (
    "ROSDDNS_DNS_ENDPOINT",
    "http://provider.example.com/client/v4",
  );
  let mut cli = auth_cli();
  cli.allow_provider_http = Some(true);
  assert!(cfg(&cli, &[prov_http, ("ROSDDNS_ALLOW_PROVIDER_HTTP", "false")]).provider_plain_http());
  cli.allow_provider_http = Some(false);
  assert_provider_http_refused(parse_env(
    &cli,
    &[prov_http, ("ROSDDNS_ALLOW_PROVIDER_HTTP", "true")],
  ));

  for key in [
    "ROSDDNS_ROUTEROS_ALLOW_HTTP",
    "ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
    "ROSDDNS_ALLOW_PROVIDER_HTTP",
    "ROSDDNS_PROVIDER_SKIP_TLS_VERIFY",
  ] {
    for value in ["yes", "1", "", "TRUE"] {
      let mut cli = auth_cli();
      cli.ros_config.allow_ros_http = Some(false);
      cli.allow_provider_http = Some(true);
      assert_message(
        parse_env(&cli, &[(key, value)]),
        &[&key.to_lowercase(), "bool"],
      );
    }
  }
  for endpoint in [
    "",
    "router.example.com",
    "/rest",
    "ftp://router.example.com",
    "https://",
    "http://:80",
    "mailto:router@example.com",
  ] {
    err_env(
      &[("ROSDDNS_ROUTEROS_ENDPOINT", endpoint)],
      &["routeros_endpoint", "http", "host"],
    );
  }
  for (key, option) in [
    ("ROSDDNS_ROUTEROS_CA_CERT", "ros-ca-cert"),
    ("ROSDDNS_PROVIDER_CA_CERT", "provider-ca-cert"),
  ] {
    for path in ["", "   "] {
      let mut cli = auth_cli();
      cli.ros_config.ros_ca_cert = Some("valid-cli-ca.pem".into());
      assert_message(parse_env(&cli, &[(key, path)]), &[option, "empty"]);
    }
  }
  let mut empty_cli_ca = auth_cli();
  empty_cli_ca.ros_config.ros_ca_cert = Some("   ".into());
  assert_message(parse_env(&empty_cli_ca, &[]), &["ros-ca-cert", "empty"]);

  let omitted = CLIConfig::try_parse_from(["ddns"]).unwrap();
  assert_eq!(
    (
      omitted.ros_config.allow_ros_http,
      omitted.ros_config.skip_ros_tls_verify,
      omitted.allow_provider_http
    ),
    (None, None, None)
  );
  for (suffix, expected) in [("", true), ("=true", true), ("=false", false)] {
    let parsed = CLIConfig::try_parse_from([
      "ddns",
      &format!("--allow-ros-http{suffix}"),
      &format!("--skip-ros-tls-verify{suffix}"),
      &format!("--allow-provider-http{suffix}"),
      "preview",
    ])
    .unwrap();
    assert_eq!(
      (
        parsed.ros_config.allow_ros_http,
        parsed.ros_config.skip_ros_tls_verify,
        parsed.allow_provider_http
      ),
      (Some(expected), Some(expected), Some(expected))
    );
  }
  let parsed = CLIConfig::try_parse_from([
    "ddns",
    "--ros-ca-cert",
    "router-ca.pem",
    "--skip-provider-tls-verify",
    "--provider-ca-cert",
    "/tmp/ca.pem",
  ])
  .unwrap();
  assert_eq!(
    parsed.ros_config.ros_ca_cert.as_deref(),
    Some("router-ca.pem")
  );
  assert_eq!(parsed.skip_provider_tls_verify, Some(true));
  assert_eq!(parsed.provider_ca_cert.as_deref(), Some("/tmp/ca.pem"));
  for (args, expected_kind) in [
    (
      &["ddns", "--allow-ros-http=yes"][..],
      clap::error::ErrorKind::InvalidValue,
    ),
    (
      &["ddns", "--skip-ros-tls-verify=1"][..],
      clap::error::ErrorKind::InvalidValue,
    ),
    (
      &["ddns", "--allow-provider-http=yes"][..],
      clap::error::ErrorKind::InvalidValue,
    ),
    (
      &["ddns", "--allow-provider-http", "false"][..],
      clap::error::ErrorKind::InvalidSubcommand,
    ),
  ] {
    let err = CLIConfig::try_parse_from(args)
      .err()
      .unwrap_or_else(|| panic!("accepted {args:?}"));
    assert_eq!(err.kind(), expected_kind, "{args:?}: {err}");
  }
}

#[test]
fn omitted_cli_values_preserve_environment_and_explicit_values_override_it() {
  let values = [
    ("ROSDDNS_DNS_PROVIDER", "cloudflare"),
    (
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
      "global:operator@example.com:env-key",
    ),
    ("ROSDDNS_DNS_ENDPOINT", "https://env.example.com/api"),
    (
      "ROSDDNS_ROUTEROS_ENDPOINT",
      "https://router.example.com/rest",
    ),
    ("ROSDDNS_ROUTEROS_USER", "environment-user"),
    ("ROSDDNS_ROUTEROS_PASSWORD", "environment-password"),
    ("ROSDDNS_LOG_LEVEL", "DEBUG"),
  ];
  let mut cli = CLIConfig::default();
  let inherited = cfg(&cli, &values);
  assert_eq!(inherited.provider, DNSProvider::CloudFlare);
  assert_eq!(
    inherited.dns_endpoint.as_deref(),
    Some("https://env.example.com/api")
  );
  assert_eq!(inherited.ros_user, "environment-user");
  assert_eq!(inherited.ros_password(), "environment-password");
  assert_eq!(inherited.log_level, log::LevelFilter::Debug);

  cli.dns_endpoint = Some("https://cli.example.com/api".into());
  cli.ros_config.routeros_user = Some("cli-user".into());
  cli.log_level = Some(log::LevelFilter::Warn);
  let overridden = cfg(&cli, &values);
  assert_eq!(
    overridden.dns_endpoint.as_deref(),
    Some("https://cli.example.com/api")
  );
  assert_eq!(overridden.ros_user, "cli-user");
  assert_eq!(overridden.ros_password(), "environment-password");
  assert_eq!(overridden.ros_endpoint, "https://router.example.com/rest");
  assert_eq!(overridden.log_level, log::LevelFilter::Warn);
}

#[test]
fn explicit_booleans_override_environment_in_both_directions() {
  let flags = |c: &AppConfig| {
    (
      c.with_loop,
      c.cycle_options.strict,
      c.raw().priority_fallback,
      c.cycle_options.annotations,
    )
  };
  for (value, spelling) in [(true, "true"), (false, "false")] {
    let values = [
      ("ROSDDNS_LOOP", spelling),
      ("ROSDDNS_STRICT", spelling),
      ("ROSDDNS_PRIORITY_FALLBACK", spelling),
      ("ROSDDNS_IGNORE_ANNOTATIONS", spelling),
    ];
    let mut cli = auth_cli();
    assert_eq!(
      flags(&cfg(&cli, &values)),
      (value, value, Some(value), !value)
    );
    cli.r#loop = Some(!value);
    cli.strict = Some(!value);
    cli.priority_fallback = Some(!value);
    cli.ros_config.ignore_annotations = Some(!value);
    assert_eq!(
      flags(&cfg(&cli, &values)),
      (!value, !value, Some(!value), value)
    );
  }
}

#[test]
fn removed_and_secret_cli_flags_are_rejected() {
  for args in [
    &["rosddns", "--force-credentials"][..],
    &["rosddns", "preview", "--force-credentials"][..],
    &["rosddns", "--routeros-password", "never-accepted"][..],
    &["rosddns", "--db-password", "never-accepted"][..],
    &["rosddns", "--global-api-key-credentials", "never-accepted"][..],
    &["rosddns", "--api-token-credentials", "never-accepted"][..],
  ] {
    let err = CLIConfig::try_parse_from(args)
      .err()
      .expect("clap accepted removed flag");
    assert_eq!(err.kind(), clap::error::ErrorKind::UnknownArgument);
  }
}

#[test]
fn preview_runs_once_unless_looping_is_explicitly_requested() {
  let mut cli = auth_cli();
  cli.command = Some(cli::Cmd::Preview);
  assert!(!cfg(&cli, &[]).with_loop);
  assert!(cfg(&cli, &[("ROSDDNS_LOOP", "true")]).with_loop);
  cli.r#loop = Some(false);
  assert!(!cfg(&cli, &[("ROSDDNS_LOOP", "true")]).with_loop);
  cli.r#loop = Some(true);
  assert!(cfg(&cli, &[("ROSDDNS_LOOP", "false")]).with_loop);
}

#[test]
fn declarations_keep_source_and_omission_until_runtime_merging() {
  let mut cli = auth_cli();
  cli.interface_mapping = vec![
    "wan:HOME.EXAMPLE.COM.<ttl=60;proxied=false;comment=cli;NoDelete=false>,cli.example.com".into(),
  ];
  let (_, mappings) = parse_with_env(
    &cli,
    &env(&[(
      "ROSDDNS_INTERFACE_MAPPING",
      "wan:home.example.com<ttl=900;proxied=true;comment=environment;NoDelete>,env.example.com",
    )]),
  )
  .unwrap();
  let sorted = |source| {
    let mut records: Vec<_> = mappings
      .iter()
      .filter(|record| record.source() == source)
      .cloned()
      .collect();
    records.sort_by(|a: &Subdomain, b| a.name().cmp(b.name()));
    records
  };
  let fields = |record: &Subdomain| {
    let c = record.config();
    (
      c.and_then(routeros_ddns::ddns::SubdomainConfig::ttl),
      c.map(|c| c.settings().clone()).unwrap_or_default(),
      c.and_then(|c| c.no_delete()),
    )
  };
  let written = |pairs: &[(&str, &str)]| {
    pairs
      .iter()
      .map(|(k, v)| (k.to_string(), Some(v.to_string())))
      .collect::<std::collections::BTreeMap<_, _>>()
  };
  let (from_cli, from_env) = (sorted(Source::CLI), sorted(Source::Env));
  assert_eq!(
    from_cli.iter().map(|d| d.name()).collect::<Vec<_>>(),
    ["cli.example.com", "home.example.com"]
  );
  assert_eq!(
    from_env.iter().map(|d| d.name()).collect::<Vec<_>>(),
    ["env.example.com", "home.example.com"]
  );
  for (records, source) in [(&from_cli, Source::CLI), (&from_env, Source::Env)] {
    assert!(
      records
        .iter()
        .all(|d| d.source() == source && d.interface() == "wan")
    );
    assert_eq!(fields(&records[0]), (None, Default::default(), None));
  }
  assert_eq!(
    fields(&from_cli[1]),
    (
      Some(60),
      written(&[("proxied", "false"), ("comment", "cli")]),
      Some(false)
    )
  );
  assert_eq!(
    fields(&from_env[1]),
    (
      Some(900),
      written(&[("proxied", "true"), ("comment", "environment")]),
      Some(true)
    )
  );
  assert!(
    !mappings
      .iter()
      .any(|record| record.source() == Source::Annotation)
  );
  let (_, empty) = parse_with_env(&auth_cli(), &env(&[])).unwrap();
  assert!(empty.is_empty());
}

#[test]
fn provider_credentials_validate_and_never_leak_secrets() {
  for credentials in [
    "global:operator@example.com:env-key",
    "token:EXAMPLE.COM.:first-token, token:example.net:second-token",
  ] {
    let config = env_cfg(&[("ROSDDNS_DNS_PROVIDER_CREDENTIALS", credentials)]);
    assert_eq!(config.dns_credentials(), credentials);
    assert_eq!(config.provider_metadata().provider(), "cloudflare");
    for debug in [format!("{config:?}"), format!("{:?}", config.raw())] {
      for secret in ["env-key", "first-token", "second-token"] {
        assert!(!debug.contains(secret), "Debug leaked {secret}: {debug}");
      }
    }
  }

  for (credentials, subjects) in [
    (
      "global:operator@example.com:private-global,token:example.com:private-token",
      &["global", "token"][..],
    ),
    (
      "token:example.com:first-token,token:EXAMPLE.COM.:second-token",
      &["example.com"][..],
    ),
    (
      "global:one@example.com:private-one,global:two@example.com:private-two",
      &["global"][..],
    ),
  ] {
    err_env(
      &[("ROSDDNS_DNS_PROVIDER_CREDENTIALS", credentials)],
      subjects,
    );
  }

  assert_message(
    parse_with_env(
      &auth_cli(),
      &bare_env(&[("ROSDDNS_ROUTEROS_ENDPOINT", "https://router.example.com")]),
    ),
    &["dns_provider_credentials"],
  );

  for value in [
    "global:invalid-email:secret-never-print",
    "global:operator@example.com:",
    "token:example.com:secret-never-print:extra",
    "token:bad zone:secret-never-print",
    "basic:user:secret-never-print",
    "secret-never-print",
    "",
  ] {
    let err = parse_env(&auth_cli(), &[("ROSDDNS_DNS_PROVIDER_CREDENTIALS", value)])
      .unwrap_err()
      .to_string();
    assert!(err.to_lowercase().contains("auth"), "{err}");
    assert!(
      !err.contains("secret-never-print"),
      "credential exposed: {err}"
    );
  }
}

#[test]
fn invalid_mappings_fail_in_the_declaring_source() {
  for mapping in [
    "wan:home.example.com<ttl=invalid>",
    "wan:home.example.com<9proxied=true>",
    "wan:home.example.com<proxied=true;proxied=false>",
    "wan:home.example.com,HOME.EXAMPLE.COM.",
  ] {
    let mut cli = auth_cli();
    cli.interface_mapping = vec![mapping.into()];
    assert_message(parse_env(&cli, &[]), &["cli", "home.example.com"]);
    err_env(
      &[("ROSDDNS_INTERFACE_MAPPING", mapping)],
      &["interface_mapping", "home.example.com"],
    );
  }
}

#[test]
fn a_normalized_duplicate_shows_both_declarations_as_written() {
  let mut cli = auth_cli();
  cli.interface_mapping = vec!["wan:HOME.example.com.,home.example.com<ttl=60>".into()];
  assert_message(
    parse_env(&cli, &[]),
    &[
      "duplicate record `home.example.com`",
      "`wan:home.example.com.` conflicts with `wan:home.example.com<ttl=60>`",
    ],
  );
}

#[test]
fn unsupported_provider_log_level_and_malformed_booleans_fail() {
  let mut cli = auth_cli();
  cli.provider = Some("unsupported-provider".into());
  match parse_env(&cli, &[("ROSDDNS_DNS_PROVIDER", "cloudflare")]) {
    Err(ConfigError::NoSuchProvider(name)) => assert_eq!(name, "unsupported-provider"),
    Err(other) => panic!("expected ConfigError::NoSuchProvider, got {other}"),
    Ok(_) => panic!("unsupported provider was accepted"),
  }
  err_env(&[("ROSDDNS_LOG_LEVEL", "loud")], &["log level", "loud"]);
  for key in [
    "ROSDDNS_LOOP",
    "ROSDDNS_STRICT",
    "ROSDDNS_PRIORITY_FALLBACK",
    "ROSDDNS_IGNORE_ANNOTATIONS",
    "ROSDDNS_SKIP_WRITE_CHECK",
  ] {
    for value in ["yes", "1", "", "TRUE"] {
      err_env(&[(key, value)], &[&key.to_lowercase(), "bool"]);
    }
  }
}

/// Every recognized environment variable rejects non-UTF-8 values instead of
/// silently treating them as absent.
#[cfg(unix)]
#[test]
fn invalid_unicode_is_rejected_for_every_recognized_environment_variable() {
  use std::os::unix::ffi::OsStringExt;

  for key in [
    "ROSDDNS_CONFIG",
    "ROSDDNS_INTERFACE_MAPPING",
    "ROSDDNS_DNS_PROVIDER",
    "ROSDDNS_DNS_ENDPOINT",
    "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
    "ROSDDNS_ALLOW_PROVIDER_HTTP",
    "ROSDDNS_PROVIDER_SKIP_TLS_VERIFY",
    "ROSDDNS_PROVIDER_CA_CERT",
    "ROSDDNS_PROVIDER_RATE_LIMIT",
    "ROSDDNS_PROVIDER_READ_INTERVAL",
    "ROSDDNS_LOG_LEVEL",
    "ROSDDNS_EXTRA_LOG_TARGETS",
    "ROSDDNS_ROUTEROS_ENDPOINT",
    "ROSDDNS_ROUTEROS_USER",
    "ROSDDNS_ROUTEROS_PASSWORD",
    "ROSDDNS_ROUTEROS_ALLOW_HTTP",
    "ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
    "ROSDDNS_ROUTEROS_CA_CERT",
    "ROSDDNS_IGNORE_ANNOTATIONS",
    "ROSDDNS_LOOP",
    "ROSDDNS_STRICT",
    "ROSDDNS_SKIP_WRITE_CHECK",
    "ROSDDNS_HISTORY_RETENTION",
    "ROSDDNS_PRIORITY_FALLBACK",
    "ROSDDNS_DATABASE_TYPE",
    "ROSDDNS_DATABASE_USER",
    "ROSDDNS_DATABASE_ENDPOINT",
    "ROSDDNS_DATABASE_PASSWORD",
    "ROSDDNS_DATABASE_NAMESPACE",
    "ROSDDNS_DATABASE_NAME",
    "ROSDDNS_DATABASE_AUTH_TYPE",
    "ROSDDNS_DATABASE_CA_CERT",
    "ROSDDNS_DATABASE_SKIP_TLS_VERIFY",
    "ROSDDNS_MIGRATE_DB",
    "SSL_CERT_FILE",
  ] {
    let result = parse_with_env(&auth_cli(), &|name| {
      if name == key {
        Err(VarError::NotUnicode(std::ffi::OsString::from_vec(vec![
          0xff,
        ])))
      } else {
        Err(VarError::NotPresent)
      }
    });
    assert_message(result, &[&key.to_lowercase(), "unicode"]);
  }
}

#[test]
fn external_database_scope_and_options_validate_every_mode_and_transport() {
  let values = [
    ("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:1"),
    ("ROSDDNS_DATABASE_USER", "environment-user"),
    ("ROSDDNS_DATABASE_PASSWORD", "environment-password"),
  ];
  let ext_of = |cli: &CLIConfig| match database(cli, &values).unwrap() {
    ResolvedDatabaseConfig::External(ext) => ext,
    ResolvedDatabaseConfig::Internal => panic!("expected external database"),
  };
  let mut cli = auth_cli();
  assert_eq!(ext_of(&cli).scope, AuthScope::Root);
  cli.db_config.db_namespace = Some("ddns".into());
  assert_eq!(ext_of(&cli).scope, AuthScope::Namespace);
  cli.db_config.database = Some("records".into());
  cli.db_config.db_user = Some("cli-user".into());
  let scoped = ext_of(&cli);
  assert_eq!(
    (
      scoped.scope,
      scoped.user.as_str(),
      scoped.password.expose_secret(),
      scoped.endpoint.as_deref()
    ),
    (
      AuthScope::Database,
      "cli-user",
      "environment-password",
      Some("ws://127.0.0.1:1")
    )
  );
  cli.db_config.db_auth_type = Some("root".into());
  assert_eq!(ext_of(&cli).scope, AuthScope::Root);
  cli.db_config.db_namespace = None;
  cli.db_config.db_auth_type = None;
  assert_eq!(ext_of(&cli).scope, AuthScope::Root);

  let mut cli = auth_cli();
  assert!(matches!(
    database(&cli, &[]).unwrap(),
    ResolvedDatabaseConfig::Internal
  ));
  cli.db_config.db_auth_type = Some("namespace".into());
  assert_message(database(&cli, &[]), &["external database needs a user"]);
  assert_message(
    database(&auth_cli(), &[("ROSDDNS_DATABASE_AUTH_TYPE", "database")]),
    &["external database needs a user"],
  );
  for (key, value) in [
    ("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:1"),
    ("ROSDDNS_DATABASE_USER", "user"),
    ("ROSDDNS_DATABASE_PASSWORD", "password"),
    ("ROSDDNS_DATABASE_NAME", "records"),
    ("ROSDDNS_DATABASE_NAMESPACE", "ddns"),
    ("ROSDDNS_DATABASE_AUTH_TYPE", "root"),
    ("ROSDDNS_DATABASE_CA_CERT", "/etc/ddns/db-ca.pem"),
    ("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", "true"),
  ] {
    let mut cli = auth_cli();
    cli.db_config.db_type = Some(DBLocation::Internal);
    assert_message(database(&cli, &[(key, value)]), &["internal", "external"]);
    cli.db_config.db_type = None;
    match key {
      "ROSDDNS_DATABASE_ENDPOINT" => cli.db_config.db_endpoint = Some(value.into()),
      "ROSDDNS_DATABASE_USER" => cli.db_config.db_user = Some(value.into()),
      "ROSDDNS_DATABASE_PASSWORD" => continue,
      "ROSDDNS_DATABASE_NAME" => cli.db_config.database = Some(value.into()),
      "ROSDDNS_DATABASE_NAMESPACE" => cli.db_config.db_namespace = Some(value.into()),
      "ROSDDNS_DATABASE_AUTH_TYPE" => cli.db_config.db_auth_type = Some(value.into()),
      "ROSDDNS_DATABASE_CA_CERT" => cli.db_config.db_ca_cert = Some(value.into()),
      "ROSDDNS_DATABASE_SKIP_TLS_VERIFY" => cli.db_config.skip_db_tls_verify = Some(true),
      _ => unreachable!(),
    }
    assert_message(
      database(&cli, &[("ROSDDNS_DATABASE_TYPE", "internal")]),
      &["internal", "external"],
    );
  }

  let mut cli = auth_cli();
  assert_message(
    database(&cli, &[("ROSDDNS_DATABASE_TYPE", "unsupported")]),
    &["unsupported", "database_type"],
  );
  cli.db_config.db_type = Some(DBLocation::External);
  assert_message(database(&cli, &[]), &["external", "auth"]);
  assert_message(
    database(&cli, &[("ROSDDNS_DATABASE_USER", "user")]),
    &["a password"],
  );
  assert_message(
    database(&cli, &[("ROSDDNS_DATABASE_PASSWORD", "password")]),
    &["a user"],
  );
  let creds = [
    ("ROSDDNS_DATABASE_USER", "user"),
    ("ROSDDNS_DATABASE_PASSWORD", "password"),
  ];
  for scope in ["namespace", "database", "unsupported"] {
    cli.db_config.db_auth_type = Some(scope.into());
    assert_message(database(&cli, &creds), &[scope, "auth"]);
  }

  for kind in ["internal", "internal-default"] {
    let raw = RawDatabaseConfig {
      kind: Some(kind.into()),
      ..Default::default()
    };
    assert!(matches!(
      database_options(&parse_db_config(&raw).unwrap()).unwrap(),
      DatabaseOptions::Memory
    ));
  }
  assert_eq!(database_warning(&DatabaseOptions::Memory), None);

  let base = RawDatabaseConfig {
    kind: Some("external".into()),
    endpoint: Some("ws://127.0.0.1:8000".into()),
    user: Some("db_user".into()),
    password: Some("db-password-secret".into()),
    ..Default::default()
  };
  let DatabaseOptions::External(root) = database_options(&parse_db_config(&base).unwrap()).unwrap()
  else {
    panic!("expected external");
  };
  assert_eq!(
    (
      root.scope,
      root.namespace.as_str(),
      root.database.as_str(),
      root.password.expose_secret()
    ),
    (
      AuthScope::Root,
      DEFAULT_NAMESPACE,
      DEFAULT_DATABASE,
      "db-password-secret"
    )
  );
  assert!(!format!("{root:?}").contains("db-password-secret"));
  let mut missing_endpoint = base;
  missing_endpoint.endpoint = None;
  assert!(matches!(
    database_options(&parse_db_config(&missing_endpoint).unwrap()),
    Err(ConfigError::NotFound(field)) if field == "database.endpoint"
  ));

  let ws = ("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:8000");
  let wss = ("ROSDDNS_DATABASE_ENDPOINT", "wss://db.example:8000");
  let ca = ("ROSDDNS_DATABASE_CA_CERT", "/etc/ddns/env-ca.pem");
  let skip = ("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", "true");
  let mut cli_ca = auth_cli();
  cli_ca.db_config.db_ca_cert = Some("/etc/ddns/cli-ca.pem".into());
  let mut cli_verify = auth_cli();
  cli_verify.db_config.skip_db_tls_verify = Some(false);

  for (cli, values, expected, warning_part) in [
    (auth_cli(), &[wss][..], TransportPolicy::default(), None),
    (
      auth_cli(),
      &[wss, ca][..],
      verified(Some("/etc/ddns/env-ca.pem"), None),
      None,
    ),
    (
      cli_ca,
      &[wss, ca][..],
      verified(Some("/etc/ddns/cli-ca.pem"), None),
      None,
    ),
    (
      auth_cli(),
      &[wss, skip][..],
      TransportPolicy::Unverified,
      Some("verification is disabled"),
    ),
    (
      cli_verify,
      &[wss, skip][..],
      TransportPolicy::default(),
      None,
    ),
    (auth_cli(), &[ws][..], TransportPolicy::Http, Some("ws://")),
  ] {
    let options = external_db(&cli, values).unwrap();
    assert_eq!(transport_of(&options), &expected);
    let warning = database_warning(&options);
    assert_eq!(warning.is_some(), warning_part.is_some());
    if let (Some(text), Some(part)) = (warning, warning_part) {
      assert!(text.contains(part) && !text.contains("secret"), "{text}");
    }
  }

  let cli = auth_cli();
  for (values, subjects) in [
    (&[ws, ca][..], &["wss://", "db-ca-cert"][..]),
    (&[ws, skip][..], &["wss://", "skip-db-tls-verify"][..]),
    (
      &[wss, ca, skip][..],
      &["skip-db-tls-verify", "conflicts", "db-ca-cert"][..],
    ),
    (
      &[("ROSDDNS_DATABASE_ENDPOINT", "https://db.example")][..],
      &["ws:// or wss://"][..],
    ),
    (
      &[("ROSDDNS_DATABASE_ENDPOINT", "not a url")][..],
      &["ws:// or wss://"][..],
    ),
    (
      &[wss, ("ROSDDNS_DATABASE_CA_CERT", " ")][..],
      &["db-ca-cert", "empty"][..],
    ),
    (
      &[wss, ("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", "maybe")][..],
      &["bool"][..],
    ),
  ] {
    assert_message(external_db(&cli, values), subjects);
  }
}

#[test]
fn a_missing_external_database_login_names_where_to_set_it() {
  let endpoint = ("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:1");
  let cli = auth_cli();
  assert_message(
    database(&cli, &[endpoint, ("ROSDDNS_DATABASE_PASSWORD", "secret")]),
    &["--db-user", "rosddns_database_user", "database.user"],
  );
  assert_message(
    database(&cli, &[endpoint, ("ROSDDNS_DATABASE_USER", "root")]),
    &[
      "rosddns_database_password",
      "database.password_file",
      "never from the command line",
    ],
  );
}

#[test]
fn only_non_strict_priority_fallback_merges_cross_source_overlaps() {
  let policy = |strict, priority_fallback, annotations| RawConfig {
    strict: Some(strict),
    priority_fallback: Some(priority_fallback),
    annotations_support: Some(annotations),
    ..Default::default()
  };
  for (strict, fallback, expected) in [
    (true, true, OverlapPolicy::Reject),
    (true, false, OverlapPolicy::Reject),
    (false, false, OverlapPolicy::Reject),
    (false, true, OverlapPolicy::MergeByPriority),
  ] {
    let options = cycle_options(&policy(strict, fallback, true)).unwrap();
    assert_eq!(
      options.overlap, expected,
      "strict={strict} fallback={fallback}"
    );
    assert!(options.annotations);
  }
  assert!(
    !cycle_options(&policy(true, true, false))
      .unwrap()
      .annotations
  );
  assert!(matches!(
    cycle_options(&RawConfig::default()),
    Err(ConfigError::NotFound(field)) if field == "strict"
  ));
}

#[test]
fn migration_consent_rate_limits_durations_and_write_check_validate() {
  assert_eq!(env_cfg(&[]).migration_policy, MigrationPolicy::Refuse);
  assert_eq!(
    env_cfg(&[("ROSDDNS_MIGRATE_DB", "2")]).migration_policy,
    MigrationPolicy::MigrateTo(2)
  );
  let mut cli = auth_cli();
  cli.db_config.migrate_db = Some(3);
  assert_eq!(
    cfg(&cli, &[("ROSDDNS_MIGRATE_DB", "2")]).migration_policy,
    MigrationPolicy::MigrateTo(3)
  );
  for value in ["true", "v2", "", "-1", "2.0"] {
    err_env(
      &[("ROSDDNS_MIGRATE_DB", value)],
      &["migrate_db", "schema version number"],
    );
  }
  assert_eq!(
    CLIConfig::try_parse_from(["rosddns", "--migrate-db=2"])
      .unwrap()
      .db_config
      .migrate_db,
    Some(2)
  );
  assert_eq!(
    CLIConfig::try_parse_from(["rosddns", "--migrate-db=true"])
      .err()
      .expect("non-numeric --migrate-db accepted")
      .kind(),
    clap::error::ErrorKind::ValueValidation
  );
  assert_eq!(
    CLIConfig::try_parse_from(["rosddns", "--migrate-db"])
      .err()
      .expect("bare --migrate-db accepted")
      .kind(),
    clap::error::ErrorKind::NoEquals
  );

  let limit = |requests, per| RequestLimit {
    requests: NonZeroU32::new(requests).unwrap(),
    per,
  };
  assert_eq!(env_cfg(&[]).request_limits, RequestLimits::Declared);
  assert_eq!(
    env_cfg(&[("ROSDDNS_PROVIDER_RATE_LIMIT", "1200/5m, 200/1s")]).request_limits,
    RequestLimits::Custom(vec![
      limit(1200, Duration::from_secs(300)),
      limit(200, Duration::from_secs(1))
    ])
  );
  let mut cli = auth_cli();
  cli.provider_rate_limit = vec!["600/5m".into(), "10/1500ms".into(), "5000/1h".into()];
  assert_eq!(
    cfg(&cli, &[("ROSDDNS_PROVIDER_RATE_LIMIT", "off")]).request_limits,
    RequestLimits::Custom(vec![
      limit(600, Duration::from_secs(300)),
      limit(10, Duration::from_millis(1500)),
      limit(5000, Duration::from_secs(3600)),
    ])
  );
  cli.provider_rate_limit = vec!["off".into()];
  assert_eq!(cfg(&cli, &[]).request_limits, RequestLimits::Off);
  for value in [
    "0/5m",
    "10/0s",
    "10/5x",
    "10",
    "/5m",
    "ten/5m",
    "10/m",
    "off,10/5m",
    "",
  ] {
    err_env(
      &[("ROSDDNS_PROVIDER_RATE_LIMIT", value)],
      &["provider_rate_limit", "requests/duration"],
    );
  }

  assert_eq!(env_cfg(&[]).provider_read_interval, None);
  let mut cli = auth_cli();
  cli.provider_read_interval = Some("20s".into());
  assert_eq!(
    cfg(&cli, &[("ROSDDNS_PROVIDER_READ_INTERVAL", "1m")]).provider_read_interval,
    Some(Duration::from_secs(20))
  );
  for value in ["0s", "20", "20x", "fast", ""] {
    err_env(
      &[("ROSDDNS_PROVIDER_READ_INTERVAL", value)],
      &["provider-read-interval", "rosddns_provider_read_interval"],
    );
  }

  assert_eq!(
    env_cfg(&[]).history_retention,
    Duration::from_secs(30 * 86_400)
  );
  let mut cli = auth_cli();
  cli.history_retention = Some("90m".into());
  assert_eq!(
    cfg(&cli, &[("ROSDDNS_HISTORY_RETENTION", "7d")]).history_retention,
    Duration::from_secs(90 * 60)
  );
  for value in ["0d", "30", "30s", "500ms", "2w", "-1d", "d", ""] {
    err_env(
      &[("ROSDDNS_HISTORY_RETENTION", value)],
      &["history-retention", "rosddns_history_retention"],
    );
  }

  assert!(env_cfg(&[]).cycle_options.should_write_check());
  assert!(
    !env_cfg(&[("ROSDDNS_SKIP_WRITE_CHECK", "true")])
      .cycle_options
      .should_write_check()
  );
  let mut cli = auth_cli();
  cli.skip_write_check = Some(false);
  assert!(
    cfg(&cli, &[("ROSDDNS_SKIP_WRITE_CHECK", "true")])
      .cycle_options
      .should_write_check()
  );
}

struct FileDir(PathBuf);

impl FileDir {
  fn new() -> Self {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
      "rosddns-config-{}-{}",
      std::process::id(),
      NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&path).unwrap();
    Self(path)
  }

  fn write(&self, name: &str, text: &str) -> String {
    let path = self.0.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_string_lossy().into_owned()
  }
}

impl Drop for FileDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

fn with_file(path: &str) -> CLIConfig {
  CLIConfig {
    config: Some(path.into()),
    ..Default::default()
  }
}

const FULL_FILE: &str = r#"
log_level = "warn"
strict = false
history_retention = "14d"
priority_fallback = false

[routeros]
endpoint = "https://router.file.example"
user = "file-user"
password = "router-file-secret"
ca_cert = "router-ca.pem"
ignore_annotations = true

[provider]
name = "cloudflare"
endpoint = "https://dns.file.example/client/v4"
credentials = "global:file@example.com:file-provider-secret"
rate_limit = ["600/5m", "200/1s"]
read_interval = "30s"

[database]
endpoint = "wss://db.file.example:8000"
user = "db-file-user"
password = "database-file-secret"
namespace = "home"
name = "dns"
ca_cert = "/etc/ddns/db-ca.pem"
migrate = 2
"#;

#[test]
fn file_values_apply_below_the_environment_and_the_command_line() {
  let dir = FileDir::new();
  let path = dir.write("rosddns.toml", FULL_FILE);

  let (config, mappings) = parse_with_env(&with_file(&path), &bare_env(&[])).unwrap();
  assert_eq!(config.log_level, log::LevelFilter::Warn);
  assert!(!config.cycle_options.strict && !config.cycle_options.annotations);
  assert_eq!(config.raw().priority_fallback, Some(false));
  assert_eq!(config.ros_endpoint, "https://router.file.example");
  assert_eq!(config.ros_user, "file-user");
  assert_eq!(config.ros_password(), "router-file-secret");
  assert_eq!(
    config.ros_transport,
    verified(Some(&dir.0.join("router-ca.pem").to_string_lossy()), None)
  );
  assert_eq!(config.provider, DNSProvider::CloudFlare);
  assert_eq!(
    config.raw().provider_rate_limit.as_deref(),
    Some("600/5m,200/1s")
  );
  assert_eq!(config.provider_read_interval, Some(Duration::from_secs(30)));
  assert_eq!(config.history_retention, Duration::from_secs(14 * 86_400));
  assert_eq!(
    config.dns_credentials(),
    "global:file@example.com:file-provider-secret"
  );
  assert_eq!(config.migration_policy, MigrationPolicy::MigrateTo(2));
  let resolved = parse_db_config(&config.database).unwrap();
  let ResolvedDatabaseConfig::External(ext) = &resolved else {
    panic!("expected external database");
  };
  assert_eq!(ext.scope, AuthScope::Database);
  assert_eq!(ext.password.expose_secret(), "database-file-secret");
  assert_eq!(
    transport_of(&database_options(&resolved).unwrap()),
    &verified(Some("/etc/ddns/db-ca.pem"), None)
  );
  assert!(mappings.is_empty());

  let overrides = [
    ("ROSDDNS_ROUTEROS_USER", "env-user"),
    ("ROSDDNS_LOG_LEVEL", "error"),
    ("ROSDDNS_DATABASE_PASSWORD", "database-env-secret"),
  ];
  let mut cli = with_file(&path);
  cli.log_level = Some(log::LevelFilter::Debug);
  let (config, _) = parse_with_env(&cli, &bare_env(&overrides)).unwrap();
  assert_eq!(config.ros_user, "env-user");
  assert_eq!(config.log_level, log::LevelFilter::Debug);
  assert_eq!(
    config.database.password.as_deref(),
    Some("database-env-secret")
  );
  assert_eq!(config.ros_endpoint, "https://router.file.example");
}

#[test]
fn configuration_file_secrets_selection_and_errors_behave_safely() {
  let dir = FileDir::new();

  let replace = dir.write(
    "replace.toml",
    "[routeros]\nendpoint = \"https://router.example\"\n[provider]\nname = \"cloudflare\"\ncredentials = \"token:a.example:file-token-a,token:b.example:file-token-b\"\n",
  );
  let (config, _) = parse_with_env(
    &with_file(&replace),
    &bare_env(&[(
      "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
      "token:c.example:env-token-c",
    )]),
  )
  .unwrap();
  assert_eq!(config.dns_credentials(), "token:c.example:env-token-c");

  dir.write("routeros-password", "router-secret-from-file\n");
  dir.write(
    "cloudflare",
    "global:secret@example.com:provider-secret-from-file\r\n",
  );
  let db_secret = dir.write("database-password", "database-secret-from-file");
  let secrets_path = dir.write(
    "secrets.toml",
    &format!(
      "[routeros]\nendpoint = \"https://router.example\"\npassword_file = \"routeros-password\"\n\
       [provider]\nname = \"cloudflare\"\ncredentials_file = \"cloudflare\"\n\
       [database]\nendpoint = \"ws://127.0.0.1:8000\"\nuser = \"root\"\npassword_file = \"{db_secret}\"\n"
    ),
  );
  let (config, _) = parse_with_env(&with_file(&secrets_path), &bare_env(&[])).unwrap();
  assert_eq!(config.ros_password(), "router-secret-from-file");
  assert_eq!(
    config.dns_credentials(),
    "global:secret@example.com:provider-secret-from-file"
  );
  assert_eq!(
    config.database.password.as_deref(),
    Some("database-secret-from-file")
  );

  let from_cli = dir.write(
    "cli.toml",
    "[routeros]\nendpoint = \"https://cli-file.example\"\n[provider]\nname = \"cloudflare\"\ncredentials = \"global:a@example.com:k\"\n",
  );
  let from_env = dir.write("env.toml", "this is not TOML");
  let env_var = [("ROSDDNS_CONFIG", from_env.as_str())];
  assert_eq!(
    parse_with_env(&with_file(&from_cli), &bare_env(&env_var))
      .unwrap()
      .0
      .ros_endpoint,
    "https://cli-file.example"
  );
  assert_message(
    parse_with_env(&CLIConfig::default(), &bare_env(&env_var)),
    &["configuration file", "env.toml"],
  );
  assert_eq!(file::path(None, &bare_env(&[])).unwrap(), None);

  let missing = dir.0.join("missing.toml").to_string_lossy().into_owned();
  assert_message(
    parse_with_env(&with_file(&missing), &bare_env(&[])),
    &["cannot read the configuration file", "missing.toml"],
  );
  assert_message(
    parse_with_env(&with_file(" "), &bare_env(&[])),
    &["--config", "must not be empty"],
  );
  for (index, (text, subjects)) in [
    (
      "interface_mapping = \"wan:home.example.com\"\n",
      &["unknown field", "interface_mapping"][..],
    ),
    (
      "[routeros]\npasword = \"typo-secret\"\n",
      &["unknown field", "pasword"][..],
    ),
    (
      "[routeros]\npassword = \"inline-secret\"\npassword_file = \"secret\"\n",
      &["routeros.password", "conflict"][..],
    ),
    (
      "[database]\npassword_file = \"absent-secret-file\"\n",
      &["database.password_file", "absent-secret-file"][..],
    ),
    (
      "[provider]\nca_cert = \"\"\n",
      &["provider.ca_cert", "must not be empty"][..],
    ),
    (
      "[routeros]\nuser = \"admin\"\npassword = \"unterminated-secret\n",
      &["line 3"][..],
    ),
  ]
  .into_iter()
  .enumerate()
  {
    let path = dir.write(&format!("case-{index}.toml"), text);
    let result = parse_with_env(&with_file(&path), &bare_env(&[]));
    if let Err(ConfigError::Message(message)) = &result {
      for secret in ["typo-secret", "inline-secret", "unterminated-secret"] {
        assert!(!message.contains(secret), "{message}");
      }
    }
    assert_message(result, subjects);
  }
}

#[test]
fn environment_variables_without_the_rosddns_prefix_have_no_effect() {
  let old = env_cfg(&[
    ("LOOP", "false"),
    ("PROVIDER_READ_INTERVAL", "1m"),
    ("ROUTEROS_PASSWORD", "old-name-secret"),
    ("DNS_PROVIDER_CREDENTIALS", "global:old@example.com:old-key"),
  ]);
  assert!(old.with_loop && old.provider_read_interval.is_none());
  assert_ne!(old.ros_password(), "old-name-secret");
  assert!(!old.dns_credentials().contains("old-key"));

  let new = env_cfg(&[
    ("ROSDDNS_LOOP", "false"),
    ("ROSDDNS_PROVIDER_READ_INTERVAL", "1m"),
    ("ROSDDNS_ROUTEROS_PASSWORD", "new-name-secret"),
  ]);
  assert!(!new.with_loop);
  assert_eq!(new.provider_read_interval, Some(Duration::from_secs(60)));
  assert_eq!(new.ros_password(), "new-name-secret");
}

#[test]
fn version_shows_the_program_and_the_database_schema_version() {
  let err = CLIConfig::try_parse_from(["ddns", "--version"])
    .err()
    .expect("version printed");
  assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
  let expected = format!(
    "{} (database schema {})",
    env!("CARGO_PKG_VERSION"),
    routeros_ddns::db::SCHEMA_VERSION
  );
  assert!(err.to_string().contains(&expected), "{err}");
}

#[test]
fn http_api_options_merge_across_file_env_and_cli_and_validate_inputs() {
  // 1. Omitted by default: runtime HTTP config is None and dump-config omits `http`.
  let default_cfg = env_cfg(&[]);
  assert_eq!(default_cfg.http, None);
  let default_json = serde_json::to_value(default_cfg.raw()).unwrap();
  assert!(default_json.get("http").is_none(), "{default_json}");

  // 2. TOML `[http]` loads listen and resolves relative `export_dir` against the config directory.
  let dir = FileDir::new();
  let file_path = dir.write(
    "http.toml",
    "[routeros]\nendpoint = \"https://router.example\"\n\
     [provider]\nname = \"cloudflare\"\ncredentials = \"global:a@example.com:k\"\n\
     [http]\nlisten = \"127.0.0.1:8080\"\nexport_dir = \"exports\"\n",
  );
  let (file_cfg, _) = parse_with_env(&with_file(&file_path), &bare_env(&[])).unwrap();
  let expected_rel_dir = dir.0.join("exports");
  assert_eq!(
    file_cfg.http,
    Some(HttpApiConfig {
      listen: "127.0.0.1:8080".parse().unwrap(),
      export_dir: Some(expected_rel_dir.clone()),
    })
  );
  let file_json = serde_json::to_value(file_cfg.raw()).unwrap();
  assert_eq!(file_json["http"]["listen"], "127.0.0.1:8080");
  assert_eq!(
    file_json["http"]["export_dir"],
    expected_rel_dir.to_string_lossy().as_ref()
  );

  // 3. Environment overrides TOML, and CLI overrides both (including IPv6 addresses).
  let env_overrides = [
    ("ROSDDNS_HTTP_LISTEN", "127.0.0.1:8081"),
    ("ROSDDNS_HTTP_EXPORT_DIR", "/var/lib/rosddns/env-exports"),
  ];
  let (env_over_file, _) =
    parse_with_env(&with_file(&file_path), &bare_env(&env_overrides)).unwrap();
  assert_eq!(
    env_over_file.http,
    Some(HttpApiConfig {
      listen: "127.0.0.1:8081".parse().unwrap(),
      export_dir: Some(PathBuf::from("/var/lib/rosddns/env-exports")),
    })
  );

  let cli_override = CLIConfig::try_parse_from([
    "rosddns",
    "--config",
    &file_path,
    "--http-listen",
    "[::1]:8082",
    "--http-export-dir",
    "/var/lib/rosddns/cli-exports",
  ])
  .unwrap();
  let (cli_over_all, _) = parse_with_env(&cli_override, &bare_env(&env_overrides)).unwrap();
  assert_eq!(
    cli_over_all.http,
    Some(HttpApiConfig {
      listen: "[::1]:8082".parse().unwrap(),
      export_dir: Some(PathBuf::from("/var/lib/rosddns/cli-exports")),
    })
  );
  let cli_json = serde_json::to_value(cli_over_all.raw()).unwrap();
  assert_eq!(cli_json["http"]["listen"], "[::1]:8082");
  assert_eq!(
    cli_json["http"]["export_dir"],
    "/var/lib/rosddns/cli-exports"
  );

  // 4. `export_dir` without `listen` stays disabled at runtime but preserved for `dump-config`.
  let export_only = env_cfg(&[("ROSDDNS_HTTP_EXPORT_DIR", "/var/lib/rosddns/unused")]);
  assert_eq!(export_only.http, None);
  let export_only_json = serde_json::to_value(export_only.raw()).unwrap();
  assert!(export_only_json["http"].get("listen").is_none());
  assert_eq!(
    export_only_json["http"]["export_dir"],
    "/var/lib/rosddns/unused"
  );

  // 5. Invalid listen addresses and empty/whitespace values are rejected with clear messages.
  for bad_listen in [
    "not-an-addr",
    "127.0.0.1",
    "localhost:8000",
    "127.0.0.1:99999",
  ] {
    err_env(
      &[("ROSDDNS_HTTP_LISTEN", bad_listen)],
      &["--http-listen", "rosddns_http_listen", "[http] listen"],
    );
  }
  for empty in ["", "   "] {
    err_env(
      &[("ROSDDNS_HTTP_LISTEN", empty)],
      &["--http-listen", "must not be empty"],
    );
    err_env(
      &[("ROSDDNS_HTTP_EXPORT_DIR", empty)],
      &["--http-export-dir", "must not be empty"],
    );
    let mut cli = auth_cli();
    cli.http_export_dir = Some(empty.to_owned());
    assert_message(
      parse_env(&cli, &[]),
      &["--http-export-dir", "must not be empty"],
    );
  }

  let empty_dir_toml = dir.write(
    "empty-export-dir.toml",
    "[routeros]\nendpoint = \"https://router.example\"\n\
     [provider]\nname = \"cloudflare\"\ncredentials = \"global:a@example.com:k\"\n\
     [http]\nexport_dir = \"  \"\n",
  );
  assert_message(
    parse_with_env(&with_file(&empty_dir_toml), &bare_env(&[])),
    &["http.export_dir", "must not be empty"],
  );

  let unknown_key_toml = dir.write(
    "unknown-http-key.toml",
    "[routeros]\nendpoint = \"https://router.example\"\n\
     [provider]\nname = \"cloudflare\"\ncredentials = \"global:a@example.com:k\"\n\
     [http]\nport = 8000\n",
  );
  assert_message(
    parse_with_env(&with_file(&unknown_key_toml), &bare_env(&[])),
    &["unknown field", "port"],
  );
}
