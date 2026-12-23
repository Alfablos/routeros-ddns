use super::*;
use crate::configuration::cli::RouterOSCliConfig;
use crate::configuration::cli::{DBConfig, DBLocation};
use secrecy::ExposeSecret;
use std::env::VarError;

fn cli() -> CLIConfig {
  CLIConfig {
    ros_config: RouterOSCliConfig {
      routeros_endpoint: None,
      routeros_user: None,
      ignore_annotations: None,
      allow_ros_http: None,
      skip_ros_tls_verify: None,
      ros_ca_cert: None,
    },
    provider: None,
    dns_endpoint: None,
    allow_provider_http: None,
    skip_provider_tls_verify: None,
    skip_write_check: None,
    history_retention: None,
    provider_ca_cert: None,
    provider_rate_limit: Vec::new(),
    provider_read_interval: None,
    log_level: None,
    interface_mapping: Vec::new(),
    strict: None,
    priority_fallback: None,
    db_config: DBConfig {
      db_type: None,
      db_user: None,
      db_auth_type: None,
      db_endpoint: None,
      database: None,
      db_namespace: None,
      db_ca_cert: None,
      skip_db_tls_verify: None,
      migrate_db: None,
    },
    config: None,
    r#loop: None,
    command: None,
  }
}

fn authenticated_cli() -> CLIConfig {
  let mut cli = cli();
  cli.provider = Some("cloudflare".into());
  cli
}

fn environment<'a>(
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

fn database(cli: &CLIConfig, values: &[(&str, &str)]) -> Result<HashMap<String, String>> {
  let (config, _) = parse_with_env(cli, &environment(values))?;
  parse_db_config(&config.get::<HashMap<String, String>>("database")?)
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

#[test]
fn routeros_http_without_permission_is_rejected_regardless_of_strict_mode() {
  for strict in ["true", "false"] {
    assert_message(
      parse_with_env(
        &authenticated_cli(),
        &environment(&[
          ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
          ("ROSDDNS_STRICT", strict),
        ]),
      ),
      &["http", "allow-ros-http"],
    );
  }
}
#[test]
fn routeros_transport_matrix_is_validated_after_source_merging() {
  for strict in ["true", "false"] {
    for scheme in ["https", "http"] {
      for allow_http in [false, true] {
        for skip_tls_verify in [false, true] {
          for ca_cert in [false, true] {
            let endpoint = format!("{scheme}://router.example.com");
            let mut values = vec![
              ("ROSDDNS_ROUTEROS_ENDPOINT", endpoint.as_str()),
              ("ROSDDNS_STRICT", strict),
              (
                "ROSDDNS_ROUTEROS_ALLOW_HTTP",
                if allow_http { "true" } else { "false" },
              ),
              (
                "ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
                if skip_tls_verify { "true" } else { "false" },
              ),
            ];
            if ca_cert {
              values.push(("ROSDDNS_ROUTEROS_CA_CERT", "router-ca.pem"));
            }
            let result = parse_with_env(&authenticated_cli(), &environment(&values));
            let valid = matches!(
              (scheme, allow_http, skip_tls_verify, ca_cert),
              ("https", false, false, false)
                | ("https", false, false, true)
                | ("https", false, true, false)
                | ("http", true, false, false)
            );
            if valid {
              let (config, _) = result.unwrap();
              match ros_transport(&config).unwrap() {
                TransportPolicy::Verified { ca_cert: path, .. } => {
                  assert_eq!(scheme, "https");
                  assert!(!skip_tls_verify);
                  assert_eq!(path, ca_cert.then(|| "router-ca.pem".into()));
                }
                TransportPolicy::Unverified => assert!(skip_tls_verify),
                TransportPolicy::Http => assert_eq!(scheme, "http"),
              }
            } else {
              assert!(
                result.is_err(),
                "accepted {scheme}, allow_http={allow_http}, skip_tls_verify={skip_tls_verify}, ca_cert={ca_cert}, strict={strict}"
              );
            }
          }
        }
      }
    }
  }
}

/// `SSL_CERT_FILE` becomes the root bundle of every verified connection, and a
/// CA option still adds to it.
#[test]
fn ssl_cert_file_is_the_root_bundle_of_every_verified_connection() {
  let bundle = ("SSL_CERT_FILE", "/etc/ssl/bundle.pem");
  let mut cli = authenticated_cli();
  cli.ros_config.ros_ca_cert = Some("router-ca.pem".into());
  let (config, _) = parse_with_env(&cli, &environment(&[bundle])).unwrap();
  let expected = Some(PathBuf::from("/etc/ssl/bundle.pem"));
  assert_eq!(root_bundle(&config).unwrap(), expected);
  assert_eq!(
    ros_transport(&config).unwrap(),
    TransportPolicy::Verified {
      ca_cert: Some("router-ca.pem".into()),
      root_bundle: expected.clone(),
    }
  );
  assert_eq!(
    provider_transport(&config).unwrap(),
    TransportPolicy::Verified {
      ca_cert: None,
      root_bundle: expected,
    }
  );

  let (config, _) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert_eq!(root_bundle(&config).unwrap(), None);
  assert_eq!(ros_transport(&config).unwrap(), TransportPolicy::default());

  assert_message(
    parse_with_env(
      &authenticated_cli(),
      &environment(&[("SSL_CERT_FILE", " ")]),
    ),
    &["ssl_cert_file must not be empty"],
  );
}

#[test]
fn routeros_transport_conflicts_across_cli_and_environment_are_fatal() {
  for strict in [true, false] {
    let mut cli = authenticated_cli();
    cli.strict = Some(strict);
    cli.ros_config.ros_ca_cert = Some("cli-ca.pem".into());
    assert_message(
      parse_with_env(
        &cli,
        &environment(&[("ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY", "true")]),
      ),
      &["skip-ros-tls-verify", "ros-ca-cert"],
    );
    cli.ros_config.ros_ca_cert = None;
    cli.ros_config.skip_ros_tls_verify = Some(true);
    assert_message(
      parse_with_env(
        &cli,
        &environment(&[("ROSDDNS_ROUTEROS_CA_CERT", "env-ca.pem")]),
      ),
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
      let result = parse_with_env(
        &cli,
        &environment(&[
          ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
          (key, value),
        ]),
      );
      // The message names only the option that was given.
      if let Err(ConfigError::Message(message)) = &result {
        assert!(!message.contains(not_given), "{message}");
      }
      assert_message(result, &["allow-ros-http", option]);
    }
  }
}

#[test]
fn routeros_cli_false_overrides_environment_and_omission_preserves_it() {
  use routeros_ddns::routeros::TransportPolicy;

  let mut cli = authenticated_cli();
  let values = [("ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY", "true")];
  let (config, _) = parse_with_env(&cli, &environment(&values)).unwrap();
  assert!(matches!(
    ros_transport(&config).unwrap(),
    TransportPolicy::Unverified
  ));
  cli.ros_config.skip_ros_tls_verify = Some(false);
  let (config, _) = parse_with_env(&cli, &environment(&values)).unwrap();
  assert!(matches!(
    ros_transport(&config).unwrap(),
    TransportPolicy::Verified { ca_cert: None, .. }
  ));

  let values = [
    ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
    ("ROSDDNS_ROUTEROS_ALLOW_HTTP", "true"),
  ];
  let (config, _) = parse_with_env(&cli, &environment(&values)).unwrap();
  assert!(matches!(
    ros_transport(&config).unwrap(),
    TransportPolicy::Http
  ));
  cli.ros_config.allow_ros_http = Some(false);
  assert_message(
    parse_with_env(&cli, &environment(&values)),
    &["allow-ros-http"],
  );

  cli.ros_config.allow_ros_http = None;
  cli.ros_config.ros_ca_cert = Some("cli-ca.pem".into());
  let (config, _) = parse_with_env(
    &cli,
    &environment(&[("ROSDDNS_ROUTEROS_CA_CERT", "env-ca.pem")]),
  )
  .unwrap();
  assert!(
    matches!(ros_transport(&config).unwrap(), TransportPolicy::Verified { ca_cert: Some(path), .. } if path == std::path::Path::new("cli-ca.pem"))
  );
}

#[test]
fn routeros_transport_rejects_invalid_booleans_urls_and_empty_ca_paths() {
  for key in [
    "ROSDDNS_ROUTEROS_ALLOW_HTTP",
    "ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
  ] {
    for value in ["yes", "1", "", "TRUE"] {
      let mut cli = authenticated_cli();
      cli.ros_config.allow_ros_http = Some(false);
      cli.ros_config.skip_ros_tls_verify = Some(false);
      assert_message(
        parse_with_env(&cli, &environment(&[(key, value)])),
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
    assert_message(
      parse_with_env(
        &authenticated_cli(),
        &environment(&[("ROSDDNS_ROUTEROS_ENDPOINT", endpoint)]),
      ),
      &["routeros_endpoint", "http", "host"],
    );
  }
  for path in ["", "   "] {
    assert_message(
      parse_with_env(
        &authenticated_cli(),
        &environment(&[("ROSDDNS_ROUTEROS_CA_CERT", path)]),
      ),
      &["ros-ca-cert", "empty"],
    );
    let mut cli = authenticated_cli();
    cli.ros_config.ros_ca_cert = Some(path.into());
    assert_message(
      parse_with_env(&cli, &environment(&[])),
      &["ros-ca-cert", "empty"],
    );
  }
}

#[test]
fn routeros_invalid_environment_ca_cannot_be_hidden_by_cli() {
  for strict in [true, false] {
    for path in ["", "   "] {
      let mut cli = authenticated_cli();
      cli.strict = Some(strict);
      cli.ros_config.ros_ca_cert = Some("valid-cli-ca.pem".into());
      assert!(parse_with_env(&cli, &environment(&[("ROSDDNS_ROUTEROS_CA_CERT", path)])).is_err());
    }
  }
}

#[test]
fn routeros_cli_transport_flags_accept_bare_and_explicit_false_values() {
  use clap::Parser;

  let omitted = CLIConfig::try_parse_from(["ddns"]).unwrap();
  assert_eq!(omitted.ros_config.allow_ros_http, None);
  assert_eq!(omitted.ros_config.skip_ros_tls_verify, None);
  for (suffix, expected) in [("", true), ("=true", true), ("=false", false)] {
    let allow = format!("--allow-ros-http{suffix}");
    let parsed = CLIConfig::try_parse_from(["ddns", allow.as_str(), "preview"]).unwrap();
    assert_eq!(parsed.ros_config.allow_ros_http, Some(expected));
    let skip = format!("--skip-ros-tls-verify{suffix}");
    let parsed = CLIConfig::try_parse_from(["ddns", skip.as_str(), "preview"]).unwrap();
    assert_eq!(parsed.ros_config.skip_ros_tls_verify, Some(expected));
  }
  let parsed = CLIConfig::try_parse_from(["ddns", "--ros-ca-cert", "router-ca.pem"]).unwrap();
  assert_eq!(
    parsed.ros_config.ros_ca_cert.as_deref(),
    Some("router-ca.pem")
  );
  for flag in ["--allow-ros-http=yes", "--skip-ros-tls-verify=1"] {
    assert!(CLIConfig::try_parse_from(["ddns", flag]).is_err());
  }
}

#[test]
fn routeros_transport_direct_config_rejects_invalid_option_types_and_missing_endpoint() {
  assert_message(ros_transport(&Config::default()), &["routeros_endpoint"]);
  for (key, option) in [
    ("routeros_transport.allow_http", "allow-ros-http"),
    ("routeros_transport.skip_tls_verify", "skip-ros-tls-verify"),
  ] {
    for value in ["yes", "1", "", "TRUE"] {
      let config = Config::builder()
        .set_override(
          "routeros_authentication.routeros_endpoint",
          "https://router.example.com",
        )
        .unwrap()
        .set_override(key, value)
        .unwrap()
        .build()
        .unwrap();
      assert_message(ros_transport(&config), &[option, "bool"]);
    }
    let config = Config::builder()
      .set_override(
        "routeros_authentication.routeros_endpoint",
        "https://router.example.com",
      )
      .unwrap()
      .set_override(key, 1)
      .unwrap()
      .build()
      .unwrap();
    assert_message(ros_transport(&config), &[option, "bool"]);
  }
  let config = Config::builder()
    .set_override(
      "routeros_authentication.routeros_endpoint",
      "https://router.example.com",
    )
    .unwrap()
    .set_override("routeros_transport.ca_cert", 1)
    .unwrap()
    .build()
    .unwrap();
  assert_message(ros_transport(&config), &["ros-ca-cert", "path"]);
}

fn assert_provider_http_refused<T>(result: Result<T>) {
  let message = match &result {
    Err(ConfigError::Message(message)) => message.clone(),
    _ => String::new(),
  };
  assert_message(
    result,
    &["http://", "allow-provider-http", "allow_provider_http"],
  );
  for secret in ["cli-key", "operator@example.com", "provider.example.com"] {
    assert!(
      !message.contains(secret),
      "error exposed {secret}: {message}"
    );
  }
}

#[test]
fn provider_http_endpoint_requires_explicit_permission_in_either_strict_mode() {
  for strict in [true, false] {
    // The endpoint is refused whether the CLI or the environment supplies it.
    let mut cli = authenticated_cli();
    cli.strict = Some(strict);
    cli.dns_endpoint = Some("http://provider.example.com/client/v4".into());
    assert_provider_http_refused(parse_with_env(&cli, &environment(&[])));
    let mut cli = authenticated_cli();
    cli.strict = Some(strict);
    assert_provider_http_refused(parse_with_env(
      &cli,
      &environment(&[(
        "ROSDDNS_DNS_ENDPOINT",
        "HTTP://provider.example.com/client/v4",
      )]),
    ));
  }
}

#[test]
fn provider_http_permission_follows_cli_over_environment_priority() {
  let endpoint = (
    "ROSDDNS_DNS_ENDPOINT",
    "http://provider.example.com/client/v4",
  );
  let plain_http = |cli: &CLIConfig, values: &[(&str, &str)]| {
    parse_with_env(cli, &environment(values)).and_then(|(config, _)| provider_plain_http(&config))
  };
  let mut cli = authenticated_cli();
  cli.allow_provider_http = Some(true);
  assert!(plain_http(&cli, &[endpoint]).unwrap());
  assert!(plain_http(&cli, &[endpoint, ("ROSDDNS_ALLOW_PROVIDER_HTTP", "false")]).unwrap());

  cli.allow_provider_http = None;
  assert!(plain_http(&cli, &[endpoint, ("ROSDDNS_ALLOW_PROVIDER_HTTP", "true")]).unwrap());
  assert_provider_http_refused(plain_http(
    &cli,
    &[endpoint, ("ROSDDNS_ALLOW_PROVIDER_HTTP", "false")],
  ));

  cli.allow_provider_http = Some(false);
  assert_provider_http_refused(plain_http(
    &cli,
    &[endpoint, ("ROSDDNS_ALLOW_PROVIDER_HTTP", "true")],
  ));
}

#[test]
fn provider_https_and_default_endpoints_need_no_permission() {
  let cli = authenticated_cli();
  for values in [
    &[][..],
    &[(
      "ROSDDNS_DNS_ENDPOINT",
      "https://provider.example.com/client/v4",
    )][..],
  ] {
    let (config, _) = parse_with_env(&cli, &environment(values)).unwrap();
    assert_eq!(
      provider_transport(&config).unwrap(),
      TransportPolicy::default()
    );
    assert!(!provider_plain_http(&config).unwrap());
  }
}

#[test]
fn provider_transport_matrix_matches_routeros_and_rejects_every_other_combination() {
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
  let cli = authenticated_cli();
  let accepted = |values: &[(&str, &str)]| {
    let (config, _) = parse_with_env(&cli, &environment(values)).unwrap();
    provider_transport(&config).unwrap()
  };
  assert_eq!(
    accepted(&[https, ca]),
    TransportPolicy::Verified {
      ca_cert: Some("/etc/ssl/provider-ca.pem".into()),
      root_bundle: None,
    }
  );
  assert_eq!(accepted(&[https, skip]), TransportPolicy::Unverified);
  assert_eq!(accepted(&[http, allow]), TransportPolicy::Http);
  // A default (omitted) endpoint is HTTPS, so the TLS options apply to it too.
  assert_eq!(accepted(&[skip]), TransportPolicy::Unverified);

  for (values, subjects) in [
    (&[https, allow][..], &["allow-provider-http", "https"][..]),
    (&[allow][..], &["allow-provider-http", "https"][..]),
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
      let mut cli = authenticated_cli();
      cli.strict = Some(strict);
      assert_message(parse_with_env(&cli, &environment(values)), subjects);
    }
  }
}

#[test]
fn provider_and_routeros_transport_options_are_independent() {
  // RouterOS over plain HTTP does not allow the provider to use it, and the other way round.
  let mut cli = authenticated_cli();
  cli.ros_config.allow_ros_http = Some(true);
  assert_provider_http_refused(parse_with_env(
    &cli,
    &environment(&[
      ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
      (
        "ROSDDNS_DNS_ENDPOINT",
        "http://provider.example.com/client/v4",
      ),
    ]),
  ));
  let mut cli = authenticated_cli();
  cli.allow_provider_http = Some(true);
  cli.skip_provider_tls_verify = None;
  assert_message(
    parse_with_env(
      &cli,
      &environment(&[
        ("ROSDDNS_ROUTEROS_ENDPOINT", "http://router.example.com"),
        (
          "ROSDDNS_DNS_ENDPOINT",
          "http://provider.example.com/client/v4",
        ),
      ]),
    ),
    &["allow-ros-http"],
  );
}

#[test]
fn provider_tls_options_reject_empty_paths_and_invalid_booleans() {
  for (key, value, subjects) in [
    (
      "ROSDDNS_PROVIDER_CA_CERT",
      "  ",
      &["provider-ca-cert", "empty"][..],
    ),
    (
      "ROSDDNS_PROVIDER_SKIP_TLS_VERIFY",
      "yes",
      &["provider_skip_tls_verify", "bool"][..],
    ),
  ] {
    assert_message(
      parse_with_env(&authenticated_cli(), &environment(&[(key, value)])),
      subjects,
    );
  }
  use clap::Parser;
  let parsed = CLIConfig::try_parse_from([
    "ddns",
    "--skip-provider-tls-verify",
    "--provider-ca-cert",
    "/tmp/ca.pem",
  ])
  .unwrap();
  assert_eq!(parsed.skip_provider_tls_verify, Some(true));
  assert_eq!(parsed.provider_ca_cert.as_deref(), Some("/tmp/ca.pem"));
}

#[test]
fn provider_http_permission_rejects_invalid_booleans() {
  for value in ["yes", "1", "", "TRUE"] {
    let mut cli = authenticated_cli();
    cli.allow_provider_http = Some(true);
    assert_message(
      parse_with_env(
        &cli,
        &environment(&[("ROSDDNS_ALLOW_PROVIDER_HTTP", value)]),
      ),
      &["allow_provider_http", "bool"],
    );
  }
  for value in [config::Value::from("yes"), config::Value::from(1)] {
    let config = Config::builder()
      .set_override("dns.endpoint", "http://provider.example.com")
      .unwrap()
      .set_override("provider_transport.allow_http", value)
      .unwrap()
      .build()
      .unwrap();
    assert_message(
      provider_plain_http(&config),
      &["allow-provider-http", "bool"],
    );
  }
}

#[test]
fn provider_cli_http_flag_accepts_bare_and_explicit_false_values() {
  use clap::Parser;

  assert_eq!(
    CLIConfig::try_parse_from(["ddns"])
      .unwrap()
      .allow_provider_http,
    None
  );
  for (suffix, expected) in [("", true), ("=true", true), ("=false", false)] {
    let flag = format!("--allow-provider-http{suffix}");
    let parsed = CLIConfig::try_parse_from(["ddns", flag.as_str(), "preview"]).unwrap();
    assert_eq!(parsed.allow_provider_http, Some(expected));
  }
  for args in [
    &["ddns", "--allow-provider-http=yes"][..],
    &["ddns", "--allow-provider-http", "false"][..],
  ] {
    assert!(CLIConfig::try_parse_from(args).is_err());
  }
}

#[test]
fn routeros_transport_uses_parsed_scheme_without_exposing_credentials() {
  use routeros_ddns::routeros::TransportPolicy;

  let (config, _) = parse_with_env(
    &authenticated_cli(),
    &environment(&[("ROSDDNS_ROUTEROS_ENDPOINT", "HTTPS://router.example.com")]),
  )
  .unwrap();
  assert!(matches!(
    ros_transport(&config).unwrap(),
    TransportPolicy::Verified { .. }
  ));
  assert!(
    TransportPolicy::default()
      .validate_endpoint(&url::Url::parse("http://router.example.com").unwrap())
      .is_err()
  );
  assert!(
    TransportPolicy::Unverified
      .validate_endpoint(&url::Url::parse("http://router.example.com").unwrap())
      .is_err()
  );
  assert!(
    TransportPolicy::Http
      .validate_endpoint(&url::Url::parse("https://router.example.com").unwrap())
      .is_err()
  );
  assert!(
    TransportPolicy::default()
      .validate_endpoint(&url::Url::parse("https://router.example.com/rest").unwrap())
      .is_ok()
  );
  let invalid = TransportPolicy::default()
    .validate_endpoint(
      &url::Url::parse("https://user:secret@router.example.com/rest?query=value#fragment").unwrap(),
    )
    .unwrap_err()
    .to_string();
  assert!(!invalid.contains("user"), "{invalid}");
  assert!(!invalid.contains("secret"), "{invalid}");
  assert!(!invalid.contains("value"), "{invalid}");
  let error = TransportPolicy::Http
    .validate_endpoint(&url::Url::parse("https://user:secret@router.example.com").unwrap())
    .unwrap_err()
    .to_string();
  assert!(!error.contains("user"));
  assert!(!error.contains("secret"));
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
  let mut cli = cli();
  let (inherited, _) = parse_with_env(&cli, &environment(&values)).unwrap();
  assert_eq!(inherited.get_string("dns.provider").unwrap(), "cloudflare");
  assert_eq!(
    inherited.get_string("dns.endpoint").unwrap(),
    "https://env.example.com/api"
  );
  assert_eq!(
    inherited
      .get_string("routeros_authentication.routeros_user")
      .unwrap(),
    "environment-user"
  );
  assert_eq!(
    inherited
      .get_string("routeros_authentication.routeros_password")
      .unwrap(),
    "environment-password"
  );
  assert_eq!(inherited.get_string("log_level").unwrap(), "DEBUG");

  cli.dns_endpoint = Some("https://cli.example.com/api".into());
  cli.ros_config.routeros_user = Some("cli-user".into());
  cli.log_level = Some(log::LevelFilter::Warn);
  let (overridden, _) = parse_with_env(&cli, &environment(&values)).unwrap();
  assert_eq!(
    overridden.get_string("dns.endpoint").unwrap(),
    "https://cli.example.com/api"
  );
  assert_eq!(
    overridden
      .get_string("routeros_authentication.routeros_user")
      .unwrap(),
    "cli-user"
  );
  assert_eq!(
    overridden
      .get_string("routeros_authentication.routeros_password")
      .unwrap(),
    "environment-password"
  );
  assert_eq!(
    overridden
      .get_string("routeros_authentication.routeros_endpoint")
      .unwrap(),
    "https://router.example.com/rest"
  );
  assert_eq!(overridden.get_string("log_level").unwrap(), "WARN");
}

#[test]
fn explicit_booleans_override_environment_in_both_directions() {
  for (value, spelling) in [(true, "true"), (false, "false")] {
    let values = [
      ("ROSDDNS_LOOP", spelling),
      ("ROSDDNS_STRICT", spelling),
      ("ROSDDNS_PRIORITY_FALLBACK", spelling),
      ("ROSDDNS_IGNORE_ANNOTATIONS", spelling),
    ];
    let mut cli = authenticated_cli();
    let (inherited, _) = parse_with_env(&cli, &environment(&values)).unwrap();
    for key in ["loop", "strict", "priority_fallback"] {
      assert_eq!(inherited.get_bool(key).unwrap(), value, "{key}");
    }
    assert_eq!(inherited.get_bool("annotations_support").unwrap(), !value);
    cli.r#loop = Some(!value);
    cli.strict = Some(!value);
    cli.priority_fallback = Some(!value);
    cli.ros_config.ignore_annotations = Some(!value);
    let (overridden, _) = parse_with_env(&cli, &environment(&values)).unwrap();
    for key in ["loop", "strict", "priority_fallback"] {
      assert_eq!(overridden.get_bool(key).unwrap(), !value, "{key}");
    }
    assert_eq!(overridden.get_bool("annotations_support").unwrap(), value);
  }
}

#[test]
fn removed_credential_confirmation_option_is_rejected() {
  use clap::Parser;

  for args in [
    vec!["ddns", "--force-credentials"],
    vec!["ddns", "preview", "--force-credentials"],
  ] {
    let Err(error) = CLIConfig::try_parse_from(args.iter().copied()) else {
      panic!("clap accepted {args:?}");
    };
    assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
  }
}

#[test]
fn preview_runs_once_unless_looping_is_explicitly_requested() {
  let mut cli = authenticated_cli();
  cli.command = Some(super::cli::Cmd::Preview);
  let (config, _) = parse_with_env(&cli, &environment(&[])).unwrap();
  assert!(!config.get_bool("loop").unwrap());

  let (config, _) = parse_with_env(&cli, &environment(&[("ROSDDNS_LOOP", "true")])).unwrap();
  assert!(config.get_bool("loop").unwrap());

  cli.r#loop = Some(false);
  let (config, _) = parse_with_env(&cli, &environment(&[("ROSDDNS_LOOP", "true")])).unwrap();
  assert!(!config.get_bool("loop").unwrap());

  cli.r#loop = Some(true);
  let (config, _) = parse_with_env(&cli, &environment(&[("ROSDDNS_LOOP", "false")])).unwrap();
  assert!(config.get_bool("loop").unwrap());
}

#[test]
fn declarations_keep_source_and_omission_until_runtime_merging() {
  let mut cli = authenticated_cli();
  cli.interface_mapping = vec![
    "wan:HOME.EXAMPLE.COM.<ttl=60;proxied=false;comment=cli;NoDelete=false>,cli.example.com".into(),
  ];
  let (_, mappings) = parse_with_env(
    &cli,
    &environment(&[(
      "ROSDDNS_INTERFACE_MAPPING",
      "wan:home.example.com<ttl=900;proxied=true;comment=environment;NoDelete>,env.example.com",
    )]),
  )
  .unwrap();
  // Parsing keeps provider settings as written; the provider types them later.
  let declarations = |source| {
    let mut records: Vec<_> = mappings[&source].values().flatten().cloned().collect();
    records.sort_by(|a: &Subdomain, b| a.name().cmp(b.name()));
    records
  };
  let fields = |record: &Subdomain| {
    let config = record.config();
    (
      config.and_then(|config| *config.ttl()),
      config
        .map(|config| config.settings().clone())
        .unwrap_or_default(),
      config.and_then(|config| config.no_delete()),
    )
  };
  let written = |pairs: &[(&str, &str)]| {
    pairs
      .iter()
      .map(|(key, value)| (key.to_string(), Some(value.to_string())))
      .collect::<std::collections::BTreeMap<_, _>>()
  };
  let from_cli = declarations(Source::CLI);
  let from_env = declarations(Source::Env);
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
        .all(|d| *d.source() == source && d.interface() == "wan")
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
  assert!(!mappings.contains_key(&Source::Annotation));
  let (_, empty) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert!(empty[&Source::CLI].is_empty());
  assert!(empty[&Source::Env].is_empty());
}

#[test]
fn provider_credentials_come_from_one_environment_value_parsed_by_the_provider() {
  let cli = authenticated_cli();
  for credentials in [
    "global:operator@example.com:env-key",
    "token:EXAMPLE.COM.:first-token, token:example.net:second-token",
  ] {
    let (config, _) = parse_with_env(
      &cli,
      &environment(&[("ROSDDNS_DNS_PROVIDER_CREDENTIALS", credentials)]),
    )
    .unwrap();
    // rosddns keeps the value opaque; only the provider interprets it.
    assert_eq!(config.get_string("dns.credentials").unwrap(), credentials);
    assert_eq!(provider_metadata(&config).unwrap().provider(), "cloudflare");
  }
}

#[test]
fn credential_entries_cannot_mix_methods_repeat_zones_or_repeat_global_keys() {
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
    assert_message(
      parse_with_env(
        &authenticated_cli(),
        &environment(&[("ROSDDNS_DNS_PROVIDER_CREDENTIALS", credentials)]),
      ),
      subjects,
    );
  }
}

#[test]
fn missing_and_malformed_credentials_return_safe_errors() {
  let missing = parse_with_env(&authenticated_cli(), &|key| match key {
    "ROSDDNS_ROUTEROS_ENDPOINT" => Ok("https://router.example.com".into()),
    _ => Err(VarError::NotPresent),
  });
  assert_message(missing, &["dns_provider_credentials"]);
  for value in [
    "global:invalid-email:secret-never-print",
    "global:operator@example.com:",
    "token:example.com:secret-never-print:extra",
    "token:bad zone:secret-never-print",
    "basic:user:secret-never-print",
    "secret-never-print",
    "",
  ] {
    let error = parse_with_env(
      &authenticated_cli(),
      &environment(&[("ROSDDNS_DNS_PROVIDER_CREDENTIALS", value)]),
    )
    .unwrap_err()
    .to_string();
    assert!(error.to_lowercase().contains("auth"), "{error}");
    assert!(
      !error.contains("secret-never-print"),
      "credential exposed: {error}"
    );
  }
}

#[test]
fn command_line_flags_that_carried_secrets_are_rejected() {
  use clap::Parser;

  // A process command line is readable by every local user; secrets come only
  // from environment variables.
  for flag in [
    "--routeros-password",
    "--db-password",
    "--global-api-key-credentials",
    "--api-token-credentials",
  ] {
    let args = ["rosddns", flag, "never-accepted"];
    let Err(error) = CLIConfig::try_parse_from(args) else {
      panic!("clap accepted {flag}");
    };
    assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
  }
}

#[test]
fn invalid_mappings_fail_in_the_declaring_source() {
  for mapping in [
    // Syntax only: provider settings are checked later against the provider.
    "wan:home.example.com<ttl=invalid>",
    "wan:home.example.com<9proxied=true>",
    "wan:home.example.com<proxied=true;proxied=false>",
    "wan:home.example.com,HOME.EXAMPLE.COM.",
  ] {
    let mut cli = authenticated_cli();
    cli.interface_mapping = vec![mapping.into()];
    assert_message(
      parse_with_env(&cli, &environment(&[])),
      &["cli", "home.example.com"],
    );
    cli.interface_mapping.clear();
    assert_message(
      parse_with_env(
        &cli,
        &environment(&[("ROSDDNS_INTERFACE_MAPPING", mapping)]),
      ),
      &["interface_mapping", "home.example.com"],
    );
  }
}

/// A duplicate after normalization shows both declarations as written, so the
/// two spellings that collide are visible.
#[test]
fn a_normalized_duplicate_shows_both_declarations_as_written() {
  let mut cli = authenticated_cli();
  cli.interface_mapping = vec!["wan:HOME.example.com.,home.example.com<ttl=60>".into()];
  assert_message(
    parse_with_env(&cli, &environment(&[])),
    &[
      "duplicate record `home.example.com`",
      "`wan:home.example.com.` conflicts with `wan:home.example.com<ttl=60>`",
    ],
  );
}

#[test]
fn unsupported_provider_and_malformed_environment_booleans_fail() {
  let mut cli = authenticated_cli();
  cli.provider = Some("unsupported-provider".into());
  assert_message(
    parse_with_env(
      &cli,
      &environment(&[("ROSDDNS_DNS_PROVIDER", "cloudflare")]),
    ),
    &["unsupported-provider"],
  );
  for key in [
    "ROSDDNS_LOOP",
    "ROSDDNS_STRICT",
    "ROSDDNS_PRIORITY_FALLBACK",
    "ROSDDNS_IGNORE_ANNOTATIONS",
  ] {
    for value in ["yes", "1", "", "TRUE"] {
      assert_message(
        parse_with_env(&authenticated_cli(), &environment(&[(key, value)])),
        &[&key.to_lowercase(), "bool"],
      );
    }
  }
}

#[cfg(unix)]
#[test]
fn invalid_unicode_is_rejected_for_mappings_booleans_and_credentials() {
  use std::os::unix::ffi::OsStringExt;
  for key in [
    "ROSDDNS_INTERFACE_MAPPING",
    "ROSDDNS_LOOP",
    "ROSDDNS_STRICT",
    "ROSDDNS_PRIORITY_FALLBACK",
    "ROSDDNS_IGNORE_ANNOTATIONS",
    "ROSDDNS_ROUTEROS_ALLOW_HTTP",
    "ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY",
    "ROSDDNS_ROUTEROS_CA_CERT",
    "ROSDDNS_ALLOW_PROVIDER_HTTP",
    "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
    "ROSDDNS_MIGRATE_DB",
    "ROSDDNS_PROVIDER_RATE_LIMIT",
  ] {
    let result = parse_with_env(&authenticated_cli(), &|name| {
      if name == key {
        Err(VarError::NotUnicode(std::ffi::OsString::from_vec(vec![
          0xff,
        ])))
      } else {
        Err(VarError::NotPresent)
      }
    });
    assert_message(result, &["unicode"]);
  }
}

#[test]
fn external_database_scope_is_inferred_after_cli_environment_merging() {
  let values = [
    ("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:1"),
    ("ROSDDNS_DATABASE_USER", "environment-user"),
    ("ROSDDNS_DATABASE_PASSWORD", "environment-password"),
  ];
  let mut cli = authenticated_cli();
  let root = database(&cli, &values).unwrap();
  assert_eq!(root["type"], "external");
  assert_eq!(root["auth_type"], "root");
  cli.db_config.db_namespace = Some("ddns".into());
  let namespace = database(&cli, &values).unwrap();
  assert_eq!(namespace["auth_type"], "namespace");
  cli.db_config.database = Some("records".into());
  cli.db_config.db_user = Some("cli-user".into());
  let scoped = database(&cli, &values).unwrap();
  assert_eq!(scoped["auth_type"], "database");
  assert_eq!(scoped["user"], "cli-user");
  assert_eq!(scoped["password"], "environment-password");
  assert_eq!(scoped["endpoint"], "ws://127.0.0.1:1");
  cli.db_config.db_auth_type = Some("root".into());
  assert_eq!(database(&cli, &values).unwrap()["auth_type"], "root");
  cli.db_config.db_namespace = None;
  cli.db_config.db_auth_type = None;
  assert_eq!(database(&cli, &values).unwrap()["auth_type"], "root");
}

/// A missing database user or password names where to set it, and the password
/// is never offered as a command-line option.
#[test]
fn a_missing_external_database_login_names_where_to_set_it() {
  let endpoint = ("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:1");
  let cli = authenticated_cli();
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
fn database_scope_alone_never_silently_selects_memory() {
  let mut cli = authenticated_cli();
  assert_eq!(database(&cli, &[]).unwrap()["type"], "internal");
  cli.db_config.db_auth_type = Some("namespace".into());
  assert_message(database(&cli, &[]), &["external database needs a user"]);
  cli.db_config.db_auth_type = None;
  assert_message(
    database(&cli, &[("ROSDDNS_DATABASE_AUTH_TYPE", "database")]),
    &["external database needs a user"],
  );
  cli.db_config.db_type = Some(DBLocation::Internal);
  cli.db_config.db_auth_type = Some("root".into());
  assert_message(database(&cli, &[]), &["internal", "external"]);
}

#[test]
fn explicit_memory_rejects_each_external_hint_from_either_source() {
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
    let mut cli = authenticated_cli();
    cli.db_config.db_type = Some(DBLocation::Internal);
    assert_message(database(&cli, &[(key, value)]), &["internal", "external"]);
    cli.db_config.db_type = None;
    match key {
      "ROSDDNS_DATABASE_ENDPOINT" => cli.db_config.db_endpoint = Some(value.into()),
      "ROSDDNS_DATABASE_USER" => cli.db_config.db_user = Some(value.into()),
      // The password has no command-line option: secrets come only from the environment.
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
}

#[test]
fn invalid_database_modes_credentials_and_requested_scopes_fail() {
  let mut cli = authenticated_cli();
  assert_message(
    database(&cli, &[("ROSDDNS_DATABASE_TYPE", "unsupported")]),
    &["unsupported", "database_type"],
  );
  cli.db_config.db_type = Some(DBLocation::External);
  assert_message(database(&cli, &[]), &["external", "auth"]);
  for (values, missing) in [
    (vec![("ROSDDNS_DATABASE_USER", "user")], "a password"),
    (vec![("ROSDDNS_DATABASE_PASSWORD", "password")], "a user"),
  ] {
    assert_message(database(&cli, &values), &[missing]);
  }
  let values = [
    ("ROSDDNS_DATABASE_USER", "user"),
    ("ROSDDNS_DATABASE_PASSWORD", "password"),
  ];
  for scope in ["namespace", "database", "unsupported"] {
    cli.db_config.db_auth_type = Some(scope.into());
    assert_message(database(&cli, &values), &[scope, "auth"]);
  }
}

fn policy_config(strict: bool, priority_fallback: bool, annotations: bool) -> Config {
  Config::builder()
    .set_override("strict", strict)
    .unwrap()
    .set_override("priority_fallback", priority_fallback)
    .unwrap()
    .set_override("annotations_support", annotations)
    .unwrap()
    .build()
    .unwrap()
}

#[test]
fn only_non_strict_priority_fallback_merges_cross_source_overlaps() {
  for (strict, fallback, expected) in [
    (true, true, OverlapPolicy::Reject),
    (true, false, OverlapPolicy::Reject),
    (false, false, OverlapPolicy::Reject),
    (false, true, OverlapPolicy::MergeByPriority),
  ] {
    let options = cycle_options(&policy_config(strict, fallback, true)).unwrap();
    assert_eq!(
      options.overlap, expected,
      "strict={strict} fallback={fallback}"
    );
    assert!(options.annotations);
  }
  assert!(
    !cycle_options(&policy_config(true, true, false))
      .unwrap()
      .annotations
  );
  assert!(cycle_options(&Config::default()).is_err());
}

fn db_map(entries: &[(&str, &str)]) -> HashMap<String, String> {
  entries
    .iter()
    .map(|(key, value)| (key.to_string(), value.to_string()))
    .collect()
}

/// External database options after CLI/environment merging, on top of a login.
fn external_transport(cli: &CLIConfig, values: &[(&str, &str)]) -> Result<DatabaseOptions> {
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

#[test]
fn database_tls_options_select_the_transport_from_cli_or_environment() {
  let wss = ("ROSDDNS_DATABASE_ENDPOINT", "wss://db.example:8000");
  let ca = ("ROSDDNS_DATABASE_CA_CERT", "/etc/ddns/env-ca.pem");
  let cli = authenticated_cli();

  let verified = external_transport(&cli, &[wss]).unwrap();
  assert_eq!(transport_of(&verified), &TransportPolicy::default());
  assert_eq!(database_warning(&verified), None);

  let env_ca = external_transport(&cli, &[wss, ca]).unwrap();
  assert_eq!(
    transport_of(&env_ca),
    &TransportPolicy::Verified {
      ca_cert: Some("/etc/ddns/env-ca.pem".into()),
      root_bundle: None,
    }
  );
  // The command line wins over the environment.
  let mut cli_ca = authenticated_cli();
  cli_ca.db_config.db_ca_cert = Some("/etc/ddns/cli-ca.pem".into());
  assert_eq!(
    transport_of(&external_transport(&cli_ca, &[wss, ca]).unwrap()),
    &TransportPolicy::Verified {
      ca_cert: Some("/etc/ddns/cli-ca.pem".into()),
      root_bundle: None,
    }
  );

  let skip = ("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", "true");
  let unverified = external_transport(&cli, &[wss, skip]).unwrap();
  assert_eq!(transport_of(&unverified), &TransportPolicy::Unverified);
  assert!(
    database_warning(&unverified)
      .unwrap()
      .contains("verification is disabled")
  );
  let mut cli_keeps_verification = authenticated_cli();
  cli_keeps_verification.db_config.skip_db_tls_verify = Some(false);
  assert_eq!(
    transport_of(&external_transport(&cli_keeps_verification, &[wss, skip]).unwrap()),
    &TransportPolicy::default()
  );

  // Plain ws:// needs no permission (owner decision, 2026-10-23) but always warns.
  let plain = external_transport(
    &cli,
    &[("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:8000")],
  )
  .unwrap();
  assert_eq!(transport_of(&plain), &TransportPolicy::Http);
  let warning = database_warning(&plain).unwrap();
  assert!(warning.contains("ws://") && warning.contains("password"));
  assert!(!warning.contains("secret"));
  assert_eq!(database_warning(&DatabaseOptions::Memory), None);
}

#[test]
fn database_tls_options_reject_ws_conflicts_and_bad_values() {
  let cli = authenticated_cli();
  let ws = ("ROSDDNS_DATABASE_ENDPOINT", "ws://127.0.0.1:8000");
  let wss = ("ROSDDNS_DATABASE_ENDPOINT", "wss://db.example:8000");
  let ca = ("ROSDDNS_DATABASE_CA_CERT", "/etc/ddns/db-ca.pem");
  let skip = ("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", "true");
  assert_message(
    external_transport(&cli, &[ws, ca]),
    &["wss://", "db-ca-cert"],
  );
  assert_message(
    external_transport(&cli, &[ws, skip]),
    &["wss://", "skip-db-tls-verify"],
  );
  assert_message(
    external_transport(&cli, &[wss, ca, skip]),
    &["skip-db-tls-verify", "conflicts", "db-ca-cert"],
  );
  assert_message(
    external_transport(&cli, &[("ROSDDNS_DATABASE_ENDPOINT", "https://db.example")]),
    &["ws:// or wss://"],
  );
  assert_message(
    external_transport(&cli, &[("ROSDDNS_DATABASE_ENDPOINT", "not a url")]),
    &["ws:// or wss://"],
  );
  assert_message(
    external_transport(&cli, &[wss, ("ROSDDNS_DATABASE_CA_CERT", " ")]),
    &["db-ca-cert", "empty"],
  );
  assert!(external_transport(&cli, &[wss, ("ROSDDNS_DATABASE_SKIP_TLS_VERIFY", "maybe")]).is_err());
}

#[test]
fn database_options_select_memory_or_a_typed_external_login() {
  for kind in ["internal", "internal-default"] {
    assert!(matches!(
      database_options(&db_map(&[("type", kind)])).unwrap(),
      DatabaseOptions::Memory
    ));
  }

  let base = [
    ("type", "external"),
    ("endpoint", "ws://127.0.0.1:8000"),
    ("user", "db_user"),
    ("password", "db-password-secret"),
  ];
  let external = |extra: &[(&str, &str)]| {
    let mut map = db_map(&base);
    map.extend(db_map(extra));
    match database_options(&map).unwrap() {
      DatabaseOptions::External(external) => external,
      DatabaseOptions::Memory => panic!("external options selected memory"),
    }
  };

  // Root login: omitted names select the default location.
  let root = external(&[("auth_type", "root")]);
  assert_eq!(root.scope, AuthScope::Root);
  assert_eq!(
    (root.namespace.as_str(), root.database.as_str()),
    (DEFAULT_NAMESPACE, DEFAULT_DATABASE)
  );
  assert_eq!(root.endpoint, "ws://127.0.0.1:8000");
  assert_eq!(root.username, "db_user");
  assert_eq!(root.password.expose_secret(), "db-password-secret");
  assert!(!format!("{root:?}").contains("db-password-secret"));

  // Without an explicit auth_type the scope is inferred from the supplied names.
  let namespace = external(&[("namespace", "home")]);
  assert_eq!(namespace.scope, AuthScope::Namespace);
  assert_eq!(namespace.namespace, "home");
  let database = external(&[("namespace", "home"), ("name", "dns")]);
  assert_eq!(database.scope, AuthScope::Database);
  assert_eq!(
    (database.namespace.as_str(), database.database.as_str()),
    ("home", "dns")
  );

  // A scoped login needs the names it signs in to; the defaults never stand in.
  for extra in [
    &[("auth_type", "namespace")][..],
    &[("auth_type", "database"), ("namespace", "home")][..],
    &[("auth_type", "unsupported")][..],
  ] {
    let mut map = db_map(&base);
    map.extend(db_map(extra));
    assert!(database_options(&map).is_err(), "accepted {extra:?}");
  }
  let mut missing_endpoint = db_map(&base);
  missing_endpoint.remove("endpoint");
  assert!(database_options(&missing_endpoint).is_err());
}

#[test]
fn migration_consent_names_a_version_from_the_cli_or_the_environment() {
  let (config, _) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert_eq!(migration_policy(&config).unwrap(), MigrationPolicy::Refuse);

  let (config, _) = parse_with_env(
    &authenticated_cli(),
    &environment(&[("ROSDDNS_MIGRATE_DB", "2")]),
  )
  .unwrap();
  assert_eq!(
    migration_policy(&config).unwrap(),
    MigrationPolicy::MigrateTo(2)
  );

  // The CLI takes priority over the environment.
  let mut cli = authenticated_cli();
  cli.db_config.migrate_db = Some(3);
  let (config, _) = parse_with_env(&cli, &environment(&[("ROSDDNS_MIGRATE_DB", "2")])).unwrap();
  assert_eq!(
    migration_policy(&config).unwrap(),
    MigrationPolicy::MigrateTo(3)
  );

  // Consent is a version, not a switch.
  for value in ["true", "v2", "", "-1", "2.0"] {
    assert_message(
      parse_with_env(
        &authenticated_cli(),
        &environment(&[("ROSDDNS_MIGRATE_DB", value)]),
      ),
      &["migrate_db", "schema version number"],
    );
  }
}

#[test]
fn migrate_db_on_the_command_line_takes_a_version_number() {
  use clap::Parser;
  let parse = |arguments: &[&str]| {
    CLIConfig::try_parse_from(["rosddns"].iter().chain(arguments))
      .map(|cli| cli.db_config.migrate_db)
  };
  assert_eq!(parse(&["--migrate-db=2"]).unwrap(), Some(2));
  assert_eq!(parse(&[]).unwrap(), None);
  assert!(parse(&["--migrate-db=true"]).is_err());
  assert!(parse(&["--migrate-db"]).is_err());
}

#[test]
fn provider_rate_limits_come_from_the_cli_or_the_environment() {
  use std::num::NonZeroU32;
  use std::time::Duration;
  let limit = |requests, per| RequestLimit {
    requests: NonZeroU32::new(requests).unwrap(),
    per,
  };
  let (config, _) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert_eq!(request_limits(&config).unwrap(), RequestLimits::Declared);

  let (config, _) = parse_with_env(
    &authenticated_cli(),
    &environment(&[("ROSDDNS_PROVIDER_RATE_LIMIT", "1200/5m, 200/1s")]),
  )
  .unwrap();
  assert_eq!(
    request_limits(&config).unwrap(),
    RequestLimits::Custom(vec![
      limit(1200, Duration::from_secs(300)),
      limit(200, Duration::from_secs(1)),
    ])
  );

  // The CLI wins over the environment; every unit is accepted.
  let mut cli = authenticated_cli();
  cli.provider_rate_limit = vec!["600/5m".into(), "10/1500ms".into(), "5000/1h".into()];
  let (config, _) = parse_with_env(
    &cli,
    &environment(&[("ROSDDNS_PROVIDER_RATE_LIMIT", "off")]),
  )
  .unwrap();
  assert_eq!(
    request_limits(&config).unwrap(),
    RequestLimits::Custom(vec![
      limit(600, Duration::from_secs(300)),
      limit(10, Duration::from_millis(1500)),
      limit(5000, Duration::from_secs(3600)),
    ])
  );
  cli.provider_rate_limit = vec!["off".into()];
  let (config, _) = parse_with_env(&cli, &environment(&[])).unwrap();
  assert_eq!(request_limits(&config).unwrap(), RequestLimits::Off);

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
    assert_message(
      parse_with_env(
        &authenticated_cli(),
        &environment(&[("ROSDDNS_PROVIDER_RATE_LIMIT", value)]),
      ),
      &["provider_rate_limit", "requests/duration"],
    );
  }
}

/// A directory for configuration-file tests, removed when dropped.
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

/// An environment with exactly these variables, without the defaults of
/// [`environment`], so that file-only values stay visible.
fn bare_environment<'a>(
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

fn with_file(path: &str) -> CLIConfig {
  let mut cli = cli();
  cli.config = Some(path.into());
  cli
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
  let ca = dir.0.join("router-ca.pem").to_string_lossy().into_owned();

  // File only: every value reaches its configuration key.
  let (config, mappings) = parse_with_env(&with_file(&path), &bare_environment(&[])).unwrap();
  let get = |key: &str| config.get_string(key).unwrap();
  assert_eq!(get("log_level"), "warn");
  assert!(!config.get_bool("strict").unwrap());
  assert!(!config.get_bool("priority_fallback").unwrap());
  assert!(!config.get_bool("annotations_support").unwrap());
  assert_eq!(
    get("routeros_authentication.routeros_endpoint"),
    "https://router.file.example"
  );
  assert_eq!(get("routeros_authentication.routeros_user"), "file-user");
  assert_eq!(
    get("routeros_authentication.routeros_password"),
    "router-file-secret"
  );
  // A relative path in the file is resolved against the file's directory.
  assert_eq!(get("routeros_transport.ca_cert"), ca);
  assert_eq!(get("dns.provider"), "cloudflare");
  assert_eq!(get("provider_rate_limit"), "600/5m,200/1s");
  assert_eq!(
    provider_read_interval(&config).unwrap(),
    Some(std::time::Duration::from_secs(30))
  );
  assert_eq!(
    history_retention(&config).unwrap(),
    std::time::Duration::from_secs(14 * 86_400)
  );
  assert_eq!(
    get("dns.credentials"),
    "global:file@example.com:file-provider-secret"
  );
  assert_eq!(get("migrate_db"), "2");
  assert_eq!(
    migration_policy(&config).unwrap(),
    MigrationPolicy::MigrateTo(2)
  );
  let database =
    parse_db_config(&config.get::<HashMap<String, String>>("database").unwrap()).unwrap();
  assert_eq!(database["type"], "external");
  assert_eq!(database["auth_type"], "database");
  assert_eq!(database["password"], "database-file-secret");
  assert_eq!(
    transport_of(&database_options(&database).unwrap()),
    &TransportPolicy::Verified {
      ca_cert: Some("/etc/ddns/db-ca.pem".into()),
      root_bundle: None,
    }
  );
  // The file holds no declarations.
  assert!(mappings.values().all(HashMap::is_empty));

  // The environment overrides the file, and the command line overrides both.
  let env = [
    ("ROSDDNS_ROUTEROS_USER", "env-user"),
    ("ROSDDNS_LOG_LEVEL", "error"),
    ("ROSDDNS_DATABASE_PASSWORD", "database-env-secret"),
  ];
  let mut cli = with_file(&path);
  cli.log_level = Some(log::LevelFilter::Debug);
  let (config, _) = parse_with_env(&cli, &bare_environment(&env)).unwrap();
  assert_eq!(
    config
      .get_string("routeros_authentication.routeros_user")
      .unwrap(),
    "env-user"
  );
  assert_eq!(config.get_string("log_level").unwrap(), "DEBUG");
  assert_eq!(
    config.get_string("database.password").unwrap(),
    "database-env-secret"
  );
  // Values the environment does not set still come from the file.
  assert_eq!(
    config
      .get_string("routeros_authentication.routeros_endpoint")
      .unwrap(),
    "https://router.file.example"
  );
}

#[test]
fn provider_credentials_from_the_environment_replace_the_file_value_as_a_whole() {
  let dir = FileDir::new();
  let path = dir.write(
    "rosddns.toml",
    r#"
[routeros]
endpoint = "https://router.example"
[provider]
name = "cloudflare"
credentials = "token:a.example:file-token-a,token:b.example:file-token-b"
"#,
  );
  let env = [(
    "ROSDDNS_DNS_PROVIDER_CREDENTIALS",
    "token:c.example:env-token-c",
  )];
  let (config, _) = parse_with_env(&with_file(&path), &bare_environment(&env)).unwrap();
  assert_eq!(
    config.get_string("dns.credentials").unwrap(),
    "token:c.example:env-token-c"
  );
}

#[test]
fn secrets_are_read_from_referenced_files_without_the_trailing_newline() {
  let dir = FileDir::new();
  dir.write("routeros-password", "router-secret-from-file\n");
  dir.write(
    "cloudflare",
    "global:secret@example.com:provider-secret-from-file\r\n",
  );
  let db_secret = dir.write("database-password", "database-secret-from-file");
  let path = dir.write(
    "rosddns.toml",
    &format!(
      r#"
[routeros]
endpoint = "https://router.example"
password_file = "routeros-password"
[provider]
name = "cloudflare"
credentials_file = "cloudflare"
[database]
endpoint = "ws://127.0.0.1:8000"
user = "root"
password_file = "{db_secret}"
"#
    ),
  );
  let (config, _) = parse_with_env(&with_file(&path), &bare_environment(&[])).unwrap();
  assert_eq!(
    config
      .get_string("routeros_authentication.routeros_password")
      .unwrap(),
    "router-secret-from-file"
  );
  assert_eq!(
    config.get_string("dns.credentials").unwrap(),
    "global:secret@example.com:provider-secret-from-file"
  );
  assert_eq!(
    config.get_string("database.password").unwrap(),
    "database-secret-from-file"
  );
}

#[test]
fn the_command_line_names_the_file_before_the_environment_and_nothing_is_read_without_one() {
  let dir = FileDir::new();
  let from_cli = dir.write(
    "cli.toml",
    "[routeros]\nendpoint = \"https://cli-file.example\"\n[provider]\nname = \"cloudflare\"\ncredentials = \"global:a@example.com:k\"\n",
  );
  let from_env = dir.write("env.toml", "this is not TOML");
  let env = [("ROSDDNS_CONFIG", from_env.as_str())];
  let (config, _) = parse_with_env(&with_file(&from_cli), &bare_environment(&env)).unwrap();
  assert_eq!(
    config
      .get_string("routeros_authentication.routeros_endpoint")
      .unwrap(),
    "https://cli-file.example"
  );
  // The environment variable alone selects its file.
  assert_message(
    parse_with_env(&cli(), &bare_environment(&env)),
    &["configuration file", "env.toml"],
  );
  assert_eq!(file::path(None, &bare_environment(&[])).unwrap(), None);
}

#[test]
fn configuration_file_problems_are_startup_errors_that_never_show_secrets() {
  let dir = FileDir::new();
  let missing = dir.0.join("missing.toml").to_string_lossy().into_owned();
  assert_message(
    parse_with_env(&with_file(&missing), &bare_environment(&[])),
    &["cannot read the configuration file", "missing.toml"],
  );
  assert_message(
    parse_with_env(&with_file(" "), &bare_environment(&[])),
    &["--config", "must not be empty"],
  );
  let cases = [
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
  ];
  for (index, (text, subjects)) in cases.into_iter().enumerate() {
    let path = dir.write(&format!("case-{index}.toml"), text);
    let result = parse_with_env(&with_file(&path), &bare_environment(&[]));
    if let Err(ConfigError::Message(message)) = &result {
      for secret in ["typo-secret", "inline-secret", "unterminated-secret"] {
        assert!(!message.contains(secret), "{message}");
      }
    }
    assert_message(result, subjects);
  }
}

#[test]
fn the_provider_read_interval_comes_from_the_cli_the_environment_or_the_provider() {
  use std::time::Duration;
  // Missing: the provider's own interval applies.
  let (config, _) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert_eq!(provider_read_interval(&config).unwrap(), None);

  let (config, _) = parse_with_env(
    &authenticated_cli(),
    &environment(&[("ROSDDNS_PROVIDER_READ_INTERVAL", "1m")]),
  )
  .unwrap();
  assert_eq!(
    provider_read_interval(&config).unwrap(),
    Some(Duration::from_secs(60))
  );

  // The CLI wins over the environment.
  let mut cli = authenticated_cli();
  cli.provider_read_interval = Some("20s".into());
  let (config, _) = parse_with_env(
    &cli,
    &environment(&[("ROSDDNS_PROVIDER_READ_INTERVAL", "1m")]),
  )
  .unwrap();
  assert_eq!(
    provider_read_interval(&config).unwrap(),
    Some(Duration::from_secs(20))
  );

  for value in ["0s", "20", "20x", "fast", ""] {
    let (config, _) = parse_with_env(
      &authenticated_cli(),
      &environment(&[("ROSDDNS_PROVIDER_READ_INTERVAL", value)]),
    )
    .unwrap();
    let error = provider_read_interval(&config).unwrap_err().to_string();
    assert!(
      error.contains("--provider-read-interval / ROSDDNS_PROVIDER_READ_INTERVAL"),
      "{error}"
    );
  }
}

#[test]
fn the_write_check_runs_unless_skipped() {
  let (config, _) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert!(cycle_options(&config).unwrap().write_check);
  let (config, _) = parse_with_env(
    &authenticated_cli(),
    &environment(&[("ROSDDNS_SKIP_WRITE_CHECK", "true")]),
  )
  .unwrap();
  assert!(!cycle_options(&config).unwrap().write_check);
  // The CLI wins over the environment.
  let mut cli = authenticated_cli();
  cli.skip_write_check = Some(false);
  let (config, _) =
    parse_with_env(&cli, &environment(&[("ROSDDNS_SKIP_WRITE_CHECK", "true")])).unwrap();
  assert!(cycle_options(&config).unwrap().write_check);
}

#[test]
fn the_history_retention_defaults_to_30_days_and_takes_minutes_hours_or_days() {
  use std::time::Duration;
  let (config, _) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert_eq!(
    history_retention(&config).unwrap(),
    Duration::from_secs(30 * 86_400)
  );
  let (config, _) = parse_with_env(
    &authenticated_cli(),
    &environment(&[("ROSDDNS_HISTORY_RETENTION", "12h")]),
  )
  .unwrap();
  assert_eq!(
    history_retention(&config).unwrap(),
    Duration::from_secs(12 * 3600)
  );
  // The CLI wins over the environment.
  let mut cli = authenticated_cli();
  cli.history_retention = Some("90m".into());
  let (config, _) =
    parse_with_env(&cli, &environment(&[("ROSDDNS_HISTORY_RETENTION", "7d")])).unwrap();
  assert_eq!(
    history_retention(&config).unwrap(),
    Duration::from_secs(90 * 60)
  );
  for value in ["0d", "30", "30s", "500ms", "2w", "-1d", "d", ""] {
    let (config, _) = parse_with_env(
      &authenticated_cli(),
      &environment(&[("ROSDDNS_HISTORY_RETENTION", value)]),
    )
    .unwrap();
    let error = history_retention(&config).unwrap_err().to_string();
    assert!(
      error.contains("--history-retention / ROSDDNS_HISTORY_RETENTION"),
      "{value:?}: {error}"
    );
  }
}

#[test]
fn environment_variables_without_the_rosddns_prefix_have_no_effect() {
  let old_names = environment(&[
    ("LOOP", "false"),
    ("PROVIDER_READ_INTERVAL", "1m"),
    ("ROUTEROS_PASSWORD", "old-name-secret"),
    ("DNS_PROVIDER_CREDENTIALS", "global:old@example.com:old-key"),
  ]);
  let (config, _) = parse_with_env(&authenticated_cli(), &old_names).unwrap();
  assert!(config.get_bool("loop").unwrap(), "the default stays");
  assert_eq!(provider_read_interval(&config).unwrap(), None);
  assert_ne!(
    config
      .get_string("routeros_authentication.routeros_password")
      .unwrap_or_default(),
    "old-name-secret"
  );
  assert!(
    !config
      .get_string("dns.credentials")
      .unwrap_or_default()
      .contains("old-key")
  );

  // The same values under the new names apply.
  let new_names = environment(&[
    ("ROSDDNS_LOOP", "false"),
    ("ROSDDNS_PROVIDER_READ_INTERVAL", "1m"),
    ("ROSDDNS_ROUTEROS_PASSWORD", "new-name-secret"),
  ]);
  let (config, _) = parse_with_env(&authenticated_cli(), &new_names).unwrap();
  assert!(!config.get_bool("loop").unwrap());
  assert_eq!(
    provider_read_interval(&config).unwrap(),
    Some(std::time::Duration::from_secs(60))
  );
  assert_eq!(
    config
      .get_string("routeros_authentication.routeros_password")
      .unwrap(),
    "new-name-secret"
  );
}

#[test]
fn version_shows_the_program_and_the_database_schema_version() {
  use clap::Parser;

  let Err(error) = CLIConfig::try_parse_from(["ddns", "--version"]) else {
    panic!("clap did not print the version");
  };
  assert_eq!(error.kind(), clap::error::ErrorKind::DisplayVersion);
  let expected = format!(
    "{} (database schema {})",
    env!("CARGO_PKG_VERSION"),
    routeros_ddns::db::SCHEMA_VERSION
  );
  assert!(error.to_string().contains(&expected), "{error}");
}
