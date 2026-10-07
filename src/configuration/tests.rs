use super::*;
use crate::db::{DBConfig, DBLocation};
use crate::ddns::state::Declaration;
use crate::dns::providers::ProviderCliAuth;
use crate::routeros::RouterOSCliConfig;
use std::env::VarError;

fn cli() -> CLIConfig {
  CLIConfig {
    ros_config: RouterOSCliConfig {
      routeros_endpoint: None,
      routeros_user: None,
      routeros_password: None,
      ignore_annotations: None,
    },
    provider: None,
    dns_endpoint: None,
    provider_auth: None,
    log_level: None,
    interface_mapping: Vec::new(),
    strict: None,
    priority_fallback: None,
    force_credentials: false,
    db_config: DBConfig {
      db_type: None,
      db_user: None,
      db_auth_type: None,
      db_endpoint: None,
      db_password: None,
      database: None,
      db_namespace: None,
    },
    r#loop: None,
    command: None,
  }
}

fn authenticated_cli() -> CLIConfig {
  let mut cli = cli();
  cli.provider = Some("cloudflare".into());
  cli.provider_auth = Some(ProviderCliAuth {
    global_api_key_credentials: Some("operator@example.com:cli-key".into()),
    api_token_credentials: Vec::new(),
  });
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
fn omitted_cli_values_preserve_environment_and_explicit_values_override_it() {
  let values = [
    ("DNS_PROVIDER", "cloudflare"),
    (
      "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
      "operator@example.com:env-key",
    ),
    ("DNS_ENDPOINT", "https://env.example.com/api"),
    ("ROUTEROS_ENDPOINT", "https://router.example.com/rest"),
    ("ROUTEROS_USER", "environment-user"),
    ("ROUTEROS_PASSWORD", "environment-password"),
    ("LOG_LEVEL", "DEBUG"),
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
  cli.ros_config.routeros_password = Some(String::new());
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
    ""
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
      ("LOOP", spelling),
      ("STRICT", spelling),
      ("PRIORITY_FALLBACK", spelling),
      ("IGNORE_ANNOTATIONS", spelling),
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
    cli.force_credentials = true;
    let (overridden, _) = parse_with_env(&cli, &environment(&values)).unwrap();
    for key in ["loop", "strict", "priority_fallback"] {
      assert_eq!(overridden.get_bool(key).unwrap(), !value, "{key}");
    }
    assert_eq!(overridden.get_bool("annotations_support").unwrap(), value);
    assert!(overridden.get_bool("force_credentials").unwrap());
  }
}

#[test]
fn preview_runs_once_unless_looping_is_explicitly_requested() {
  let mut cli = authenticated_cli();
  cli.command = Some(super::cli::Cmd::Preview);
  let (config, _) = parse_with_env(&cli, &environment(&[])).unwrap();
  assert!(!config.get_bool("loop").unwrap());

  let (config, _) = parse_with_env(&cli, &environment(&[("LOOP", "true")])).unwrap();
  assert!(config.get_bool("loop").unwrap());

  cli.r#loop = Some(false);
  let (config, _) = parse_with_env(&cli, &environment(&[("LOOP", "true")])).unwrap();
  assert!(!config.get_bool("loop").unwrap());

  cli.r#loop = Some(true);
  let (config, _) = parse_with_env(&cli, &environment(&[("LOOP", "false")])).unwrap();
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
      "INTERFACE_MAPPING",
      "wan:home.example.com<ttl=900;proxied=true;comment=environment;NoDelete>,env.example.com",
    )]),
  )
  .unwrap();
  let declarations = |source| {
    let mut records: Vec<_> = mappings[&source]
      .values()
      .flatten()
      .map(Declaration::from_subdomain)
      .collect();
    records.sort_by(|a, b| a.key().name().cmp(b.key().name()));
    records
  };
  let from_cli = declarations(Source::CLI);
  let from_env = declarations(Source::Env);
  assert_eq!(
    from_cli.iter().map(|d| d.key().name()).collect::<Vec<_>>(),
    ["cli.example.com", "home.example.com"]
  );
  assert_eq!(
    from_env.iter().map(|d| d.key().name()).collect::<Vec<_>>(),
    ["env.example.com", "home.example.com"]
  );
  for (records, source) in [(&from_cli, Source::CLI), (&from_env, Source::Env)] {
    assert!(
      records
        .iter()
        .all(|d| d.source() == source && d.interface() == "wan")
    );
    assert_eq!(
      (
        records[0].ttl(),
        records[0].proxied(),
        records[0].comment(),
        records[0].no_delete()
      ),
      (None, None, None, None)
    );
  }
  assert_eq!(
    (
      from_cli[1].ttl(),
      from_cli[1].proxied(),
      from_cli[1].comment(),
      from_cli[1].no_delete()
    ),
    (Some(60), Some(false), Some("cli"), Some(false))
  );
  assert_eq!(
    (
      from_env[1].ttl(),
      from_env[1].proxied(),
      from_env[1].comment(),
      from_env[1].no_delete()
    ),
    (Some(900), Some(true), Some("environment"), Some(true))
  );
  assert!(!mappings.contains_key(&Source::Annotation));
  let (_, empty) = parse_with_env(&authenticated_cli(), &environment(&[])).unwrap();
  assert!(empty[&Source::CLI].is_empty());
  assert!(empty[&Source::Env].is_empty());
}

#[test]
fn global_credentials_use_cli_override_or_environment_when_omitted() {
  let values = [(
    "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
    "environment@example.com:env-key",
  )];
  let mut cli = authenticated_cli();
  let (config, _) = parse_with_env(&cli, &environment(&values)).unwrap();
  assert_eq!(
    config.get_string("dns.auth.type").unwrap(),
    "global_api_key"
  );
  assert_eq!(
    config
      .get::<HashMap<String, String>>("dns.auth.zones")
      .unwrap(),
    HashMap::from([("global".into(), "operator@example.com:cli-key".into())])
  );
  cli.provider_auth = None;
  let (config, _) = parse_with_env(&cli, &environment(&values)).unwrap();
  assert_eq!(
    config
      .get::<HashMap<String, String>>("dns.auth.zones")
      .unwrap(),
    HashMap::from([("global".into(), "environment@example.com:env-key".into())])
  );
}

#[test]
fn token_credentials_merge_normalized_zones_with_cli_priority() {
  let mut cli = authenticated_cli();
  cli.provider_auth = Some(ProviderCliAuth {
    global_api_key_credentials: None,
    api_token_credentials: vec![
      "EXAMPLE.COM.:cli-token".into(),
      "cli.example.net:other-cli-token".into(),
    ],
  });
  let (config, _) = parse_with_env(
    &cli,
    &environment(&[(
      "DNS_PROVIDER_API_TOKEN_MAPPING",
      "example.com:env-token,env.example.net:retained-token",
    )]),
  )
  .unwrap();
  assert_eq!(config.get_string("dns.auth.type").unwrap(), "api_token");
  assert_eq!(
    config
      .get::<HashMap<String, String>>("dns.auth.zones")
      .unwrap(),
    HashMap::from([
      ("example.com".into(), "cli-token".into()),
      ("cli.example.net".into(), "other-cli-token".into()),
      ("env.example.net".into(), "retained-token".into()),
    ])
  );
}

#[test]
fn authentication_modes_conflict_within_and_across_sources() {
  for (cli_global, cli_token, env_global, env_token) in [
    (true, true, false, false),
    (false, false, true, true),
    (true, false, false, true),
    (false, true, true, false),
  ] {
    let mut cli = authenticated_cli();
    cli.provider_auth = Some(ProviderCliAuth {
      global_api_key_credentials: cli_global.then(|| "operator@example.com:private-global".into()),
      api_token_credentials: if cli_token {
        vec!["example.com:private-token".into()]
      } else {
        Vec::new()
      },
    });
    let mut values = Vec::new();
    if env_global {
      values.push((
        "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
        "operator@example.com:private-global",
      ));
    }
    if env_token {
      values.push((
        "DNS_PROVIDER_API_TOKEN_MAPPING",
        "example.com:private-token",
      ));
    }
    assert_message(
      parse_with_env(&cli, &environment(&values)),
      &["global", "token"],
    );
  }
}

#[test]
fn duplicate_token_zones_within_either_source_are_rejected() {
  for environment_source in [false, true] {
    let mut cli = authenticated_cli();
    cli.provider_auth = Some(ProviderCliAuth {
      global_api_key_credentials: None,
      api_token_credentials: if environment_source {
        Vec::new()
      } else {
        vec![
          "example.com:first-token".into(),
          "EXAMPLE.COM.:second-token".into(),
        ]
      },
    });
    let values = if environment_source {
      vec![(
        "DNS_PROVIDER_API_TOKEN_MAPPING",
        "example.com:first-token,EXAMPLE.COM.:second-token",
      )]
    } else {
      Vec::new()
    };
    assert_message(
      parse_with_env(&cli, &environment(&values)),
      &["example.com"],
    );
  }
}

#[test]
fn missing_and_malformed_authentication_return_safe_errors() {
  let mut cli = authenticated_cli();
  cli.provider_auth = None;
  assert_message(
    parse_with_env(&cli, &environment(&[])),
    &["cloudflare", "auth"],
  );
  for (key, value) in [
    (
      "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
      "invalid-email:secret-never-print",
    ),
    (
      "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
      "operator@example.com:",
    ),
    (
      "DNS_PROVIDER_API_TOKEN_MAPPING",
      "example.com:secret-never-print:extra",
    ),
    (
      "DNS_PROVIDER_API_TOKEN_MAPPING",
      "bad zone:secret-never-print",
    ),
    ("DNS_PROVIDER_API_TOKEN_MAPPING", ""),
  ] {
    let error = parse_with_env(&cli, &environment(&[(key, value)]))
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
fn invalid_mappings_fail_in_the_declaring_source() {
  for mapping in [
    "wan:home.example.com<unsupported=false>",
    "wan:home.example.com<ttl=invalid>",
    "wan:home.example.com<proxied=maybe>",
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
      parse_with_env(&cli, &environment(&[("INTERFACE_MAPPING", mapping)])),
      &["interface_mapping", "home.example.com"],
    );
  }
}

#[test]
fn unsupported_provider_and_malformed_environment_booleans_fail() {
  let mut cli = authenticated_cli();
  cli.provider = Some("unsupported-provider".into());
  assert_message(
    parse_with_env(&cli, &environment(&[("DNS_PROVIDER", "cloudflare")])),
    &["unsupported-provider"],
  );
  for key in ["LOOP", "STRICT", "PRIORITY_FALLBACK", "IGNORE_ANNOTATIONS"] {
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
    "INTERFACE_MAPPING",
    "LOOP",
    "STRICT",
    "PRIORITY_FALLBACK",
    "IGNORE_ANNOTATIONS",
    "DNS_PROVIDER_GLOBAL_API_KEY_MAPPING",
    "DNS_PROVIDER_API_TOKEN_MAPPING",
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
    assert_message(
      result,
      if key.starts_with("DNS_PROVIDER") {
        &["credentials", "utf-8"]
      } else {
        &["unicode"]
      },
    );
  }
}

#[test]
fn external_database_scope_is_inferred_after_cli_environment_merging() {
  let values = [
    ("DATABASE_ENDPOINT", "ws://127.0.0.1:1"),
    ("DATABASE_USER", "environment-user"),
    ("DATABASE_PASSWORD", "environment-password"),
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

#[test]
fn database_scope_alone_never_silently_selects_memory() {
  let mut cli = authenticated_cli();
  assert_eq!(database(&cli, &[]).unwrap()["type"], "internal");
  cli.db_config.db_auth_type = Some("namespace".into());
  assert!(matches!(database(&cli, &[]), Err(ConfigError::NotFound(_))));
  cli.db_config.db_auth_type = None;
  assert!(matches!(
    database(&cli, &[("DATABASE_AUTH_TYPE", "database")]),
    Err(ConfigError::NotFound(_))
  ));
  cli.db_config.db_type = Some(DBLocation::Internal);
  cli.db_config.db_auth_type = Some("root".into());
  assert_message(database(&cli, &[]), &["internal", "external"]);
}

#[test]
fn explicit_memory_rejects_each_external_hint_from_either_source() {
  for (key, value) in [
    ("DATABASE_ENDPOINT", "ws://127.0.0.1:1"),
    ("DATABASE_USER", "user"),
    ("DATABASE_PASSWORD", "password"),
    ("DATABASE_NAME", "records"),
    ("DATABASE_NAMESPACE", "ddns"),
    ("DATABASE_AUTH_TYPE", "root"),
  ] {
    let mut cli = authenticated_cli();
    cli.db_config.db_type = Some(DBLocation::Internal);
    assert_message(database(&cli, &[(key, value)]), &["internal", "external"]);
    cli.db_config.db_type = None;
    match key {
      "DATABASE_ENDPOINT" => cli.db_config.db_endpoint = Some(value.into()),
      "DATABASE_USER" => cli.db_config.db_user = Some(value.into()),
      "DATABASE_PASSWORD" => cli.db_config.db_password = Some(value.into()),
      "DATABASE_NAME" => cli.db_config.database = Some(value.into()),
      "DATABASE_NAMESPACE" => cli.db_config.db_namespace = Some(value.into()),
      "DATABASE_AUTH_TYPE" => cli.db_config.db_auth_type = Some(value.into()),
      _ => unreachable!(),
    }
    assert_message(
      database(&cli, &[("DATABASE_TYPE", "internal")]),
      &["internal", "external"],
    );
  }
}

#[test]
fn invalid_database_modes_credentials_and_requested_scopes_fail() {
  let mut cli = authenticated_cli();
  assert_message(
    database(&cli, &[("DATABASE_TYPE", "unsupported")]),
    &["unsupported", "database_type"],
  );
  cli.db_config.db_type = Some(DBLocation::External);
  assert_message(database(&cli, &[]), &["external", "auth"]);
  for values in [
    vec![("DATABASE_USER", "user")],
    vec![("DATABASE_PASSWORD", "password")],
  ] {
    assert!(matches!(
      database(&cli, &values),
      Err(ConfigError::NotFound(_))
    ));
  }
  let values = [("DATABASE_USER", "user"), ("DATABASE_PASSWORD", "password")];
  for scope in ["namespace", "database", "unsupported"] {
    cli.db_config.db_auth_type = Some(scope.into());
    assert_message(database(&cli, &values), &[scope, "auth"]);
  }
}
