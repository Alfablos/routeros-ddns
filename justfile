# RouterOS DDNS: development recipes and end-to-end checks.
#
# The development and documentation recipes need no configuration. They use cargo and
# Docker; only the recipes of the group `nix`, with the suffix `-nix`, need Nix.
#
# The end-to-end recipes (group `e2e`) run rosddns against your own RouterOS and
# Cloudflare zone; docs/contributing/development.adoc explains each case. They read these
# variables from the environment, never from this file, so that secrets stay out
# of the repository. Put them in an untracked `.envrc.local`, which `.envrc`
# loads. A recipe stops and names a variable it needs that is not set.
#
# Router and provider (rosddns reads these names itself):
#   export ROSDDNS_ROUTEROS_ENDPOINT=https://192.168.88.1   # RouterOS REST endpoint
#   export ROSDDNS_ROUTEROS_USER=rosddns                     # RouterOS user; admin when unset
#   export ROSDDNS_ROUTEROS_PASSWORD=...                     # secret
#   export ROSDDNS_DNS_PROVIDER_CREDENTIALS=token:antoniogalanti.com:...   # secret
#
# Test setup (only the recipes read these):
#   export E2E_INTERFACE=pppoe-out3                     # spare interface with one IPv4 address
#   export E2E_DOMAIN=rosddnstest.antoniogalanti.com    # parent name of every test record
#   export E2E_READONLY_CREDENTIALS=token:antoniogalanti.com:...   # secret; a token with only Zone.DNS:Read (J2)
#   export E2E_ROUTER_CA=/path/to/router-ca.pem      # the CA that signed the router certificate (M1)
#
# Recipes write non-secret values into commands with `env('NAME')`. They never
# write a secret into a command, where `ps` could show it: they only check that
# it is set, with `require`.

export RUST_BACKTRACE := "1"

run := "cargo run --quiet --package rosddns --bin rosddns --"

default:
  @ just --list

# Fail with the names of the variables a recipe needs and that are empty or unset.
[private]
require +names:
  #!/usr/bin/env bash
  set -euo pipefail
  missing=()
  for name in {{ names }}; do
    [ -n "${!name:-}" ] || missing+=("$name")
  done
  if [ ${#missing[@]} -gt 0 ]; then
    echo "error: this recipe needs these variables, set in the environment: ${missing[*]}" >&2
    exit 1
  fi

# Build the executable.
[group('dev')]
build:
  cargo build

# Run every automated test.
[group('dev')]
test:
  cargo nextest run --workspace

# Run clippy with warnings as errors, with and without the live Cloudflare tests.
[group('dev')]
lint:
  cargo clippy --workspace --all-targets -- -D warnings
  cargo clippy --workspace --all-targets --features rosddns/live-cloudflare -- -D warnings

# Run every check a change must pass before it is done.
[group('dev')]
check: check-env-names
  cargo fmt --all --check
  {{ just_executable() }} --justfile {{ justfile() }} e2e-guide-check
  {{ just_executable() }} --justfile {{ justfile() }} lint
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
  RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --document-private-items --features routeros_ddns/conformance
  # `otlp` and `surrealdb` on `rosddns` still need a provider feature: the build
  # with `cloudflare` alone covers their absence, and `default` covers both.
  cargo hack check --each-feature --exclude-no-default-features --exclude-features otlp,surrealdb --workspace
  cargo clippy --package rosddns --all-targets --no-default-features --features cloudflare -- -D warnings
  cargo nextest run --package rosddns --bin rosddns --no-default-features --features cloudflare telemetry
  cargo nextest run --workspace
  asciidoctor --failure-level WARN README.adoc docs/*.adoc docs/contributing/*.adoc

# Build the Nix package, which also runs the tests in the release profile. Needs Nix.
[group('nix')]
check-nix:
  nix build --no-link ".#default"

# Report the security advisories of the locked dependencies (RustSec database, fetched online).
[group('dependencies')]
audit:
  cargo audit

# Check advisories, licenses, banned crates and sources with the rules in deny.toml.
[group('dependencies')]
deny:
  cargo deny check
  cargo deny --exclude-dev --config deny-sdk.toml check bans

# Measure test coverage into $CARGO_TARGET_DIR/coverage/ (HTML and JSON), with the Cloudflare client included.
[group('dependencies')]
coverage:
  #!/usr/bin/env bash
  set -euo pipefail
  target_dir="${CARGO_TARGET_DIR:-target}"
  cargo tarpaulin --workspace --engine llvm --skip-clean --target-dir "$target_dir/tarpaulin" \
    --features "routeros_ddns_providers/cloudflare routeros_ddns/conformance" \
    --exclude-files "$target_dir/*" --out Html --out Json --output-dir "$target_dir/coverage"

# Fail when rosddns reads an environment variable without the ROSDDNS_ prefix.
[group('dev')]
check-env-names:
  #!/usr/bin/env bash
  set -euo pipefail
  # Every variable name is an all-caps string literal with an underscore. The
  # configuration tests (tests.rs) use old names on purpose, to prove they are ignored.
  # SSL_CERT_FILE keeps its standard name, the one OpenSSL and other tools read.
  # OTEL_* are the standard variables of OpenTelemetry (docs/observability.adoc).
  # CARGO_* names are read at compile time with env!(), from Cargo, never from
  # the operator's environment.
  wrong="$(grep -rhoE --include='*.rs' --exclude='tests.rs' '"[A-Z][A-Z0-9]*_[A-Z0-9_]+"' crates/rosddns/src \
    | sort -u | grep -v -e '^"ROSDDNS_' -e '^"SSL_CERT_FILE"$' -e '^"CARGO_' -e '^"OTEL_' || true)"
  if [ -n "$wrong" ]; then
    echo "error: environment variable names without the ROSDDNS_ prefix in crates/rosddns/src:" >&2
    echo "$wrong" >&2
    exit 1
  fi

# Fail when the end-to-end guide names a just recipe or an automated test that does not exist.
[group('dev')]
e2e-guide-check:
  #!/usr/bin/env bash
  set -euo pipefail
  guide=docs/contributing/development.adoc
  # Only the text between the markers is checked: the end-to-end guide.
  section="$(sed -n '/^\/\/ e2e-guide-check: begin$/,/^\/\/ e2e-guide-check: end$/p' "$guide")"
  if [ -z "$section" ]; then
    echo "error: $guide has no '// e2e-guide-check: begin' and '// e2e-guide-check: end' markers" >&2
    exit 1
  fi
  recipes="$({{ just_executable() }} --justfile {{ justfile() }} --summary | tr ' ' '\n')"
  # Tests are named as `cargo nextest list` prints them: `<binary id> <test name>`.
  tests="$(cargo nextest list --workspace --all-features --message-format oneline)"
  missing=()
  while read -r recipe; do
    grep -qxF "$recipe" <<< "$recipes" || missing+=("recipe: just $recipe")
  done < <(grep -oE '`just [a-z0-9][a-z0-9-]*' <<< "$section" | sed 's/^`just //' | sort -u)
  while read -r test; do
    grep -qxF "$test" <<< "$tests" || missing+=("test: $test")
  done < <(grep -oE '`[a-z_]+(::[a-z_/]+)? [a-z0-9_:]+`' <<< "$section" | grep -v '^`just ' | tr -d '`' | sort -u)
  if [ ${#missing[@]} -gt 0 ]; then
    echo "error: $guide names what does not exist:" >&2
    printf '  %s\n' "${missing[@]}" >&2
    exit 1
  fi
  echo "$guide: every recipe and test it names exists"

# A1: dump the configuration given only by your ROSDDNS_* variables; secrets are redacted.
[group('e2e')]
e2e-a1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  # The declaration also comes from the environment: no command-line option at all.
  export ROSDDNS_INTERFACE_MAPPING="e2e:a1.{{ env('E2E_DOMAIN') }}<ttl=300;comment=>"
  out="$(rosddns dump-config)"
  echo "$out"
  expect_contains "no declaration from the command line" "$out" '"cli": [],'
  expect_contains "the declaration is listed as written" "$out" "\"e2e:a1.{{ env('E2E_DOMAIN') }}<ttl=300;comment=>\""
  expect_contains "the router password is redacted" "$out" '"routeros_password": "[REDACTED]"'
  expect_contains "the provider credentials are redacted" "$out" '"credentials": "[REDACTED]"'
  expect_secret_absent "the router password does not appear" "$out" "${ROSDDNS_ROUTEROS_PASSWORD:-}"
  for secret in $(tr ',' '\n' <<< "$ROSDDNS_DNS_PROVIDER_CREDENTIALS" | sed 's/.*://'); do
    expect_secret_absent "a provider secret does not appear" "$out" "$secret"
  done

# A2: the same options in the environment and on the command line; the command line wins.
[group('e2e')]
e2e-a2:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  clean_env
  export ROSDDNS_DNS_PROVIDER=cloudflare ROSDDNS_DNS_PROVIDER_CREDENTIALS=token:example.com:unused
  export ROSDDNS_ROUTEROS_ENDPOINT=https://router-from-env.example
  export ROSDDNS_LOG_LEVEL=warn ROSDDNS_PROVIDER_READ_INTERVAL=5m ROSDDNS_STRICT=true
  out="$(rosddns --routeros-endpoint https://router-from-cli.example --log-level debug \
    --provider-read-interval 30s --strict false dump-config)"
  echo "$out"
  expect_contains "routeros endpoint from the CLI" "$out" '"routeros_endpoint": "https://router-from-cli.example/"'
  expect_contains "log level from the CLI" "$out" '"log_level": "DEBUG"'
  expect_contains "provider read interval from the CLI" "$out" '"provider_read_interval": "30s"'
  expect_contains "explicit --strict false over ROSDDNS_STRICT=true" "$out" '"strict": false'

# A3: a configuration file under the environment and the command line: CLI > environment > file.
[group('e2e')]
e2e-a3:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  clean_env
  dir="$(mktemp -d)"
  trap 'rm -rf "$dir"' EXIT
  cat > "$dir/rosddns.toml" <<'TOML'
  log_level = "warn"
  history_retention = "7d"

  [routeros]
  endpoint = "https://router-from-file.example"

  [provider]
  name = "cloudflare"
  credentials = "token:example.com:unused"
  read_interval = "2m"
  TOML
  export ROSDDNS_CONFIG="$dir/rosddns.toml" ROSDDNS_LOG_LEVEL=info ROSDDNS_PROVIDER_READ_INTERVAL=1m
  out="$(rosddns --provider-read-interval 30s dump-config)"
  echo "$out"
  expect_contains "history retention from the file" "$out" '"history_retention": "7d"'
  expect_contains "router endpoint from the file" "$out" '"routeros_endpoint": "https://router-from-file.example/"'
  expect_contains "log level from the environment over the file" "$out" '"log_level": "info"'
  expect_contains "read interval from the CLI over the environment and the file" "$out" '"provider_read_interval": "30s"'

# A4: an explicit --ignore-annotations=false on the command line wins over ROSDDNS_IGNORE_ANNOTATIONS=true.
[group('e2e')]
e2e-a4:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  clean_env
  export ROSDDNS_DNS_PROVIDER=cloudflare ROSDDNS_DNS_PROVIDER_CREDENTIALS=token:example.com:unused
  export ROSDDNS_ROUTEROS_ENDPOINT=https://router.example ROSDDNS_IGNORE_ANNOTATIONS=true
  out="$(rosddns dump-config)"
  expect_contains "the environment alone turns annotations off" "$out" '"annotations_support": false'
  out="$(rosddns --ignore-annotations=false dump-config)"
  echo "$out"
  expect_contains "the explicit CLI false turns them back on" "$out" '"annotations_support": true'

# A6: a missing database password stops the start; without its password your router refuses the login.
[group('e2e')]
e2e-a6: (require "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_ROUTEROS_PASSWORD")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  # Keep how to reach your router, but not its password.
  router=()
  for name in ROSDDNS_ROUTEROS_ENDPOINT ROSDDNS_ROUTEROS_USER ROSDDNS_ROUTEROS_CA_CERT \
    ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY ROSDDNS_ROUTEROS_ALLOW_HTTP; do
    [ -n "${!name:-}" ] && router+=("$name=${!name}")
  done
  clean_env
  # The provider is a closed local port: Cloudflare is never contacted.
  export ROSDDNS_DNS_PROVIDER=cloudflare ROSDDNS_DNS_PROVIDER_CREDENTIALS=token:example.com:unused
  export ROSDDNS_DNS_ENDPOINT=https://127.0.0.1:2/ ROSDDNS_ROUTEROS_ENDPOINT=https://127.0.0.1:3
  status=0
  out="$(rosddns --db-type external --db-endpoint ws://127.0.0.1:1 --db-auth-type root --db-user root \
    -m e2e:a6.example.com preview 2>&1)" || status=$?
  echo "$out"
  expect_failure "no ROSDDNS_DATABASE_PASSWORD with an external database" "$status"
  expect_contains "the error names the missing password" "$out" "external database needs a password: ROSDDNS_DATABASE_PASSWORD"
  # A missing RouterOS password is an empty password, not a configuration error:
  # the run starts, and your router refuses the login of a user that has one.
  export "${router[@]}"
  out="$(rosddns -m e2e:a6.example.com preview 2>&1)"
  echo "$out"
  expect_contains "no ROSDDNS_ROUTEROS_PASSWORD: the run starts and your router refuses the login" "$out" "401 Unauthorized"

# B1: domains after the first share its interface; settings belong to one record only.
[group('e2e')]
e2e-b1:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  out="$(rosddns -m 'wan:a.example.com,b.example.com<ttl=300>' dump-config)"
  expect_contains "a.example.com uses wan and has no settings" "$out" '"wan:a.example.com",'
  expect_contains "b.example.com uses wan and has ttl=300" "$out" '"wan:b.example.com<ttl=300>"'

# B2: names are compared after trimming, lowercasing and removing the trailing dot.
[group('e2e')]
e2e-b2:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  expect_refused "HOME.example.com. and home.example.com are the same record" \
    'wan:HOME.example.com.,home.example.com' 'Duplicate record `home.example.com` in CLI'

# B3: every input the operator guide lists as rejected stops the start with its reason.
[group('e2e')]
e2e-b3:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  expect_refused "no interface" 'home.example.com' 'Missing interface'
  expect_refused "empty record after the comma" 'wan:home.example.com,' 'Malformed domain specification'
  expect_refused "duplicate after normalization" 'wan:HOME.example.com.,home.example.com' 'Duplicate record'
  expect_refused "repeated field" 'wan:home.example.com<ttl=300;ttl=600>' 'Repeated field `ttl`'
  expect_refused "boolean other than true or false" 'wan:home.example.com<proxied=no>' 'expected true or false, got "no"'
  expect_refused "negative TTL" 'wan:home.example.com<ttl=-1>' 'Offending value: `-1`'
  expect_refused "unknown setting" 'wan:home.example.com<nodelete=true>' 'Field nodelete is unsupported by provider cloudflare'
  expect_refused "proxied cannot be cleared" 'wan:home.example.com<proxied=>' 'Field proxied of provider cloudflare needs a value'
  expect_refused "unclosed settings block" 'wan:home.example.com<ttl=300' 'Malformed domain specification'

# B4: Cloudflare accepts TTL 1 (automatic) and 60 to 86400 seconds.
[group('e2e')]
e2e-b4:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  for ttl in 1 60 86400; do
    expect_accepted "TTL $ttl" "wan:home.example.com<ttl=$ttl>"
  done

# B5: any other TTL is refused when the declaration is read, before any request.
[group('e2e')]
e2e-b5:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  for ttl in 0 30 59 86401; do
    expect_refused "TTL $ttl" "wan:home.example.com<ttl=$ttl>" "1 (automatic) or 60 to 86400 seconds, not $ttl"
  done

# B6: a comment over 100 characters or with a line break is refused before any request.
[group('e2e')]
e2e-b6:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  expect_accepted "100 characters" "wan:home.example.com<comment=$(printf 'x%.0s' {1..100})>"
  expect_refused "101 characters" "wan:home.example.com<comment=$(printf 'x%.0s' {1..101})>" 'at most 100 characters'
  expect_refused "a line break" $'wan:home.example.com<comment=first\nsecond>' 'does not accept a line break'

# B7: an empty settings block is accepted and supplies no field.
[group('e2e')]
e2e-b7:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  expect_accepted "empty settings block" 'wan:home.example.com<>'
  out="$(rosddns -m 'wan:home.example.com<>' dump-config)"
  expect_contains "the dump shows the empty block" "$out" '"wan:home.example.com<>"'

# C1: an annotation in the comment of your test interface creates its record. Writes to Cloudflare.
[group('e2e')]
e2e-c1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  name="c1.{{ env('E2E_DOMAIN') }}"
  step "On the router: /interface set [find name={{ env('E2E_INTERFACE') }}] comment=\"rosddns e2e @ddns($name)\""
  out="$(rosddns --loop false 2>&1)"
  echo "$out"
  expect_record_written "the record is written" "$out" "$name"
  expect_contains "it uses the test interface" "$out" "interface={{ env('E2E_INTERFACE') }}"

# C2: two @ddns(...) tags in one comment create both records. Writes to Cloudflare.
[group('e2e')]
e2e-c2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  first="c2a.{{ env('E2E_DOMAIN') }}" second="c2b.{{ env('E2E_DOMAIN') }}"
  step "On the router: /interface set [find name={{ env('E2E_INTERFACE') }}] comment=\"rosddns e2e @ddns($first) and @ddns($second<ttl=300>)\""
  out="$(rosddns --loop false 2>&1)"
  echo "$out"
  expect_record_written "the first record is written" "$out" "$first"
  expect_record_written "the second record is written" "$out" "$second"

# C3: with --ignore-annotations=true only the command-line record is considered. Preview.
[group('e2e')]
e2e-c3: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  annotated="c3a.{{ env('E2E_DOMAIN') }}" cli="c3b.{{ env('E2E_DOMAIN') }}"
  step "On the router: /interface set [find name={{ env('E2E_INTERFACE') }}] comment=\"rosddns e2e @ddns($annotated)\""
  out="$(rosddns --ignore-annotations=true -m "{{ env('E2E_INTERFACE') }}:$cli" preview 2>&1)"
  echo "$out"
  expect_contains "the command-line record is considered" "$out" "$cli IPv4:"
  if grep -qF "$annotated" <<< "$out"; then
    echo "FAIL: the annotated record appears although annotations are ignored" >&2
    exit 1
  fi
  echo "PASS: the annotated record is not read"

# C4: a typo in the comment during a run blocks only that record, and fixing it recovers without a restart. Writes to Cloudflare.
[group('e2e')]
e2e-c4: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" annotated="c4.{{ env('E2E_DOMAIN') }}" cli="c4b.{{ env('E2E_DOMAIN') }}"
  log="$(case_log c4)"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($annotated)\""
  # Debug output prints every cycle, so a record that stays unchanged is still visible.
  start_loop "$log" --log-level debug -m "$iface:$cli"
  echo "rosddns is running; its output goes to $log"
  wait_for "the first cycle handles the annotated record" "$log" 0 "$annotated IPv4: "
  offset="$(log_size "$log")"
  step "On the router, add a typo: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($annotated<proxid=true>)\""
  wait_for "the typo is reported" "$log" "$offset" "Field proxid is unsupported by provider cloudflare"
  wait_for "with the strict-mode notice" "$log" "$offset" "In strict mode, this error will prevent the next start."
  wait_for "the annotated record is blocked" "$log" "$offset" "$annotated IPv4: blocked"
  wait_for "the command-line record still matches, so it is not blocked" "$log" "$offset" "$cli IPv4: unchanged"
  offset="$(log_size "$log")"
  step "On the router, fix the typo: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($annotated)\""
  wait_for "the record recovers without a restart" "$log" "$offset" "$annotated IPv4: unchanged"

# C5: the same typo present at startup refuses a strict start, and nothing is written.
[group('e2e')]
e2e-c5: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" annotated="c5.{{ env('E2E_DOMAIN') }}" cli="c5b.{{ env('E2E_DOMAIN') }}"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($annotated<proxid=true>)\""
  status=0
  out="$(rosddns --loop false -m "$iface:$cli" 2>&1)" || status=$?
  echo "$out"
  expect_failure "the strict start is refused" "$status"
  expect_contains "the reason lists the typo" "$out" "Field proxid is unsupported by provider cloudflare"
  expect_contains "the command-line record is read and compared" "$out" "$cli IPv4: "
  if grep -qF "IPv4: created" <<< "$out"; then
    echo "FAIL: a record was written although the start was refused" >&2
    exit 1
  fi
  echo "PASS: nothing is written"

# C6: with --strict=false the same typo blocks only its record; the others are written. Writes to Cloudflare.
[group('e2e')]
e2e-c6: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" annotated="c6.{{ env('E2E_DOMAIN') }}" cli="c6b.{{ env('E2E_DOMAIN') }}"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($annotated<proxid=true>)\""
  out="$(rosddns --loop false --strict false -m "$iface:$cli" 2>&1)"
  echo "$out"
  expect_contains "the annotated record is blocked" "$out" "$annotated IPv4: blocked"
  expect_record_written "the command-line record is written" "$out" "$cli"

# D1: `comment=` removes a comment the record already has. Writes to Cloudflare.
[group('e2e')]
e2e-d1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  record="{{ env('E2E_INTERFACE') }}:d1.{{ env('E2E_DOMAIN') }}"
  apply_mapping "the record gets a comment" "$record<comment=e2e seed>"
  expect_contains "Cloudflare stores the comment" "$(observed "$record")" 'comment=\"e2e seed\"'
  apply_mapping "comment= removes it" "$record<comment=>"
  expect_absent "Cloudflare stores no comment" "$(observed "$record")" "comment="

# D2: a bare `comment` removes the comment too. Writes to Cloudflare.
[group('e2e')]
e2e-d2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  record="{{ env('E2E_INTERFACE') }}:d2.{{ env('E2E_DOMAIN') }}"
  apply_mapping "the record gets a comment" "$record<comment=e2e seed>"
  expect_contains "Cloudflare stores the comment" "$(observed "$record")" 'comment=\"e2e seed\"'
  apply_mapping "a bare comment removes it" "$record<comment>"
  expect_absent "Cloudflare stores no comment" "$(observed "$record")" "comment="

# D3: a declaration without `comment` keeps the comment the record has. Writes to Cloudflare.
[group('e2e')]
e2e-d3: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  record="{{ env('E2E_INTERFACE') }}:d3.{{ env('E2E_DOMAIN') }}"
  apply_mapping "the record gets a comment" "$record<comment=e2e seed>"
  apply_mapping "a run without comment" "$record"
  expect_contains "Cloudflare still stores the comment" "$(observed "$record")" 'comment=\"e2e seed\"'

# D4: bare `proxied` is true, omission keeps the value, `proxied=false` is false. Writes to Cloudflare.
[group('e2e')]
e2e-d4: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  record="{{ env('E2E_INTERFACE') }}:d4.{{ env('E2E_DOMAIN') }}"
  apply_mapping "bare proxied" "$record<proxied>"
  expect_contains "the record is proxied" "$(observed "$record")" "proxied=true"
  apply_mapping "a run without proxied" "$record"
  expect_contains "the record stays proxied" "$(observed "$record")" "proxied=true"
  apply_mapping "proxied=false" "$record<proxied=false>"
  expect_contains "the record is not proxied" "$(observed "$record")" "proxied=false"

# D5: a declaration without `ttl` keeps the TTL the record has. Writes to Cloudflare.
[group('e2e')]
e2e-d5: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  record="{{ env('E2E_INTERFACE') }}:d5.{{ env('E2E_DOMAIN') }}"
  apply_mapping "the record gets TTL 300" "$record<ttl=300>"
  expect_contains "Cloudflare stores TTL 300" "$(observed "$record")" "ttl=300"
  apply_mapping "a run without ttl" "$record"
  expect_contains "Cloudflare still stores TTL 300" "$(observed "$record")" "ttl=300"

# E1: the same record in two sources is rejected by default.
[group('e2e')]
e2e-e1:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  export ROSDDNS_INTERFACE_MAPPING="wan:e1.example.com<ttl=300;proxied=true>"
  status=0
  out="$(rosddns -m 'wan:e1.example.com<ttl=600>' preview 2>&1)" || status=$?
  expect_failure "the strict start is refused" "$status"
  expect_contains "the overlap is rejected" "$out" "Overlapping declarations for e1.example.com IPv4: CLI on wan, Env on wan; the overlap policy rejects cross-source overlaps"

# E2: with --strict=false the two declarations are merged field by field, CLI over environment.
[group('e2e')]
e2e-e2:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  export ROSDDNS_INTERFACE_MAPPING="wan:e2.example.com<ttl=300;proxied=true>"
  out="$(rosddns --strict false -m 'wan:e2.example.com<ttl=600>' preview 2>&1)"
  expect_contains "a warning says the declarations are merged" "$out" "merging explicitly supplied fields by Annotation > CLI > Env"
  expect_contains "ttl comes from the CLI" "$out" "ttl<-CLI"
  expect_contains "proxied comes from the environment" "$out" "proxied<-Env"
  expect_contains "the desired record combines both" "$out" "ttl=600 no_delete=true settings=proxied=true"

# E3: --strict=false --priority-fallback=false rejects the overlap as in E1.
[group('e2e')]
e2e-e3:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  export ROSDDNS_INTERFACE_MAPPING="wan:e3.example.com<ttl=300>"
  out="$(rosddns --strict false --priority-fallback false -m 'wan:e3.example.com<ttl=600>' preview 2>&1)"
  expect_contains "the overlap is rejected with the E1 message" "$out" "Overlapping declarations for e3.example.com IPv4: CLI on wan, Env on wan; the overlap policy rejects cross-source overlaps"
  expect_contains "the record is blocked" "$out" "e3.example.com IPv4: blocked"
  expect_contains "the blocked action is recorded" "$out" "action=blocked"

# E4: the same record on two interfaces is rejected, even with --strict=false.
[group('e2e')]
e2e-e4:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  export ROSDDNS_INTERFACE_MAPPING="lan:e4.example.com"
  out="$(rosddns --strict false -m 'wan:e4.example.com' preview 2>&1)"
  expect_contains "competing interfaces are rejected" "$out" "Competing interfaces for e4.example.com IPv4: CLI on wan, Env on lan"
  expect_absent "nothing claims a merge" "$out" "merging explicitly supplied fields"
  expect_contains "the record is blocked" "$out" "e4.example.com IPv4: blocked"

# E5: the operator guide's three-source example on your router: annotation > CLI > environment, field by field. Preview.
[group('e2e')]
e2e-e5: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" name="e5.{{ env('E2E_DOMAIN') }}"
  export ROSDDNS_INTERFACE_MAPPING="$iface:$name<ttl=300;proxied=true;comment=environment;NoDelete=false>"
  preview() { rosddns --strict false -m "$iface:$name<ttl=600;comment=CLI>" preview 2>&1; }

  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name<proxied=false;comment=>)\""
  out="$(preview)"
  echo "$out" | grep -F "$name IPv4:"
  expect_contains "all three sources: TTL from the CLI, proxied false and cleared comment from the annotation, NoDelete from the environment" \
    "$out" 'ttl=600 no_delete=false settings="comment=\"\", proxied=false"'
  expect_contains "the annotation selects the interface" "$out" "interface<-Annotation"

  step "On the router, remove proxied from the annotation: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name<comment=>)\""
  out="$(preview)"
  expect_contains "proxied falls back to the environment's true" "$out" 'settings="comment=\"\", proxied=true"'
  expect_contains "and its source is the environment" "$out" "proxied<-Env"

  step "On the router, remove the annotation: /interface set [find name=$iface] comment=\"rosddns e2e\""
  out="$(preview)"
  expect_contains "the comment falls back to the CLI" "$out" 'settings="comment=\"CLI\", proxied=true"'
  expect_contains "the CLI selects the interface" "$out" "interface<-CLI"

# F1: a disabled interface blocks its record, polling goes on, and enabling it writes the record. Writes to Cloudflare.
[group('e2e')]
e2e-f1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  iface="{{ env('E2E_INTERFACE') }}" name="f1.{{ env('E2E_DOMAIN') }}"
  log="$(case_log f1)"
  step "On the router, disable the test interface: /interface disable [find name=$iface]"
  start_loop "$log" --log-level debug -m "$iface:$name"
  echo "rosddns is running; its output goes to $log"
  wait_for "the record is blocked" "$log" 0 "$name IPv4: blocked"
  wait_for "the reason is the disabled interface" "$log" 0 "Interface $iface is disabled"
  offset="$(log_size "$log")"
  wait_for "polling goes on: a later cycle reports the record again" "$log" "$offset" "$name IPv4: blocked"
  offset="$(log_size "$log")"
  step "On the router, enable it again: /interface enable [find name=$iface] (wait until the PPPoE client is connected)"
  wait_for_match "the record is written once the address is back" "$log" "$offset" \
    "$name IPv4: (created|unchanged)|$name IPv4: .*adopted=" 90

# F2: the same in one-shot mode: the run ends successfully with the record blocked. Preview.
[group('e2e')]
e2e-f2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  iface="{{ env('E2E_INTERFACE') }}" name="f2.{{ env('E2E_DOMAIN') }}"
  step "On the router, disable the test interface: /interface disable [find name=$iface]"
  status=0
  out="$(rosddns -m "$iface:$name" preview 2>&1)" || status=$?
  echo "$out"
  expect_contains "the record is blocked" "$out" "$name IPv4: blocked"
  expect_contains "because the interface is disabled" "$out" "Interface $iface is disabled"
  if [ "$status" -ne 0 ]; then
    echo "FAIL: the run ended with exit code $status" >&2
    exit 1
  fi
  echo "PASS: the run ends with exit code 0, although a record is blocked"
  step "On the router, enable it again: /interface enable [find name=$iface]"

# F3: a new address after a PPPoE reconnect is written as soon as the router reports it. Writes to Cloudflare.
[group('e2e')]
e2e-f3: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  iface="{{ env('E2E_INTERFACE') }}" name="f3.{{ env('E2E_DOMAIN') }}"
  log="$(case_log f3)"
  start_loop "$log" --log-level debug -m "$iface:$name"
  echo "rosddns is running; its output goes to $log"
  wait_for_match "the first cycle handles the record" "$log" 0 \
    "$name IPv4: (created|unchanged|blocked)|$name IPv4: .*adopted="
  # The case starts from a connected interface, whatever an earlier case left.
  if grep -qF "$name IPv4: blocked" "$log"; then
    grep -m1 "$name IPv4: blocked" "$log" >&2 || true
    echo "FAIL: $iface has no usable address; enable it, wait until it is connected, and run again" >&2
    exit 1
  fi
  echo "PASS: the record is written"
  # The report may still be half written when its first line appears.
  old=""
  for _ in $(seq 20); do
    old="$(desired_address "$log" 0 "$name")"
    [ -n "$old" ] && break
    sleep 1
  done
  if [ -z "$old" ]; then
    echo "FAIL: the report shows no address for $name" >&2
    exit 1
  fi
  echo "Address before the reconnect: $old"
  offset="$(log_size "$log")"
  step "On the router, reconnect the PPPoE client: /interface disable [find name=$iface]; :delay 3s; /interface enable [find name=$iface]"
  # The provider read interval is 20 seconds, so a write within a few cycles of the
  # new address shows that the address change itself triggered the read.
  deadline=$((SECONDS + 90))
  new=""
  while [ "$SECONDS" -lt "$deadline" ]; do
    new="$(desired_address "$log" "$offset" "$name")"
    [ -n "$new" ] && [ "$new" != "$old" ] && break
    sleep 1
  done
  if [ -z "$new" ] || [ "$new" = "$old" ]; then
    echo "FAIL: the router still reports $old after the reconnect; the provider gave the same address, reconnect again" >&2
    exit 1
  fi
  echo "PASS: the router reports a new address: $new"
  # The change prints addresses quoted inside change="...": address \"192.0.2.1\" -> \"192.0.2.9\".
  wait_for "the record is updated to it" "$log" "$offset" "address \\\"$old\\\" -> \\\"$new\\\"" 30

# F4: an interface the router does not have blocks its record but does not stop the run. Preview.
[group('e2e')]
e2e-f4: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="f4.{{ env('E2E_DOMAIN') }}"
  status=0
  out="$(rosddns -m "rosddns-e2e-no-such-interface:$name" preview 2>&1)" || status=$?
  echo "$out"
  expect_contains "the record is blocked" "$out" "$name IPv4: blocked"
  expect_contains "because the interface is missing" "$out" "Interface rosddns-e2e-no-such-interface is missing or has no available IPv4 address"
  if [ "$status" -ne 0 ]; then
    echo "FAIL: the run ended with exit code $status" >&2
    exit 1
  fi
  echo "PASS: the run ends with exit code 0"

# G1: a name without a record is created. Writes to Cloudflare.
[group('e2e')]
e2e-g1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="g1.{{ env('E2E_DOMAIN') }}"
  records delete "$name"
  out="$(rosddns --loop false -m "{{ env('E2E_INTERFACE') }}:$name" 2>&1)"
  echo "$out"
  expect_contains "the record is created" "$out" "$name IPv4: created"

# G2: a single record created outside rosddns is adopted and updated in the same cycle. Writes to Cloudflare.
[group('e2e')]
e2e-g2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="g2.{{ env('E2E_DOMAIN') }}"
  records delete "$name"
  records create "$name" 192.0.2.1
  out="$(rosddns --loop false -m "{{ env('E2E_INTERFACE') }}:$name" 2>&1)"
  echo "$out"
  expect_contains "the record is adopted" "$out" "adopted="
  expect_contains "and updated in the same cycle" "$out" 'address \"192.0.2.1\" -> '
  expect_contains "the update is applied" "$out" "write=applied"

# G3: two A records for one name are ambiguous: the record is blocked and nothing is written. Writes nothing.
[group('e2e')]
e2e-g3: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="g3.{{ env('E2E_DOMAIN') }}"
  records delete "$name"
  records create "$name" 192.0.2.1
  records create "$name" 192.0.2.2
  out="$(rosddns --loop false --strict false -m "{{ env('E2E_INTERFACE') }}:$name" 2>&1)"
  echo "$out"
  expect_contains "the record is blocked" "$out" "$name IPv4: blocked"
  expect_contains "because the two records are ambiguous" "$out" "2 matching provider records are ambiguous"
  expect_absent "nothing is written" "$out" "write=applied"
  records delete "$name"

# G4: a record changed outside rosddns during a run is reported and set back. Writes to Cloudflare.
[group('e2e')]
e2e-g4: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="g4.{{ env('E2E_DOMAIN') }}"
  log="$(case_log g4)"
  start_loop "$log" --log-level debug -m "{{ env('E2E_INTERFACE') }}:$name"
  echo "rosddns is running; its output goes to $log"
  wait_for_match "the first cycle writes the record" "$log" 0 \
    "$name IPv4: (created|unchanged)|$name IPv4: .*adopted="
  offset="$(log_size "$log")"
  echo "Changing the address at Cloudflare, outside rosddns:"
  records set-address "$name" 192.0.2.99
  # The change is seen at the next periodic read (20 seconds for Cloudflare).
  wait_for "the change is reported as a warning" "$log" "$offset" \
    "$name was changed outside this application" 60
  wait_for "and the address is set back" "$log" "$offset" 'address \"192.0.2.99\" -> ' 60

# G5: a managed record deleted outside rosddns during a run is created again. Writes to Cloudflare.
[group('e2e')]
e2e-g5: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="g5.{{ env('E2E_DOMAIN') }}"
  log="$(case_log g5)"
  start_loop "$log" --log-level debug -m "{{ env('E2E_INTERFACE') }}:$name"
  echo "rosddns is running; its output goes to $log"
  wait_for_match "the first cycle writes the record" "$log" 0 \
    "$name IPv4: (created|unchanged)|$name IPv4: .*adopted="
  offset="$(log_size "$log")"
  echo "Deleting the record at Cloudflare, outside rosddns:"
  records delete "$name"
  wait_for "the record is created again after the next read" "$log" "$offset" "$name IPv4: created" 60

# H1: NoDelete=false and the annotation removed during a run: the record is deleted. Writes to Cloudflare.
[group('e2e')]
e2e-h1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" name="h1.{{ env('E2E_DOMAIN') }}"
  log="$(case_log h1)"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name<NoDelete=false>)\""
  start_loop "$log" --log-level debug
  echo "rosddns is running; its output goes to $log"
  wait_for_match "the record is written" "$log" 0 \
    "$name IPv4: (created|unchanged)|$name IPv4: .*adopted="
  offset="$(log_size "$log")"
  step "On the router, remove the annotation: /interface set [find name=$iface] comment=\"rosddns e2e\""
  wait_for "the record is deleted" "$log" "$offset" "$name IPv4: deleted"
  out="$(rosddns -m "$iface:$name" preview 2>&1)"
  expect_contains "Cloudflare has no record any more" "$out" "observed=none"

# H2: with the default NoDelete, removing the annotation only ends management; the record stays. Writes to Cloudflare.
[group('e2e')]
e2e-h2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" name="h2.{{ env('E2E_DOMAIN') }}"
  log="$(case_log h2)"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name)\""
  start_loop "$log" --log-level debug
  echo "rosddns is running; its output goes to $log"
  wait_for_match "the record is written" "$log" 0 \
    "$name IPv4: (created|unchanged)|$name IPv4: .*adopted="
  offset="$(log_size "$log")"
  step "On the router, remove the annotation: /interface set [find name=$iface] comment=\"rosddns e2e\""
  wait_for "the record is left unmanaged" "$log" "$offset" "$name IPv4: left unmanaged"
  expect_absent "it is not deleted" "$(tail -c "+$((offset + 1))" "$log")" "$name IPv4: deleted"
  expect_contains "Cloudflare still has it" "$(observed "$iface:$name")" 'observed="id='

# H3: NoDelete=false, the annotation removed while the router cannot be read: nothing is deleted. Writes to Cloudflare.
[group('e2e')]
e2e-h3: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_ROUTEROS_USER" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" name="h3.{{ env('E2E_DOMAIN') }}" user="$ROSDDNS_ROUTEROS_USER"
  # The router must refuse reads while rosddns keeps its connection open, so the
  # case disables the rosddns user: disabling the www-ssl service does not close
  # an open connection. Never disable admin, which would lock you out.
  if [ "$user" = admin ]; then
    echo "FAIL: H3 disables the RouterOS user of rosddns for a moment; use a dedicated user, not admin" >&2
    exit 1
  fi
  log="$(case_log h3)"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name<NoDelete=false>)\""
  start_loop "$log" --log-level debug
  echo "rosddns is running; its output goes to $log"
  wait_for_match "the record is written" "$log" 0 \
    "$name IPv4: (created|unchanged)|$name IPv4: .*adopted="
  offset="$(log_size "$log")"
  step "On the router, disable the rosddns user for a moment: /user disable [find name=$user]"
  wait_for "the router read fails" "$log" "$offset" "Annotation read failed"
  step "On the router, remove the annotation: /interface set [find name=$iface] comment=\"rosddns e2e\""
  step "On the router, enable the rosddns user again: /user enable [find name=$user]"
  wait_for "the disappearance is not trusted" "$log" "$offset" \
    "The annotation for $name disappeared while RouterOS could not be observed. Its DNS record will not be deleted"
  expect_absent "the record is not deleted" "$(tail -c "+$((offset + 1))" "$log")" "$name IPv4: deleted"
  expect_contains "Cloudflare still has it" "$(observed "$iface:$name")" 'observed="id='

# H4: NoDelete=false, the annotation removed while rosddns was stopped: the next start deletes nothing. Writes to Cloudflare.
[group('e2e')]
e2e-h4: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" name="h4.{{ env('E2E_DOMAIN') }}"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name<NoDelete=false>)\""
  out="$(rosddns --loop false 2>&1)"
  expect_record_written "the first run writes the record" "$out" "$name"
  step "rosddns is stopped. On the router, remove the annotation: /interface set [find name=$iface] comment=\"rosddns e2e\""
  out="$(rosddns --loop false 2>&1)"
  echo "$out"
  expect_absent "the next start deletes nothing" "$out" "IPv4: deleted"
  expect_contains "Cloudflare still has the record" "$(observed "$iface:$name")" 'observed="id='

# H5: NoDelete=false, but the command line still declares the name: removing the annotation deletes nothing. Writes to Cloudflare.
[group('e2e')]
e2e-h5: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  iface="{{ env('E2E_INTERFACE') }}" name="h5.{{ env('E2E_DOMAIN') }}"
  log="$(case_log h5)"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name<NoDelete=false>)\""
  # The same name in two sources needs --strict false to be merged (case E2).
  start_loop "$log" --log-level debug --strict false -m "$iface:$name"
  echo "rosddns is running; its output goes to $log"
  wait_for_match "the record is written" "$log" 0 \
    "$name IPv4: (created|unchanged)|$name IPv4: .*adopted="
  offset="$(log_size "$log")"
  step "On the router, remove the annotation: /interface set [find name=$iface] comment=\"rosddns e2e\""
  wait_for "the command line now selects the interface" "$log" "$offset" "interface<-CLI"
  expect_absent "the record is not deleted" "$(tail -c "+$((offset + 1))" "$log")" "$name IPv4: deleted"
  expect_contains "Cloudflare still has it" "$(observed "$iface:$name")" 'observed="id='

# I1: preview proposes a create and an adoption and writes nothing. Changes only the records it prepares.
[group('e2e')]
e2e-i1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  iface="{{ env('E2E_INTERFACE') }}" new="i1a.{{ env('E2E_DOMAIN') }}" existing="i1b.{{ env('E2E_DOMAIN') }}"
  records delete "$new" "$existing"
  records create "$existing" 192.0.2.1
  out="$(rosddns -m "$iface:$new" -m "$iface:$existing" preview 2>&1)"
  echo "$out"
  expect_contains "the missing record is a proposed create" "$out" "$new IPv4: create (proposed, unapplied)"
  expect_contains "the existing record would be adopted" "$out" "adopted="
  expect_contains "its update is only proposed" "$out" "$existing IPv4: update (proposed, unapplied)"
  expect_absent "nothing is applied" "$out" "write=applied"
  out="$(rosddns -m "$iface:$new" preview 2>&1)"
  expect_contains "Cloudflare still has no record for the create" "$out" "observed=none"
  expect_contains "the existing record keeps its address" "$(observed "$iface:$existing")" "address=192.0.2.1"
  records delete "$existing"

# I2: `preview --loop true` keeps polling, and still writes nothing. Preview.
[group('e2e')]
e2e-i2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="i2.{{ env('E2E_DOMAIN') }}"
  records delete "$name"
  log="$(case_log i2)"
  start_loop "$log" --log-level debug -m "{{ env('E2E_INTERFACE') }}:$name" preview
  echo "rosddns is running; its output goes to $log"
  wait_for "the first cycle proposes the create" "$log" 0 "$name IPv4: create (proposed, unapplied)"
  offset="$(log_size "$log")"
  wait_for "a later cycle proposes it again: preview keeps polling" "$log" "$offset" "$name IPv4: create (proposed, unapplied)"
  expect_absent "nothing is applied" "$(cat "$log")" "write=applied"

# J1: the normal start runs the write check: it creates and deletes a TXT probe in the zone. Writes to Cloudflare.
[group('e2e')]
e2e-j1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  out="$(rosddns --loop false -m "{{ env('E2E_INTERFACE') }}:j1.{{ env('E2E_DOMAIN') }}" 2>&1)"
  echo "$out"
  expect_contains "the write check passes" "$out" "Write check passed: provider cloudflare can write the zones of 1 names"

# J2: a token that can only read is found at startup: the strict start is refused and nothing is written.
[group('e2e')]
e2e-j2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS" "E2E_READONLY_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="j2.{{ env('E2E_DOMAIN') }}"
  records delete "$name"
  status=0
  out="$(ROSDDNS_DNS_PROVIDER_CREDENTIALS="$E2E_READONLY_CREDENTIALS" \
    rosddns --loop false -m "{{ env('E2E_INTERFACE') }}:$name" 2>&1)" || status=$?
  echo "$out"
  expect_failure "the strict start is refused" "$status"
  expect_contains "because the zone cannot be written" "$out" "Cannot write $name at provider cloudflare"
  expect_absent "nothing is written" "$out" "IPv4: created"
  expect_contains "Cloudflare still has no record" "$(rosddns -m "{{ env('E2E_INTERFACE') }}:$name" preview 2>&1)" \
    "observed=none"

# J3: --skip-write-check skips the probe. Writes to Cloudflare.
[group('e2e')]
e2e-j3: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  out="$(rosddns --loop false --skip-write-check -m "{{ env('E2E_INTERFACE') }}:j3.{{ env('E2E_DOMAIN') }}" 2>&1)"
  echo "$out"
  expect_absent "no write check runs" "$out" "Write check passed"
  expect_record_written "the record is still written" "$out" "j3.{{ env('E2E_DOMAIN') }}"

# J4: request limits too low for the periodic reads refuse the start, before any request.
[group('e2e')]
e2e-j4:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  status=0
  out="$(rosddns --provider-rate-limit 1/1h -m wan:j4.example.com preview 2>&1)" || status=$?
  echo "$out"
  expect_failure "the start is refused" "$status"
  expect_contains "the reads exceed the budget" "$out" "The periodic provider reads exceed the request budget"

# J5: a database user that cannot write (VIEWER) refuses the start; Owner and Editor do not. Needs the SurrealDB fixture.
[group('e2e')]
e2e-j5:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  port="${SURREALDB_PORT:-8000}"
  docker compose exec -T surrealdb /surreal sql --endpoint "http://127.0.0.1:8000" \
    --user root --pass password --ns e2e --db j5 > /dev/null <<'SQL'
  DEFINE NAMESPACE IF NOT EXISTS e2e;
  DEFINE DATABASE IF NOT EXISTS j5;
  DEFINE USER OVERWRITE owner ON DATABASE PASSWORD 'password' ROLES OWNER;
  DEFINE USER OVERWRITE editor ON DATABASE PASSWORD 'password' ROLES EDITOR;
  DEFINE USER OVERWRITE viewer ON DATABASE PASSWORD 'password' ROLES VIEWER;
  SQL
  run_as() {
    ROSDDNS_DATABASE_PASSWORD=password rosddns --loop false --db-type external \
      --db-endpoint "ws://127.0.0.1:$port" --db-auth-type database --db-namespace e2e --database j5 \
      --db-user "$1" -m wan:j5.example.com 2>&1 || true
  }
  refused="The database refused a test write"
  # The owner runs first: it also creates the application's schema.
  expect_absent "the owner passes the database check" "$(run_as owner)" "$refused"
  expect_absent "an editor passes the database check" "$(run_as editor)" "$refused"
  expect_contains "a viewer is refused at startup" "$(run_as viewer)" "$refused"

# K1: a name in a zone no credential covers is blocked, and a strict start is refused. Offline.
[group('e2e')]
e2e-k1:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  status=0
  out="$(rosddns -m wan:k1.example.net preview 2>&1)" || status=$?
  echo "$out"
  expect_failure "the strict start is refused" "$status"
  expect_contains "the name is not covered" "$out" \
    "no Cloudflare credentials are configured for a zone containing k1.example.net"

# K2: a token Cloudflare does not accept is refused for its zone, and a strict start is refused.
[group('e2e')]
e2e-k2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  name="k2.{{ env('E2E_DOMAIN') }}" zone="{{ env('E2E_DOMAIN') }}"
  zone="${zone#*.}"
  # A well-formed token that no account has: 40 random letters and digits.
  # head stops reading early, so tr ends with SIGPIPE; that is expected here.
  fake="$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 40; true)"
  status=0
  out="$(ROSDDNS_DNS_PROVIDER_CREDENTIALS="token:$zone:$fake" \
    rosddns -m "{{ env('E2E_INTERFACE') }}:$name" preview 2>&1)" || status=$?
  echo "$out"
  expect_failure "the strict start is refused" "$status"
  # Cloudflare answers an unknown token with 403 and error 9109 "Invalid access
  # token"; rosddns classifies by status, so it says "access denied", followed by
  # Cloudflare's own message.
  expect_contains "the token is refused for the zone" "$out" "access denied for zone $zone"
  expect_contains "with Cloudflare's reason" "$out" "Invalid access token"
  expect_secret_absent "the token does not appear" "$out" "$fake"

# L1: with the in-memory database a restart remembers nothing: the record is adopted again. Writes to Cloudflare.
[group('e2e')]
e2e-l1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  # The in-memory database: no external database option from your environment.
  for name in $(env | sed -n 's/^\(ROSDDNS_DATABASE_[A-Z_]*\)=.*/\1/p'); do unset "$name"; done
  record="{{ env('E2E_INTERFACE') }}:l1.{{ env('E2E_DOMAIN') }}" name="l1.{{ env('E2E_DOMAIN') }}"
  apply_mapping "the first run writes the record" "$record"
  out="$(rosddns --loop false -m "$record" 2>&1)"
  echo "$out"
  expect_contains "the second run adopts it again: it remembers nothing" "$out" "adopted="

# L2: with the external database a restart keeps the state and the history. Writes to Cloudflare. Needs the fixture.
[group('e2e')]
e2e-l2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  fresh_db l2
  external_db l2
  record="{{ env('E2E_INTERFACE') }}:l2.{{ env('E2E_DOMAIN') }}" name="l2.{{ env('E2E_DOMAIN') }}"
  apply_mapping "the first run writes the record" "$record"
  out="$(rosddns --loop false -m "$record" 2>&1)"
  echo "$out"
  expect_absent "the second run does not adopt it again" "$out" "adopted="
  expect_contains "it already manages the record" "$out" "$name IPv4: unchanged"
  expect_contains "the database keeps the record as managed" "$(db_sql l2 'SELECT VALUE key.name FROM managed;')" "$name"
  expect_contains "and the history of the first run" "$(db_sql l2 'SELECT VALUE key.name FROM history;')" "$name"

# L4: --history-retention removes older history entries at startup. Writes to Cloudflare. Needs the fixture.
[group('e2e')]
e2e-l4: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  fresh_db l4
  external_db l4
  record="{{ env('E2E_INTERFACE') }}:l4.{{ env('E2E_DOMAIN') }}" name="l4.{{ env('E2E_DOMAIN') }}"
  apply_mapping "a first run writes history" "$record"
  old=$(( ($(date +%s) - 7200) * 1000 ))
  db_sql l4 "CREATE history:old SET at = $old, key = { name: 'old.$name', ip_version: 4 }, action = 'create', change = 'e2e entry two hours old', outcome = 'applied';" > /dev/null
  expect_contains "a history entry two hours old is added" "$(db_sql l4 'SELECT VALUE id FROM history:old;')" "history:old"
  apply_mapping "a run with --history-retention 90m" "$record" --history-retention 90m
  expect_contains "the old entry is removed" "$(db_sql l4 'SELECT VALUE id FROM history:old;')" "[]"
  expect_contains "the recent entries stay" "$(db_sql l4 'SELECT VALUE key.name FROM history;')" "$name"

# L5: a deletion still pending when rosddns stopped is cancelled at the next start. Writes to Cloudflare. Needs the fixture.
[group('e2e')]
e2e-l5: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  fresh_db l5
  external_db l5
  iface="{{ env('E2E_INTERFACE') }}" name="l5.{{ env('E2E_DOMAIN') }}" other="l5b.{{ env('E2E_DOMAIN') }}"
  apply_mapping "a first run manages the record" "$iface:$name"
  # What a stop between storing the deletion and sending it leaves behind.
  db_sql l5 "LET \$id = (SELECT VALUE provider_id FROM managed WHERE key.name = '$name')[0]; CREATE pending_deletion SET key = { name: '$name', ip_version: 4 }, provider_id = \$id, authorized_at = $(date +%s)000, failed_attempts = 0;" > /dev/null
  expect_contains "a pending deletion is stored, as if rosddns had stopped before sending it" \
    "$(db_sql l5 'SELECT VALUE key.name FROM pending_deletion;')" "$name"
  out="$(rosddns --loop false -m "$iface:$other" 2>&1)"
  echo "$out"
  expect_contains "the restart cancels it" "$out" "Previous deletion of $name did not complete before shutdown. The record still exists."
  expect_absent "nothing is deleted" "$out" "IPv4: deleted"
  expect_contains "Cloudflare still has the record" "$(observed "$iface:$name")" 'observed="id='
  expect_contains "no pending deletion is left" "$(db_sql l5 'SELECT VALUE key.name FROM pending_deletion;')" "[]"

# L6: preview with a managed record whose annotation is removed proposes the deletion and stores nothing. Needs the fixture.
[group('e2e')]
e2e-l6: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations
  fresh_db l6
  external_db l6
  iface="{{ env('E2E_INTERFACE') }}" name="l6.{{ env('E2E_DOMAIN') }}"
  step "On the router: /interface set [find name=$iface] comment=\"rosddns e2e @ddns($name<NoDelete=false>)\""
  out="$(rosddns --loop false 2>&1)"
  expect_record_written "a normal run manages the record" "$out" "$name"
  log="$(case_log l6)"
  start_loop "$log" --log-level debug preview
  echo "rosddns preview is running; its output goes to $log"
  wait_for "the preview reads the record" "$log" 0 "$name IPv4: "
  offset="$(log_size "$log")"
  step "On the router, remove the annotation: /interface set [find name=$iface] comment=\"rosddns e2e\""
  wait_for "the deletion is only proposed" "$log" "$offset" "$name IPv4: delete (proposed, unapplied)"
  kill "$LOOP_PID"
  expect_contains "the database stores no pending deletion" "$(db_sql l6 'SELECT VALUE key.name FROM pending_deletion;')" "[]"
  expect_contains "Cloudflare still has the record" "$(ROSDDNS_IGNORE_ANNOTATIONS=true observed "$iface:$name")" 'observed="id='

# M1: HTTPS to your router verified with its private CA (--ros-ca-cert). Preview.
[group('e2e')]
e2e-m1: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS" "E2E_ROUTER_CA")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  # The built-in roots, not a bundle from your environment (M4 tests SSL_CERT_FILE).
  unset SSL_CERT_FILE ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY ROSDDNS_ROUTEROS_ALLOW_HTTP
  out="$(rosddns --ros-ca-cert "$E2E_ROUTER_CA" -m "{{ env('E2E_INTERFACE') }}:m1.{{ env('E2E_DOMAIN') }}" preview 2>&1)"
  echo "$out"
  expect_absent "verification stays on" "$out" "certificate verification is disabled"
  expect_absent "the router is read" "$out" "Router address read failed"

# M2: an untrusted router certificate is refused before any login; --skip-ros-tls-verify accepts it with a warning. Preview.
[group('e2e')]
e2e-m2: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  unset SSL_CERT_FILE ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY ROSDDNS_ROUTEROS_CA_CERT ROSDDNS_ROUTEROS_ALLOW_HTTP
  record="{{ env('E2E_INTERFACE') }}:m2.{{ env('E2E_DOMAIN') }}"
  out="$(rosddns -m "$record" preview 2>&1)"
  echo "$out"
  expect_contains "without options the router read fails" "$out" "Router address read failed"
  expect_contains "because of the certificate" "$out" "certificate"
  out="$(rosddns --skip-ros-tls-verify -m "$record" preview 2>&1)"
  echo "$out"
  expect_contains "skipping verification is warned about" "$out" "RouterOS TLS certificate verification is disabled"
  expect_absent "and the router is read" "$out" "Router address read failed"

# M4: SSL_CERT_FILE replaces the built-in roots: with only the router's CA in it, the router is read and Cloudflare is refused. Preview.
[group('e2e')]
e2e-m4: (require "ROSDDNS_DNS_PROVIDER" "ROSDDNS_ROUTEROS_ENDPOINT" "ROSDDNS_DNS_PROVIDER_CREDENTIALS" "E2E_ROUTER_CA")
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  own_declarations no-annotations
  unset ROSDDNS_ROUTEROS_SKIP_TLS_VERIFY ROSDDNS_ROUTEROS_CA_CERT ROSDDNS_ROUTEROS_ALLOW_HTTP
  out="$(SSL_CERT_FILE="$E2E_ROUTER_CA" rosddns --skip-write-check \
    -m "{{ env('E2E_INTERFACE') }}:m4.{{ env('E2E_DOMAIN') }}" preview 2>&1)"
  echo "$out"
  expect_absent "the router is trusted through the bundle alone" "$out" "Router address read failed"
  expect_contains "Cloudflare is not: the bundle replaced the built-in roots" "$out" "invalid peer certificate: UnknownIssuer"

# M3: --allow-ros-http together with --ros-ca-cert is a configuration error. Offline.
[group('e2e')]
e2e-m3:
  #!/usr/bin/env bash
  set -euo pipefail
  source scripts/e2e-lib.sh
  offline_env
  status=0
  out="$(rosddns --allow-ros-http --ros-ca-cert crates/rosddns/tests/assets/ca.pem -m wan:m3.example.com preview 2>&1)" || status=$?
  echo "$out"
  expect_failure "the start is refused" "$status"
  expect_contains "the error names the two options" "$out" \
    "--allow-ros-http / ROSDDNS_ROUTEROS_ALLOW_HTTP conflicts with --ros-ca-cert / ROSDDNS_ROUTEROS_CA_CERT"
  expect_absent "and not an option that was not given" "$out" "skip-ros-tls-verify"

# Delete the Cloudflare records the end-to-end recipes wrote under E2E_DOMAIN, and nothing else.
[group('e2e')]
e2e-cleanup: (require "ROSDDNS_DNS_PROVIDER_CREDENTIALS")
  #!/usr/bin/env bash
  set -euo pipefail
  # Every record name a case writes. A new case that writes adds its names here.
  cases=(c1 c2a c2b c3a c3b c4 c4b c5 c5b c6 c6b d1 d2 d3 d4 d5 f1 f3 g1 g2 g3 g4 g5 h1 h2 h3 h4 h5 i1a i1b i2 j1 j2 j3 l1 l2 l4 l5 l5b l6)
  names=()
  for case in "${cases[@]}"; do
    names+=("$case.{{ env('E2E_DOMAIN') }}")
  done
  cargo run --quiet --package rosddns --example e2e_records -- delete "${names[@]}"
  echo
  echo "Also remove the @ddns(...) annotation from the comment of {{ env('E2E_INTERFACE') }}."

# ARCHS are x86_64, aarch64 and armv7; the default is the one of this machine. Each one
# needs its Rust target and a C compiler for musl; README.adoc says how to get them.
# Build static release binaries with cargo into dist/linux/<platform>/.
[group('release')]
static *archs=arch():
  #!/usr/bin/env bash
  set -euo pipefail
  declare -A target=([x86_64]=x86_64-unknown-linux-musl [aarch64]=aarch64-unknown-linux-musl [armv7]=armv7-unknown-linux-musleabihf)
  declare -A platform=([x86_64]=amd64 [aarch64]=arm64 [armv7]=armv7)
  for arch in {{ archs }}; do
    cargo build --profile dist --locked --package rosddns --target "${target[$arch]}"
    install -D -m 0755 "${CARGO_TARGET_DIR:-target}/${target[$arch]}/dist/rosddns" "dist/linux/${platform[$arch]}/rosddns"
  done

# The tars are in the format of `docker save`, which RouterOS imports.
# Build the FROM scratch images with Docker into dist/images/rosddns-<arch>.tar, after `static`.
[group('release')]
images *archs=arch(): (static archs)
  #!/usr/bin/env bash
  set -euo pipefail
  declare -A platform=([x86_64]=linux/amd64 [aarch64]=linux/arm64 [armv7]=linux/arm/v7)
  mkdir -p dist/images
  for arch in {{ archs }}; do
    docker buildx build --platform "${platform[$arch]}" --tag "rosddns:$arch" --load .
    docker save "rosddns:$arch" --output "dist/images/rosddns-$arch.tar"
    echo "dist/images/rosddns-$arch.tar: $(wc -c < "dist/images/rosddns-$arch.tar") bytes"
  done

# Build the glibc distroless images with Docker into dist/images/rosddns-glibc-<arch>.tar.
[group('release')]
images-glibc *archs=arch():
  #!/usr/bin/env bash
  set -euo pipefail
  declare -A platform=([x86_64]=linux/amd64 [aarch64]=linux/arm64 [armv7]=linux/arm/v7)
  mkdir -p dist/images
  for arch in {{ archs }}; do
    docker buildx build -f Dockerfile.glibc --platform "${platform[$arch]}" --tag "rosddns:glibc-$arch" --load .
    docker save "rosddns:glibc-$arch" --output "dist/images/rosddns-glibc-$arch.tar"
    echo "dist/images/rosddns-glibc-$arch.tar: $(wc -c < "dist/images/rosddns-glibc-$arch.tar") bytes"
  done

# As `static`, reproducible and with the compilers of the flake: links result-static-<arch>
# too. Needs Nix.
# Build static release binaries with Nix into dist/linux/<platform>/.
[group('nix')]
static-nix *archs=arch():
  #!/usr/bin/env bash
  set -euo pipefail
  declare -A platform=([x86_64]=amd64 [aarch64]=arm64 [armv7]=armv7)
  for arch in {{ archs }}; do
    nix build ".#static-$arch" --out-link "result-static-$arch"
    install -D -m 0755 "result-static-$arch/bin/rosddns" "dist/linux/${platform[$arch]}/rosddns"
    echo "dist/linux/${platform[$arch]}/rosddns: $(wc -c < "dist/linux/${platform[$arch]}/rosddns") bytes"
  done

# Build the FROM scratch images with Nix, without Docker, into result-image-<arch> (tar).
[group('nix')]
images-nix *archs=arch():
  #!/usr/bin/env bash
  set -euo pipefail
  for arch in {{ archs }}; do
    nix build ".#image-$arch" --out-link "result-image-$arch"
    echo "result-image-$arch: $(stat -L -c %s "result-image-$arch") bytes"
  done

# Build the layered glibc images with Nix, without Docker, into result-image-glibc-<arch> (tar).
[group('nix')]
images-glibc-nix *archs=arch():
  #!/usr/bin/env bash
  set -euo pipefail
  for arch in {{ archs }}; do
    nix build ".#image-glibc-$arch" --out-link "result-image-glibc-$arch"
    echo "result-image-glibc-$arch: $(stat -L -c %s "result-image-glibc-$arch") bytes"
  done

# Regenerate every generated diagram with the Mermaid CLI of the dev shell.
[group('docs')]
diagrams:
  #!/usr/bin/env bash
  set -euo pipefail
  source="$(mktemp --suffix=.mmd)"
  trap 'rm -f "$source"' EXIT
  # The Markdown file holds one Mermaid block; mmdc renders it on its own.
  sed -n '/^```mermaid$/,/^```$/p' docs/basic_flow.md | sed '1d;$d' > "$source"
  mmdc --quiet --input "$source" --output docs/flow.svg

# Build the guides and the API reference into docs/.
[group('docs')]
docs:
  cargo doc --no-deps --document-private-items --features routeros_ddns/conformance && \
  doc_dir="$(cargo metadata --no-deps --format-version 1 | jq -r '.target_directory')/doc" && \
  rm -rf docs/generated && mkdir -p docs/generated && \
  cp -a "$doc_dir/." docs/generated/
  asciidoctor README.adoc docs/*.adoc docs/contributing/*.adoc

# Show the command-line help.
[group('usage')]
help:
  {{ run }} --help

# Show the help of the preview command.
[group('usage')]
help-preview:
  {{ run }} preview --help

# Show the help of the dump-config command.
[group('usage')]
help-dump-config:
  {{ run }} dump-config --help
