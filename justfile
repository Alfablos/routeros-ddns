export LOG_LEVEL := "debug"
# export DATABASE_TYPE := "internal"
export DATABASE_USER := "root"
export DATABASE_PASSWORD := "password"
export DATABASE_NAME := "mydns"
# export DATABASE_NAMESPACE := "ddns"   # uses the default
export DATABASE_AUTH_TYPE := "root"
export IGNORE_ANNOTATIONS := "false"    # <===
export RUST_BACKTRACE := "1"

log_level := "debug"
routeros_endpoint := env('ROUTEROS_ENDPOINT', '')
routeros_user := env('ROUTEROS_USER', 'admin')
routeros_password := env('ROUTEROS_PASSWORD', '')
cloudflare_global_api_key_mapping := env('CLOUDFLARE_GLOBAL_API_KEY_MAPPING', '')
cloudflare_api_token_mapping := env('CLOUDFLARE_API_TOKEN_MAPPING', '')
# Provider credentials in the DNS_PROVIDER_CREDENTIALS syntax (environment only).
cloudflare_global_credentials := "global:" + cloudflare_global_api_key_mapping
cloudflare_token_credentials := "token:" + replace(cloudflare_api_token_mapping, ",", ",token:")
database_endpoint := env('DATABASE_ENDPOINT', '')
database_user := "root"
database_password := "password"
database_name := "mydns"
database_namespace := "ddns"
database_auth_type := "root"

dns_provider := "cloudflare"

run := "cargo run --package rosddns --bin rosddns"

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

# Regenerate every generated diagram with the Mermaid CLI of the dev shell.
diagrams:
  #!/usr/bin/env bash
  set -euo pipefail
  source="$(mktemp --suffix=.mmd)"
  trap 'rm -f "$source"' EXIT
  # The Markdown file holds one Mermaid block; mmdc renders it on its own.
  sed -n '/^```mermaid$/,/^```$/p' docs/basic_flow.md | sed '1d;$d' > "$source"
  mmdc --quiet --input "$source" --output docs/flow.svg

help:
  {{ run }} -- --help

help-preview:
  {{ run }} -- preview --help

help-dump-config:
  {{ run }} -- dump-config --help
  
# Build executable
build:
  cargo build

# Same as run-cli but dumps config instead
run-dump: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING" "DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROUTEROS_PASSWORD="{{ routeros_password }}"
  export DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type {{ database_auth_type }} \
    --database-user {{ database_user }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>" dump-config

run-dump-global-api-key: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_GLOBAL_API_KEY_MAPPING" "DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export DNS_PROVIDER_CREDENTIALS="{{ cloudflare_global_credentials }}"
  export ROUTEROS_PASSWORD="{{ routeros_password }}"
  export DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>" dump-config

# Run with parameters from CLI
run-cli: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING" "DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROUTEROS_PASSWORD="{{ routeros_password }}"
  export DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>"


run-cli-global-api-key: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_GLOBAL_API_KEY_MAPPING" "DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export DNS_PROVIDER_CREDENTIALS="{{ cloudflare_global_credentials }}"
  export ROUTEROS_PASSWORD="{{ routeros_password }}"
  export DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>"

run-cli-simple: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING" "DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset ROSDDNS_CONFIG
  unset INTERFACE_MAPPING

  # Secrets come only from the environment.
  export DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROUTEROS_PASSWORD="{{ routeros_password }}"
  export DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level debug

run-cli-internal-noloop: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset ROSDDNS_CONFIG
  unset INTERFACE_MAPPING

  # Secrets come only from the environment.
  export DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROUTEROS_PASSWORD="{{ routeros_password }}"
  export DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --log-level debug \
    --loop false

run-cli-internal-preview: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset ROSDDNS_CONFIG
  unset INTERFACE_MAPPING

  # Secrets come only from the environment.
  export DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROUTEROS_PASSWORD="{{ routeros_password }}"
  export DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --log-level debug \
    --loop false \
    preview


run-env:
  {{ run }}


run-flake: (require "ROUTEROS_ENDPOINT" "CLOUDFLARE_GLOBAL_API_KEY_MAPPING" "DATABASE_ENDPOINT")
    DNS_PROVIDER_CREDENTIALS="{{ cloudflare_global_credentials }}" nix run -- --ros-endpoint {{ routeros_endpoint }} \
      --ros-user {{ routeros_user }} \
      --db-endpoint {{ database_endpoint }} \
      --database-auth-type root \
      --database-user {{ database_user }} \
      --database-namespace {{ database_namespace }} \
      --database-name {{ database_name }} \
      --log-level {{ log_level }} \
      -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
      -m ether1:test.otherdomain.com \
      -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>"

docs:
  cargo doc --no-deps --document-private-items --features routeros_ddns/conformance && \
  doc_dir="$(cargo metadata --no-deps --format-version 1 | jq -r '.target_directory')/doc" && \
  rm -rf docs/generated && mkdir -p docs/generated && \
  cp -a "$doc_dir/." docs/generated/
  asciidoctor README.adoc docs/*.adoc