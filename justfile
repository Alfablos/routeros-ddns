export ROSDDNS_LOG_LEVEL := "debug"
# export ROSDDNS_DATABASE_TYPE := "internal"
export ROSDDNS_DATABASE_USER := "root"
export ROSDDNS_DATABASE_PASSWORD := "password"
export ROSDDNS_DATABASE_NAME := "mydns"
# export ROSDDNS_DATABASE_NAMESPACE := "ddns"   # uses the default
export ROSDDNS_DATABASE_AUTH_TYPE := "root"
export ROSDDNS_IGNORE_ANNOTATIONS := "false"    # <===
export RUST_BACKTRACE := "1"

log_level := "debug"
routeros_endpoint := env('ROSDDNS_ROUTEROS_ENDPOINT', '')
routeros_user := env('ROSDDNS_ROUTEROS_USER', 'admin')
routeros_password := env('ROSDDNS_ROUTEROS_PASSWORD', '')
cloudflare_global_api_key_mapping := env('CLOUDFLARE_GLOBAL_API_KEY_MAPPING', '')
cloudflare_api_token_mapping := env('CLOUDFLARE_API_TOKEN_MAPPING', '')
# Provider credentials in the ROSDDNS_DNS_PROVIDER_CREDENTIALS syntax (environment only).
cloudflare_global_credentials := "global:" + cloudflare_global_api_key_mapping
cloudflare_token_credentials := "token:" + replace(cloudflare_api_token_mapping, ",", ",token:")
database_endpoint := env('ROSDDNS_DATABASE_ENDPOINT', '')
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
run-dump: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING" "ROSDDNS_DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROSDDNS_ROUTEROS_USER
  unset ROSDDNS_ROUTEROS_ENDPOINT
  unset ROSDDNS_DATABASE_ENDPOINT
  unset ROSDDNS_DATABASE_USER
  unset ROSDDNS_DATABASE_NAMESPACE
  unset ROSDDNS_DATABASE_NAME
  unset ROSDDNS_DATABASE_AUTH_TYPE
  unset ROSDDNS_DATABASE_TYPE
  unset ROSDDNS_IGNORE_ANNOTATIONS
  unset ROSDDNS_LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset ROSDDNS_INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROSDDNS_ROUTEROS_PASSWORD="{{ routeros_password }}"
  export ROSDDNS_DATABASE_PASSWORD="{{ database_password }}"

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

run-dump-global-api-key: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_GLOBAL_API_KEY_MAPPING" "ROSDDNS_DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROSDDNS_ROUTEROS_USER
  unset ROSDDNS_ROUTEROS_ENDPOINT
  unset ROSDDNS_DATABASE_ENDPOINT
  unset ROSDDNS_DATABASE_USER
  unset ROSDDNS_DATABASE_NAMESPACE
  unset ROSDDNS_DATABASE_NAME
  unset ROSDDNS_DATABASE_AUTH_TYPE
  unset ROSDDNS_DATABASE_TYPE
  unset ROSDDNS_IGNORE_ANNOTATIONS
  unset ROSDDNS_LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset ROSDDNS_INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_global_credentials }}"
  export ROSDDNS_ROUTEROS_PASSWORD="{{ routeros_password }}"
  export ROSDDNS_DATABASE_PASSWORD="{{ database_password }}"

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
run-cli: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING" "ROSDDNS_DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROSDDNS_ROUTEROS_USER
  unset ROSDDNS_ROUTEROS_ENDPOINT
  unset ROSDDNS_DATABASE_ENDPOINT
  unset ROSDDNS_DATABASE_USER
  unset ROSDDNS_DATABASE_NAMESPACE
  unset ROSDDNS_DATABASE_NAME
  unset ROSDDNS_DATABASE_AUTH_TYPE
  unset ROSDDNS_DATABASE_TYPE
  unset ROSDDNS_IGNORE_ANNOTATIONS
  unset ROSDDNS_LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset ROSDDNS_INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROSDDNS_ROUTEROS_PASSWORD="{{ routeros_password }}"
  export ROSDDNS_DATABASE_PASSWORD="{{ database_password }}"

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


run-cli-global-api-key: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_GLOBAL_API_KEY_MAPPING" "ROSDDNS_DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROSDDNS_ROUTEROS_USER
  unset ROSDDNS_ROUTEROS_ENDPOINT
  unset ROSDDNS_DATABASE_ENDPOINT
  unset ROSDDNS_DATABASE_USER
  unset ROSDDNS_DATABASE_NAMESPACE
  unset ROSDDNS_DATABASE_NAME
  unset ROSDDNS_DATABASE_AUTH_TYPE
  unset ROSDDNS_DATABASE_TYPE
  unset ROSDDNS_IGNORE_ANNOTATIONS
  unset ROSDDNS_LOG_LEVEL
  unset ROSDDNS_CONFIG
  # unset ROSDDNS_INTERFACE_MAPPING # Keep this

  # Secrets come only from the environment.
  export ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_global_credentials }}"
  export ROSDDNS_ROUTEROS_PASSWORD="{{ routeros_password }}"
  export ROSDDNS_DATABASE_PASSWORD="{{ database_password }}"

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

run-cli-simple: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING" "ROSDDNS_DATABASE_ENDPOINT")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROSDDNS_ROUTEROS_USER
  unset ROSDDNS_ROUTEROS_ENDPOINT
  unset ROSDDNS_DATABASE_ENDPOINT
  unset ROSDDNS_DATABASE_USER
  unset ROSDDNS_DATABASE_NAMESPACE
  unset ROSDDNS_DATABASE_NAME
  unset ROSDDNS_DATABASE_AUTH_TYPE
  unset ROSDDNS_DATABASE_TYPE
  unset ROSDDNS_IGNORE_ANNOTATIONS
  unset ROSDDNS_LOG_LEVEL
  unset ROSDDNS_CONFIG
  unset ROSDDNS_INTERFACE_MAPPING

  # Secrets come only from the environment.
  export ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROSDDNS_ROUTEROS_PASSWORD="{{ routeros_password }}"
  export ROSDDNS_DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level debug

run-cli-internal-noloop: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROSDDNS_ROUTEROS_USER
  unset ROSDDNS_ROUTEROS_ENDPOINT
  unset ROSDDNS_DATABASE_ENDPOINT
  unset ROSDDNS_DATABASE_USER
  unset ROSDDNS_DATABASE_NAMESPACE
  unset ROSDDNS_DATABASE_NAME
  unset ROSDDNS_DATABASE_AUTH_TYPE
  unset ROSDDNS_DATABASE_TYPE
  unset ROSDDNS_IGNORE_ANNOTATIONS
  unset ROSDDNS_LOG_LEVEL
  unset ROSDDNS_CONFIG
  unset ROSDDNS_INTERFACE_MAPPING

  # Secrets come only from the environment.
  export ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROSDDNS_ROUTEROS_PASSWORD="{{ routeros_password }}"
  export ROSDDNS_DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --log-level debug \
    --loop false

run-cli-internal-preview: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_API_TOKEN_MAPPING")
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROSDDNS_ROUTEROS_USER
  unset ROSDDNS_ROUTEROS_ENDPOINT
  unset ROSDDNS_DATABASE_ENDPOINT
  unset ROSDDNS_DATABASE_USER
  unset ROSDDNS_DATABASE_NAMESPACE
  unset ROSDDNS_DATABASE_NAME
  unset ROSDDNS_DATABASE_AUTH_TYPE
  unset ROSDDNS_DATABASE_TYPE
  unset ROSDDNS_IGNORE_ANNOTATIONS
  unset ROSDDNS_LOG_LEVEL
  unset ROSDDNS_CONFIG
  unset ROSDDNS_INTERFACE_MAPPING

  # Secrets come only from the environment.
  export ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_token_credentials }}"
  export ROSDDNS_ROUTEROS_PASSWORD="{{ routeros_password }}"
  export ROSDDNS_DATABASE_PASSWORD="{{ database_password }}"

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} \
    --dns-provider {{ dns_provider }} \
    --log-level debug \
    --loop false \
    preview


run-env:
  {{ run }}


run-flake: (require "ROSDDNS_ROUTEROS_ENDPOINT" "CLOUDFLARE_GLOBAL_API_KEY_MAPPING" "ROSDDNS_DATABASE_ENDPOINT")
    ROSDDNS_DNS_PROVIDER_CREDENTIALS="{{ cloudflare_global_credentials }}" nix run -- --ros-endpoint {{ routeros_endpoint }} \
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