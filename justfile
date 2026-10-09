export LOG_LEVEL := "debug"
export ROUTEROS_ENDPOINT := env('ROUTEROS_ENDPOINT')
export ROUTEROS_USER := env('ROUTEROS_USER')
export ROUTEROS_PASSWORD := env('ROUTEROS_PASSWORD')
export CLOUDFLARE_GLOBAL_API_KEY_MAPPING := env('CLOUDFLARE_GLOBAL_API_KEY_MAPPING')
export CLOUDFLARE_API_TOKEN_MAPPING := env('CLOUDFLARE_API_TOKEN_MAPPING')
# export DATABASE_TYPE := "internal"
export DATABASE_ENDPOINT := env('DATABASE_ENDPOINT')
export DATABASE_USER := "root"
export DATABASE_PASSWORD := "password"
export DATABASE_NAME := "mydns"
# export DATABASE_NAMESPACE := "ddns"   # uses the default
export DATABASE_AUTH_TYPE := "root"
export IGNORE_ANNOTATIONS := "false"    # <===
export RUST_BACKTRACE := "1"

log_level := "debug"
routeros_endpoint := env('ROUTEROS_ENDPOINT')
routeros_user := env('ROUTEROS_USER')
routeros_password := env('ROUTEROS_PASSWORD')
cloudflare_global_api_key_mapping := env('CLOUDFLARE_GLOBAL_API_KEY_MAPPING')
cloudflare_api_token_mapping := env('CLOUDFLARE_API_TOKEN_MAPPING')
database_endpoint := env('DATABASE_ENDPOINT')
database_user := "root"
database_password := "password"
database_name := "mydns"
database_namespace := "ddns"
database_auth_type := "root"

dns_provider := "cloudflare"

run := "cargo run --package routeros_ddns --bin rosddns"


default:
  @ just --list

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
run-dump:
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset CONFIG_FILE
  # unset INTERFACE_MAPPING # Keep this

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
    --api-token-credentials {{ cloudflare_api_token_mapping }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type {{ database_auth_type }} \
    --database-user {{ database_user }} \
    --database-password {{ database_password }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>" dump-config

run-dump-global-api-key:
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset CONFIG_FILE
  # unset INTERFACE_MAPPING # Keep this

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
    --dns-provider {{ dns_provider }} \
    --global-credentials {{ cloudflare_global_api_key_mapping }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-password {{ database_password }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>" dump-config

# Run with parameters from CLI
run-cli:
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset CONFIG_FILE
  # unset INTERFACE_MAPPING # Keep this

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
    --dns-provider {{ dns_provider }} \
    --api-token-credentials {{ cloudflare_api_token_mapping }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-password {{ database_password }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>"


run-cli-global-api-key:
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset CONFIG_FILE
  # unset INTERFACE_MAPPING # Keep this

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
    --dns-provider {{ dns_provider }} \
    --global-credentials {{ cloudflare_global_api_key_mapping }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-password {{ database_password }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level {{ log_level }} \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>"

run-cli-simple:
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset CONFIG_FILE
  unset INTERFACE_MAPPING

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
    --dns-provider {{ dns_provider }} \
    --api-token-credentials {{ cloudflare_api_token_mapping }} \
    --db-endpoint {{ database_endpoint }} \
    --database-auth-type root \
    --database-user {{ database_user }} \
    --database-password {{ database_password }} \
    --database-namespace {{ database_namespace }} \
    --database-name {{ database_name }} \
    --log-level debug

run-cli-internal-noloop:
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset CONFIG_FILE
  unset INTERFACE_MAPPING

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
    --dns-provider {{ dns_provider }} \
    --api-token-credentials {{ cloudflare_api_token_mapping }} \
    --log-level debug \
    --loop false

run-cli-internal-preview:
  #!/usr/bin/env bash
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset CLOUDFLARE_API_TOKEN_MAPPING
  unset ROUTEROS_USER
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset DATABASE_AUTH_TYPE
  unset DATABASE_TYPE
  unset IGNORE_ANNOTATIONS
  unset LOG_LEVEL
  unset CONFIG_FILE
  unset INTERFACE_MAPPING

  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
    --dns-provider {{ dns_provider }} \
    --api-token-credentials {{ cloudflare_api_token_mapping }} \
    --log-level debug \
    --loop false \
    preview


run-env:
  {{ run }}


run-flake:
    nix run -- --ros-endpoint {{ routeros_endpoint }} \
      --ros-user {{ routeros_user }} --ros-password {{ routeros_password }} \
      --global-credentials {{ cloudflare_global_api_key_mapping }} \
      --db-endpoint {{ database_endpoint }} \
      --database-auth-type root \
      --database-user {{ database_user }} \
      --database-password {{ database_password }} \
      --database-namespace {{ database_namespace }} \
      --database-name {{ database_name }} \
      --log-level {{ log_level }} \
      -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
      -m ether1:test.otherdomain.com \
      -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>"

docs:
  cargo doc --no-deps --document-private-items && \
  doc_dir="$(cargo metadata --no-deps --format-version 1 | jq -r '.target_directory')/doc" && \
  rm -rf docs/generated && mkdir -p docs/generated && \
  cp -a "$doc_dir/." docs/generated/
  asciidoctor README.adoc docs/*.adoc