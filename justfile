export ROUTEROS_ENDPOINT := env('ROUTEROS_ENDPOINT')
export ROUTEROS_USERNAME := env('ROUTEROS_USERNAME')
export ROUTEROS_PASSWORD := env('ROUTEROS_PASSWORD')
export CLOUDFLARE_GLOBAL_API_KEY_MAPPING := env('CLOUDFLARE_GLOBAL_API_KEY_MAPPING')


routeros_endpoint := env('ROUTEROS_ENDPOINT')
routeros_username := env('ROUTEROS_USERNAME')
routeros_password := env('ROUTEROS_PASSWORD')
cloudflare_global_api_key_mapping := env('CLOUDFLARE_GLOBAL_API_KEY_MAPPING')

bash := `which bash`
run := "cargo run --package mikrotik-cloudflare --bin mikrotik-cloudflare"

default:
  @ just --list

# Build executable
build:
  cargo build

# Run with parameters from CLI
run-cli:
  #!{{ bash }}
  set -euxo pipefail
  unset CLOUDFLARE_GLOBAL_API_KEY_MAPPING
  unset ROUTEROS_USERNAME
  unset ROUTEROS_PASSWORD
  unset ROUTEROS_ENDPOINT
  unset LOG_LEVEL
  unset DATABASE_ENDPOINT
  unset DATABASE_USER
  unset DATABASE_PASSWORD
  unset DATABASE_NAMESPACE
  unset DATABASE_NAME
  unset IGNORE_ANNOTATIONS
  unset CONFIG_FILE
  
  {{ run }} -- --ros-endpoint {{ routeros_endpoint }} \
    --ros-user {{ routeros_username }} --ros-password {{ routeros_password }} \
    --cf-global-credentials {{ cloudflare_global_api_key_mapping }} \
    --log-level=debug \
    -m "ether2:test.mydomanin.com<ttl=4000;comment=from CLI>" \
    -m ether1:test.otherdomain.com \
    -m "ether99:mymy.susubdomain.com<ttl=5;comment=shouldn't fail>"
    
run-env:
  IGNORE_ANNOTATIONS=true {{ run }}



