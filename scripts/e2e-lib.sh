# Helpers for the end-to-end recipes of the justfile. Source this file; do not run it.
#
# Every check prints one `PASS` or `FAIL` line, so a recipe's output reads as the
# list of results of its case. The first failure stops the recipe with exit code 1.

# Run rosddns from the workspace. Arguments go to rosddns.
rosddns() {
  cargo run --quiet --package rosddns --bin rosddns -- "$@"
}

# Remove every ROSDDNS_* variable from this shell, so that a case which sets its
# own configuration does not inherit values from .envrc.local.
clean_env() {
  local name
  # Not `compgen`: the non-interactive bash of Nix is built without it.
  for name in $(env | sed -n 's/^\(ROSDDNS_[A-Za-z0-9_]*\)=.*/\1/p'); do
    unset "$name"
  done
  if env | grep -q '^ROSDDNS_'; then
    echo "FAIL: could not clear the ROSDDNS_* variables" >&2
    exit 1
  fi
}

# Clear the environment, then point the router and the provider at closed local
# ports, so a case that checks only configuration contacts nothing outside this
# machine. Router and provider reads fail; that is a warning, not an error.
offline_env() {
  clean_env
  export ROSDDNS_DNS_PROVIDER=cloudflare ROSDDNS_DNS_PROVIDER_CREDENTIALS=token:example.com:unused
  export ROSDDNS_ROUTEROS_ENDPOINT=https://127.0.0.1:3 ROSDDNS_DNS_ENDPOINT=https://127.0.0.1:2/
}

# expect_refused LABEL MAPPING NEEDLE: `preview` with the mapping stops with an
# error whose text contains NEEDLE.
expect_refused() {
  local out status=0
  out="$(rosddns -m "$2" preview 2>&1)" || status=$?
  if [ "$status" -eq 0 ]; then
    echo "$out" >&2
    echo "FAIL: $1: \`$2\` was accepted" >&2
    exit 1
  fi
  expect_contains "$1 (exit code $status)" "$(grep -E '(^Error| ERROR \[rosddns)' <<< "$out" || true)" "$3"
}

# expect_accepted LABEL MAPPING: `preview` with the mapping reports no error.
expect_accepted() {
  local out status=0
  out="$(rosddns -m "$2" preview 2>&1)" || status=$?
  if [ "$status" -ne 0 ] || grep -qE '(^Error| ERROR \[rosddns)' <<< "$out"; then
    echo "$out" >&2
    echo "FAIL: $1: \`$2\` was refused" >&2
    exit 1
  fi
  echo "PASS: $1"
}

# step TEXT: show a manual step, for example a RouterOS command to paste, and
# wait for Enter. The recipes never write to the router themselves.
step() {
  echo
  echo ">>> $1"
  read -r -p "    Press Enter when done. " < /dev/tty
}

# expect_contains LABEL TEXT NEEDLE: TEXT contains NEEDLE.
expect_contains() {
  if grep -qF -- "$3" <<< "$2"; then
    echo "PASS: $1"
  else
    echo "FAIL: $1: the output does not contain: $3" >&2
    exit 1
  fi
}

# expect_secret_absent LABEL TEXT SECRET: TEXT does not contain SECRET. The
# secret itself is never printed. An empty secret has nothing to hide.
expect_secret_absent() {
  if [ -z "$3" ] || ! grep -qF -- "$3" <<< "$2"; then
    echo "PASS: $1"
  else
    echo "FAIL: $1: the output shows a secret" >&2
    exit 1
  fi
}

# expect_failure LABEL STATUS: the command failed (STATUS is not 0).
expect_failure() {
  if [ "$2" -ne 0 ]; then
    echo "PASS: $1 (exit code $2)"
  else
    echo "FAIL: $1: the command succeeded" >&2
    exit 1
  fi
}

# expect_record_written LABEL TEXT NAME: the run created the record of NAME, or
# adopted it because an earlier run of the case had created it. The default
# database is in memory, so a new process does not remember an earlier run.
expect_record_written() {
  if grep -qF -- "$3 IPv4: created" <<< "$2"; then
    echo "PASS: $1 (created)"
  elif grep -qE -- "$3 IPv4: .*adopted=" <<< "$2"; then
    echo "PASS: $1 (adopted from an earlier run)"
  else
    echo "FAIL: $1: $3 was neither created nor adopted" >&2
    exit 1
  fi
}

# start_loop LOG ARGS...: run rosddns in loop mode in the background, writing its
# output to LOG. The process is stopped when the recipe ends, also on a failure.
start_loop() {
  local log="$1"
  shift
  # Another loop would also write to the test records and make the checks lie.
  local others
  others="$(pgrep -f 'rosddns --loop true' || true)"
  if [ -n "$others" ]; then
    echo "FAIL: another rosddns loop is running (PID $(echo $others)); stop it with: kill $(echo $others)" >&2
    exit 1
  fi
  cargo build --quiet --package rosddns --bin rosddns
  # `exec`, so that $! is the PID of rosddns itself. A backgrounded shell function
  # runs in a subshell: killing that PID would leave rosddns running and writing.
  (exec cargo run --quiet --package rosddns --bin rosddns -- --loop true "$@" > "$log" 2>&1) &
  LOOP_PID=$!
  trap 'kill "$LOOP_PID" 2>/dev/null || true' EXIT
  trap 'exit 130' INT TERM HUP
}

# wait_for LABEL LOG OFFSET NEEDLE [SECONDS]: wait until LOG, after its first
# OFFSET bytes, contains NEEDLE. The router is read every 5 seconds, so the
# default 40 seconds cover several cycles.
wait_for() {
  local deadline=$((SECONDS + ${5:-40}))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if tail -c "+$(($3 + 1))" "$2" | grep -qF -- "$4"; then
      echo "PASS: $1"
      return
    fi
    if [ -n "${LOOP_PID:-}" ] && ! kill -0 "$LOOP_PID" 2>/dev/null; then
      tail -n 40 "$2" >&2
      echo "FAIL: $1: rosddns stopped" >&2
      exit 1
    fi
    sleep 1
  done
  tail -n 40 "$2" >&2
  echo "FAIL: $1: not seen within ${5:-40} seconds: $4" >&2
  exit 1
}

# log_size LOG: the current size of LOG in bytes, to wait only for later output.
log_size() {
  wc -c < "$1"
}

# apply_mapping LABEL MAPPING [OPTION...]: one normal cycle (`--loop false`) with
# the extra options, which writes the record of MAPPING. It fails when the run
# fails or reports a failed change.
apply_mapping() {
  local out status=0
  out="$(rosddns --loop false "${@:3}" -m "$2" 2>&1)" || status=$?
  if [ "$status" -ne 0 ] || grep -q "write=failed" <<< "$out"; then
    echo "$out" >&2
    echo "FAIL: $1: the run with \`$2\` failed" >&2
    exit 1
  fi
  echo "PASS: $1"
}

# observed MAPPING: the record line that a `preview` with MAPPING prints when a
# provider record exists, showing id, address, ttl and settings.
observed() {
  local out
  out="$(rosddns -m "$1" preview 2>&1)"
  grep -m1 'observed="id=' <<< "$out" || {
    echo "$out" >&2
    echo "FAIL: no record observed for \`$1\`" >&2
    exit 1
  }
}

# expect_absent LABEL TEXT NEEDLE: TEXT does not contain NEEDLE.
expect_absent() {
  if grep -qF -- "$3" <<< "$2"; then
    echo "FAIL: $1: the output contains: $3" >&2
    exit 1
  fi
  echo "PASS: $1"
}

# wait_for_match LABEL LOG OFFSET REGEX [SECONDS]: like wait_for, with an extended
# regular expression instead of a fixed text.
wait_for_match() {
  local deadline=$((SECONDS + ${5:-40}))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if tail -c "+$(($3 + 1))" "$2" | grep -qE -- "$4"; then
      echo "PASS: $1"
      return
    fi
    if [ -n "${LOOP_PID:-}" ] && ! kill -0 "$LOOP_PID" 2>/dev/null; then
      tail -n 40 "$2" >&2
      echo "FAIL: $1: rosddns stopped" >&2
      exit 1
    fi
    sleep 1
  done
  tail -n 40 "$2" >&2
  echo "FAIL: $1: not seen within ${5:-40} seconds: $4" >&2
  exit 1
}

# desired_address LOG OFFSET NAME: the last address the report wanted for NAME
# after OFFSET, or nothing when no address was available.
desired_address() {
  tail -c "+$(($2 + 1))" "$1" \
    | grep -F "$3 IPv4: " \
    | sed -n 's/.* address=\([^ ]*\).*/\1/p' \
    | tail -n 1
}

# case_log NAME: an empty log file for a loop case, $CARGO_TARGET_DIR/e2e/NAME.log
# (default target/e2e/NAME.log). It stays after the recipe, so you can read it
# after a failure. Not under TMPDIR, which the Nix shell removes when it exits.
case_log() {
  local dir="${CARGO_TARGET_DIR:-target}/e2e"
  mkdir -p "$dir"
  : > "$dir/$1.log"
  echo "$dir/$1.log"
}

# own_declarations [no-annotations]: the case uses only the declarations it
# gives itself. It drops ROSDDNS_INTERFACE_MAPPING from your environment and, with
# `no-annotations`, ignores every annotation on the router, so a comment left by
# an earlier case (for example C5's typo) cannot block or change this one.
own_declarations() {
  unset ROSDDNS_INTERFACE_MAPPING
  if [ "${1:-}" = no-annotations ]; then
    export ROSDDNS_IGNORE_ANNOTATIONS=true
  else
    unset ROSDDNS_IGNORE_ANNOTATIONS
  fi
}

# records ARGS...: prepare or delete test records without rosddns, through the
# application's Cloudflare client (crates/rosddns/examples/e2e_records.rs):
# `delete NAME...`, `create NAME ADDRESS` or `set-address NAME ADDRESS`.
records() {
  cargo run --quiet --package rosddns --example e2e_records -- "$@"
}

# db_sql DB SQL: run SurrealQL in namespace e2e, database DB, of the docker-compose
# fixture, as its root user. Prints one JSON array per statement.
db_sql() {
  printf '%s' "$2" | docker compose exec -T surrealdb /surreal sql --endpoint http://127.0.0.1:8000 \
    --user root --pass password --ns e2e --db "$1" --hide-welcome --json
}

# fresh_db DB: an empty database e2e/DB in the fixture, removing an earlier one.
fresh_db() {
  printf 'DEFINE NAMESPACE IF NOT EXISTS e2e; USE NS e2e; REMOVE DATABASE IF EXISTS %s; DEFINE DATABASE %s;' "$1" "$1" \
    | docker compose exec -T surrealdb /surreal sql --endpoint http://127.0.0.1:8000 \
      --user root --pass password --hide-welcome --json > /dev/null
}

# external_db DB: make rosddns use database e2e/DB of the fixture, as root.
external_db() {
  export ROSDDNS_DATABASE_TYPE=external ROSDDNS_DATABASE_AUTH_TYPE=root
  export ROSDDNS_DATABASE_ENDPOINT="ws://127.0.0.1:${SURREALDB_PORT:-8000}"
  export ROSDDNS_DATABASE_USER=root ROSDDNS_DATABASE_PASSWORD=password
  export ROSDDNS_DATABASE_NAMESPACE=e2e ROSDDNS_DATABASE_NAME="$1"
}
