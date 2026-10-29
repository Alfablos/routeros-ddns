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
