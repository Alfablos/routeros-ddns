#!/bin/sh
# Local Docker Compose fixture only. Requires curl and jq.
# ROSDDNS_DATABASE_NAMESPACE and ROSDDNS_DATABASE_NAME default to src/db.rs's ddns/ddns.
set -eu

namespace=${ROSDDNS_DATABASE_NAMESPACE-ddns}
database=${ROSDDNS_DATABASE_NAME-ddns}
port=${SURREALDB_PORT:-8000}

# Keep interpolated SurrealQL identifiers safe; backticks also allow hyphens.
for name in "$namespace" "$database"; do
  case "$name" in
    ''|*[!a-zA-Z0-9_-]*)
      printf '%s\n' 'Namespace/database names must contain only letters, digits, underscores or hyphens.' >&2
      exit 1
      ;;
  esac
done

response=$(curl --fail-with-body --silent --show-error \
  --user root:password \
  --header 'Accept: application/json' \
  --header 'Content-Type: text/plain' \
  --data-binary @- "http://127.0.0.1:$port/sql" <<SQL
BEGIN TRANSACTION;
DEFINE NAMESPACE IF NOT EXISTS \`$namespace\`;
USE NS \`$namespace\`;
DEFINE DATABASE IF NOT EXISTS \`$database\`;
USE DB \`$database\`;
DEFINE USER IF NOT EXISTS ns_user ON NAMESPACE PASSWORD 'password' ROLES OWNER;
DEFINE USER IF NOT EXISTS db_user ON DATABASE PASSWORD 'password' ROLES OWNER;
COMMIT TRANSACTION;
SQL
)
# The SQL endpoint can return HTTP 200 even when a statement fails.
if ! printf '%s\n' "$response" | jq -e \
  'type == "array" and length > 0 and all(.[]; .status == "OK")' >/dev/null; then
  printf '%s\n' "$response" >&2
  exit 1
fi

printf 'Ready: namespace=%s database=%s\n' "$namespace" "$database"
printf '%s\n' 'Auth users: root (root), ns_user (namespace), db_user (database); password=password.'
