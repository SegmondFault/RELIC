#!/usr/bin/env bash
# Build a disposable RELIC database for tests: roles, schema v1, access
# policy, then every migration that applies on top of the consolidated schema.
#
# Usage: setup-disposable-db.sh <superuser connection URI without database>
#   e.g. setup-disposable-db.sh postgresql://postgres:postgres@127.0.0.1:55432
#
# Never point this at a real server: it drops and recreates the `relic`
# database and resets the relic_app, relic_worker and relic_auditor passwords
# to RELIC_TEST_APP_PASSWORD, RELIC_TEST_WORKER_PASSWORD and
# RELIC_TEST_AUDITOR_PASSWORD.
#
# Guard: the database it creates carries a marker comment, and an existing
# `relic` database without that marker (a real one) is never dropped: the
# script refuses to run at all, so the role passwords stay untouched as well.

set -euo pipefail

if (( $# != 1 )); then
    echo "usage: $0 <superuser-uri>" >&2
    exit 2
fi

superuser_uri="$1"
app_password="${RELIC_TEST_APP_PASSWORD:-relic-test-only}"
worker_password="${RELIC_TEST_WORKER_PASSWORD:-relic-test-only}"
auditor_password="${RELIC_TEST_AUDITOR_PASSWORD:-relic-test-only}"
repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

psql_super() {
    psql --no-psqlrc -X -v ON_ERROR_STOP=1 -q "$@"
}

marker="disposable RELIC test database (database/tests/setup-disposable-db.sh)"

state="$(psql_super -At -v marker="$marker" "$superuser_uri/postgres" <<'SQL'
SELECT CASE
    WHEN NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'relic') THEN 'absent'
    WHEN (SELECT shobj_description(oid, 'pg_database') FROM pg_database
           WHERE datname = 'relic') = :'marker' THEN 'disposable'
    ELSE 'real'
END;
SQL
)"
if [[ "$state" != absent && "$state" != disposable ]]; then
    echo "refusing: this server has a 'relic' database that this script did not create," >&2
    echo "and it would be dropped. Use a separate, disposable PostgreSQL server." >&2
    exit 1
fi

psql_super "$superuser_uri/postgres" <<SQL
DROP DATABASE IF EXISTS relic WITH (FORCE);
DO \$\$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relic_owner') THEN
        CREATE ROLE relic_owner NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relic_app') THEN
        CREATE ROLE relic_app LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relic_worker') THEN
        CREATE ROLE relic_worker LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'relic_auditor') THEN
        CREATE ROLE relic_auditor LOGIN;
    END IF;
END
\$\$;
ALTER ROLE relic_app PASSWORD '$app_password';
ALTER ROLE relic_worker LOGIN PASSWORD '$worker_password';
ALTER ROLE relic_auditor LOGIN PASSWORD '$auditor_password';
CREATE DATABASE relic OWNER relic_owner;
COMMENT ON DATABASE relic IS '$marker';
SQL

PGOPTIONS="-c role=relic_owner" psql_super "$superuser_uri/relic" \
    -f "$repo_dir/database/relic-schema-v1.sql"
psql_super "$superuser_uri/relic" -f "$repo_dir/database/relic-access-v1.sql"

# Migrations 002-007 and 012 are already folded into relic-schema-v1.sql. The glob
# sorts by name, i.e. by number. (Not `0{08..99}`: the bash 3.2 that macOS
# ships does not zero-pad brace ranges, and would silently skip 008.)
for migration in "$repo_dir"/database/migrations/[0-9][0-9][0-9]-*.sql; do
    number="$(basename "$migration")"
    (( 10#${number%%-*} >= 8 )) || continue
    [[ "${number%%-*}" != 012 ]] || continue
    psql_super "$superuser_uri/relic" -f "$migration"
done

echo "Disposable RELIC database ready."
