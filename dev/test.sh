#!/usr/bin/env bash
set -euo pipefail
umask 077

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
mkdir -p var
VULNOPS_TEST_ROOT="$(mktemp -d "$root/var/test.XXXXXXXX")"
export VULNOPS_TEST_ROOT
mkdir -p "$VULNOPS_TEST_ROOT"/{run,tmp}
printf '%s\n' 'VulnOps Community disposable test cluster' > "$VULNOPS_TEST_ROOT/test-root"
export TMPDIR="$VULNOPS_TEST_ROOT/tmp"
pgbin="${PGBIN:-$(pg_config --bindir)}"
export APP_ENV=development APP_MODE=standard DEPLOYMENT_MODE=saas TENANT_MODE=multi SQL_ECHO=false
export DATABASE_URL="postgresql://vulnops_test@/vulnops_test?host=$VULNOPS_TEST_ROOT/run"
export TEST_DATABASE_URL="$DATABASE_URL"
export CELERY_BROKER_URL="redis+socket://$VULNOPS_TEST_ROOT/run/redis.sock?virtual_host=1"
export CELERY_RESULT_BACKEND="$CELERY_BROKER_URL"
export JWT_SECRET="$(openssl rand -hex 32)"
export ENCRYPTION_KEY="$(openssl rand -hex 32)"
export APP_ROOT="$VULNOPS_TEST_ROOT" AUDIT_LOG_FILE="$VULNOPS_TEST_ROOT/audit.log"
export UPLOAD_DIR="$VULNOPS_TEST_ROOT/uploads" NOTES_DIR="$VULNOPS_TEST_ROOT/notes"
export SCRIPTS_DIR="$VULNOPS_TEST_ROOT/historical-scripts" BACKUP_DIR="$VULNOPS_TEST_ROOT/backups"
export VM_STAGING_DIR="$VULNOPS_TEST_ROOT/staging" BEAT_SCHEDULE_FILE="$VULNOPS_TEST_ROOT/beat"
mkdir -p "$UPLOAD_DIR" "$NOTES_DIR" "$SCRIPTS_DIR" "$BACKUP_DIR" "$VM_STAGING_DIR"

if [[ "${1:-}" == --unit ]]; then
    shift
    export VULNOPS_UNIT_TESTS=1
else
    # Ignore libpq environment defaults supplied by the invoking shell.
    unset PGHOST PGHOSTADDR PGPORT PGSERVICE PGSERVICEFILE PGUSER PGDATABASE PGPASSWORD PGOPTIONS
    export PGHOST="$VULNOPS_TEST_ROOT/run" PGUSER=vulnops_test PGPORT=5432
    cleanup() {
        redis-cli -s "$VULNOPS_TEST_ROOT/run/redis.sock" shutdown nosave >/dev/null 2>&1 || true
        "$pgbin/pg_ctl" -D "$VULNOPS_TEST_ROOT/postgres" -m fast -w stop >/dev/null 2>&1 || true
    }
    trap cleanup EXIT
    "$pgbin/initdb" -D "$VULNOPS_TEST_ROOT/postgres" -U vulnops_test -A trust --encoding=UTF8 --no-locale > "$VULNOPS_TEST_ROOT/initdb.log"
    "$pgbin/pg_ctl" -D "$VULNOPS_TEST_ROOT/postgres" -l "$VULNOPS_TEST_ROOT/postgres.log" \
        -o "-c listen_addresses='' -c unix_socket_directories='$PGHOST' -c unix_socket_permissions=0700" -w start
    "$pgbin/createdb" vulnops_test
    "$pgbin/createdb" vulnops_migtest
    redis-server --port 0 --unixsocket "$PGHOST/redis.sock" --unixsocketperm 700 \
        --save "" --appendonly no --daemonize yes --pidfile "$VULNOPS_TEST_ROOT/redis.pid" \
        --logfile "$VULNOPS_TEST_ROOT/redis.log"
    redis-cli -s "$PGHOST/redis.sock" ping
fi

cd backend
"${PYTHON:-python3}" -m pytest "$@"
