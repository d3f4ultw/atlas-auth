#!/usr/bin/env bash
# =============================================================================
# init.sh — AuthServer PostgreSQL schema initializer
# =============================================================================
# Applies all 0*.sql files in glob order against an empty (or already
# initialized) PostgreSQL database. Every SQL file is idempotent, so
# this script is safe to re-run.
#
# Usage:
#   ./init.sh "postgres://user:pass@host:5432/dbname"
#   DATABASE_URL="postgres://..." ./init.sh
#
# Requirements:
#   - PostgreSQL 15+ with an empty database already created
#   - `psql` client available on PATH
#   - The database user must have CREATE TABLE / CREATE INDEX privileges
# =============================================================================

set -euo pipefail

# Resolve DATABASE_URL: first CLI arg, then env var.
DATABASE_URL="${1:-${DATABASE_URL:-}}"

if [ -z "$DATABASE_URL" ]; then
    echo "ERROR: DATABASE_URL is not set." >&2
    echo "" >&2
    echo "Usage:" >&2
    echo "  ./init.sh \"postgres://user:pass@host:5432/dbname\"" >&2
    echo "  DATABASE_URL=\"postgres://...\" ./init.sh" >&2
    exit 1
fi

# Directory containing this script.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> AuthServer schema initialization"
DB_DISPLAY="$(printf '%s' "$DATABASE_URL" | sed -E 's#(postgres(ql)?://)[^:@/]+:[^@/]+@#\1***@#')"
echo "    Database: $DB_DISPLAY"

shopt -s nullglob
SQL_FILES=("$SCRIPT_DIR"/0*.sql)

if [ ${#SQL_FILES[@]} -eq 0 ]; then
    echo "ERROR: No 0*.sql files found in $SCRIPT_DIR" >&2
    exit 1
fi

FAILED=0
for file in "${SQL_FILES[@]}"; do
    base="$(basename "$file")"
    echo -n "    Applying $base ... "
    if output="$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 --single-transaction -f "$file" 2>&1)"; then
        echo "OK"
    else
        echo "FAILED"
        printf '%s\n' "$output" >&2
        FAILED=1
        break
    fi
done

if [ "$FAILED" -eq 0 ]; then
    echo "==> Schema initialization complete."
    exit 0
else
    echo "ERROR: Schema initialization failed. See output above for details." >&2
    exit 1
fi
