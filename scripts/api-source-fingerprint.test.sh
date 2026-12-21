#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
TEMP_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$TEMP_ROOT"' EXIT

copy_build_inputs() {
  mkdir -p "$TEMP_ROOT/apps/api" "$TEMP_ROOT/scripts"
  cp "$REPO_ROOT/Containerfile.api" "$TEMP_ROOT/Containerfile.api"
  cp "$REPO_ROOT/scripts/api-source-fingerprint" "$TEMP_ROOT/scripts/api-source-fingerprint"
  cp "$REPO_ROOT/apps/api/Cargo.toml" "$TEMP_ROOT/apps/api/Cargo.toml"
  cp "$REPO_ROOT/apps/api/Cargo.lock" "$TEMP_ROOT/apps/api/Cargo.lock"
  cp -a "$REPO_ROOT/apps/api/src" "$TEMP_ROOT/apps/api/src"
  cp -a "$REPO_ROOT/apps/api/migrations" "$TEMP_ROOT/apps/api/migrations"
}

copy_build_inputs

expected="$(bash "$REPO_ROOT/scripts/api-source-fingerprint" "$REPO_ROOT")"
repeat="$(bash "$REPO_ROOT/scripts/api-source-fingerprint" "$REPO_ROOT")"
[[ "$expected" == "$repeat" ]]
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]

relevant_before="$(bash "$REPO_ROOT/scripts/api-source-fingerprint" "$TEMP_ROOT")"
printf '\n// deterministic fingerprint test change\n' >> "$TEMP_ROOT/apps/api/src/main.rs"
relevant_after="$(bash "$REPO_ROOT/scripts/api-source-fingerprint" "$TEMP_ROOT")"
[[ "$relevant_before" != "$relevant_after" ]]

mkdir -p "$TEMP_ROOT/apps/api/schema"
printf 'excluded test/schema content\n' > "$TEMP_ROOT/apps/api/schema/provenance-test.sql"
excluded_after="$(bash "$REPO_ROOT/scripts/api-source-fingerprint" "$TEMP_ROOT")"
[[ "$relevant_after" == "$excluded_after" ]]

label_key='app.api-source-fingerprint'
grep -Fq "LABEL ${label_key}=\"\$API_SOURCE_FINGERPRINT\"" "$REPO_ROOT/Containerfile.api"
grep -Fq "\"${label_key}\"" "$REPO_ROOT/scripts/deploy-atlas-auth"

echo "API source fingerprint tests passed: $expected"
