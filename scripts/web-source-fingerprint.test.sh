#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
TEMP_ROOT="$(mktemp -d)"
trap 'rm -rf -- "$TEMP_ROOT"' EXIT

copy_build_inputs() {
  mkdir -p "$TEMP_ROOT/apps/web" "$TEMP_ROOT/scripts"
  cp "$REPO_ROOT/Containerfile.web" "$TEMP_ROOT/Containerfile.web"
  cp "$REPO_ROOT/scripts/web-source-fingerprint" "$TEMP_ROOT/scripts/web-source-fingerprint"
  cp "$REPO_ROOT/package.json" "$TEMP_ROOT/package.json"
  cp "$REPO_ROOT/pnpm-lock.yaml" "$TEMP_ROOT/pnpm-lock.yaml"
  cp "$REPO_ROOT/pnpm-workspace.yaml" "$TEMP_ROOT/pnpm-workspace.yaml"
  cp "$REPO_ROOT/apps/web/package.json" "$TEMP_ROOT/apps/web/package.json"
  cp "$REPO_ROOT/apps/web/nuxt.config.ts" "$TEMP_ROOT/apps/web/nuxt.config.ts"
  cp "$REPO_ROOT/apps/web/app.config.ts" "$TEMP_ROOT/apps/web/app.config.ts"
  cp "$REPO_ROOT/apps/web/tsconfig.json" "$TEMP_ROOT/apps/web/tsconfig.json"
  cp "$REPO_ROOT/apps/web/eslint.config.mjs" "$TEMP_ROOT/apps/web/eslint.config.mjs"
  cp "$REPO_ROOT/apps/web/app.vue" "$TEMP_ROOT/apps/web/app.vue"

  for directory in \
    app assets components composables i18n layouts middleware pages plugins public server test types utils; do
    cp -a "$REPO_ROOT/apps/web/$directory" "$TEMP_ROOT/apps/web/$directory"
  done
}

copy_build_inputs

expected="$(bash "$REPO_ROOT/scripts/web-source-fingerprint" "$REPO_ROOT")"
repeat="$(bash "$REPO_ROOT/scripts/web-source-fingerprint" "$REPO_ROOT")"
[[ "$expected" == "$repeat" ]]
[[ "$expected" =~ ^[0-9a-f]{64}$ ]]

relevant_before="$(bash "$REPO_ROOT/scripts/web-source-fingerprint" "$TEMP_ROOT")"
printf '\n<!-- deterministic fingerprint test change -->\n' >> "$TEMP_ROOT/apps/web/app.vue"
relevant_after="$(bash "$REPO_ROOT/scripts/web-source-fingerprint" "$TEMP_ROOT")"
[[ "$relevant_before" != "$relevant_after" ]]

mkdir -p "$TEMP_ROOT/apps/web/node_modules"
printf 'excluded dependency content\n' > "$TEMP_ROOT/apps/web/node_modules/provenance-test.txt"
excluded_after="$(bash "$REPO_ROOT/scripts/web-source-fingerprint" "$TEMP_ROOT")"
[[ "$relevant_after" == "$excluded_after" ]]

rg -q 'LABEL app\.web-source-fingerprint="\$WEB_SOURCE_FINGERPRINT"' "$REPO_ROOT/Containerfile.web"
rg -q 'app\.web-source-fingerprint' "$REPO_ROOT/scripts/deploy-atlas-auth"

echo "Web source fingerprint tests passed: $expected"
