# Shared parser for inert deployment settings

declare -A DEPLOYMENT_CONFIG=()

DEPLOYMENT_CONFIG_ALLOWED_KEYS=(
  DEPLOYMENT_API_ENV_FILE
  DEPLOYMENT_API_IMAGE
  DEPLOYMENT_API_MIGRATOR_DATABASE_URL_FILE
  DEPLOYMENT_API_REPLICAS
  DEPLOYMENT_COMPOSE_FILE
  DEPLOYMENT_NETWORK
  DEPLOYMENT_PROJECT_NAME
  DEPLOYMENT_SLUG
  DEPLOYMENT_WEB_ENV_FILE
  DEPLOYMENT_WEB_HOST_PORT
  DEPLOYMENT_WEB_IMAGE
  DEPLOYMENT_WEB_ROLLBACK_IMAGE_PREFIX
)

deployment_config_load() {
  local config_file="${1:-}"
  shift || true

  if [[ -z "$config_file" || ! -f "$config_file" || -L "$config_file" || ! -r "$config_file" ]]; then
    echo "Deployment configuration must be a readable regular file" >&2
    return 1
  fi

  local -A allowed_keys=() seen_keys=()
  local key line value quote
  local line_number=0

  for key in "$@"; do
    [[ "$key" =~ ^DEPLOYMENT_[A-Z0-9_]+$ ]] || {
      echo "Invalid deployment configuration allowlist" >&2
      return 1
    }
    allowed_keys["$key"]=1
  done

  DEPLOYMENT_CONFIG=()
  while IFS= read -r line || [[ -n "$line" ]]; do
    ((line_number += 1))
    line="${line%$'\r'}"

    [[ -z "${line//[[:space:]]/}" || "$line" =~ ^[[:space:]]*# ]] && continue

    if [[ ! "$line" =~ ^([A-Z][A-Z0-9_]*)=(.*)$ ]]; then
      echo "Malformed deployment configuration at line $line_number" >&2
      return 1
    fi

    key="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"

    if [[ -z "${allowed_keys[$key]+present}" ]]; then
      echo "Unknown deployment configuration key at line $line_number: $key" >&2
      return 1
    fi
    if [[ -n "${seen_keys[$key]+present}" ]]; then
      echo "Duplicate deployment configuration key at line $line_number: $key" >&2
      return 1
    fi
    seen_keys["$key"]=1

    if [[ "${value:0:1}" == '"' || "${value:0:1}" == "'" ]]; then
      quote="${value:0:1}"
      if [[ ${#value} -lt 2 || "${value: -1}" != "$quote" ]]; then
        echo "Malformed quoted deployment value at line $line_number" >&2
        return 1
      fi
      value="${value:1:${#value}-2}"
      if [[ "$value" == *"$quote"* ]]; then
        echo "Malformed quoted deployment value at line $line_number" >&2
        return 1
      fi
    elif [[ "$value" == *'"'* || "$value" == *"'"* ]]; then
      echo "Malformed quoted deployment value at line $line_number" >&2
      return 1
    fi

    DEPLOYMENT_CONFIG["$key"]="$value"
  done < "$config_file"
}
