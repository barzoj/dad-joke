#!/usr/bin/env bash
# Set server.json "version" from a release tag (v1.2.3 → 1.2.3).
#
# The committed server.json keeps a template version (0.0.0). Release publish
# rewrites it from the git tag so the registry version cannot drift from the tag.
#
# Usage:
#   ./scripts/mcp-server-json-version.sh <tag-or-version> [in.json] [out.json]
#
# Env (optional):
#   MCP_SERVER_JSON_IN   default: server.json (repo root relative to cwd)
#   MCP_SERVER_JSON_OUT  default: overwrite input (or stdout path if set)
#
# Exit non-zero on missing/malformed tag. Prints the resulting version to stdout
# when OUT is omitted and we rewrite in place (also echoes version on success).

set -euo pipefail

usage() {
  echo "usage: $0 <tag-or-version> [in.json] [out.json]" >&2
  echo "  tag must be vMAJOR.MINOR.PATCH with optional -prerelease / +build" >&2
  exit 2
}

tag_to_version() {
  local raw="$1"
  if [[ -z "${raw}" ]]; then
    echo "mcp-server-json-version: empty tag" >&2
    return 1
  fi
  local v="${raw}"
  if [[ "${v}" == v* ]]; then
    v="${v#v}"
  fi
  # Reject empty, the committed template marker, and obvious ranges.
  if [[ -z "${v}" || "${v}" == "0.0.0" ]]; then
    echo "mcp-server-json-version: malformed or forbidden version from tag '${raw}' → '${v}'" >&2
    return 1
  fi
  case "${v}" in
    '^'*|'~'*|'>'*|'<'*'|'='*'|*'*'*)
      echo "mcp-server-json-version: malformed or forbidden version from tag '${raw}' → '${v}'" >&2
      return 1
      ;;
  esac
  # Strict SemVer 2.0.0 core (no leading zeros) + optional -prerelease / +build.
  # A fourth numeric segment (1.2.3.4) or leading zeros (01.2.3) must fail — the
  # MCP Registry sorts with semver and treats unparseable versions as latest.
  # See https://semver.org/#is-v123-a-semantic-version
  if ! [[ "${v}" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+([0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*))?$ ]]; then
    echo "mcp-server-json-version: malformed version from tag '${raw}' → '${v}'" >&2
    return 1
  fi
  printf '%s\n' "${v}"
}

set_server_json_version() {
  local version="$1"
  local in_path="$2"
  local out_path="$3"
  if [[ ! -f "${in_path}" ]]; then
    echo "mcp-server-json-version: missing input ${in_path}" >&2
    return 1
  fi
  local tmp
  tmp="$(mktemp)"
  if command -v jq >/dev/null 2>&1; then
    jq --arg v "${version}" '.version = $v' "${in_path}" >"${tmp}"
  else
    python3 - "${in_path}" "${version}" "${tmp}" <<'PY'
import json, sys
path, ver, out = sys.argv[1], sys.argv[2], sys.argv[3]
with open(path, encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict):
    raise SystemExit("server.json root must be an object")
data["version"] = ver
with open(out, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
  fi
  mv "${tmp}" "${out_path}"
}

# Sourced by scripts/mcp-server-json-version_test.sh — skip main when sourced.
if [[ "${BASH_SOURCE[0]}" != "${0}" ]]; then
  return 0 2>/dev/null || true
fi

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
fi
if [[ $# -lt 1 || $# -gt 3 ]]; then
  usage
fi

TAG="$1"
IN_PATH="${2:-${MCP_SERVER_JSON_IN:-server.json}}"
OUT_PATH="${3:-${MCP_SERVER_JSON_OUT:-${IN_PATH}}}"

VERSION="$(tag_to_version "${TAG}")"
set_server_json_version "${VERSION}" "${IN_PATH}" "${OUT_PATH}"
printf '%s\n' "${VERSION}"
