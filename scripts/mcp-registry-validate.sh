#!/usr/bin/env bash
# Validate repo-root server.json against the pinned official MCP Registry schema
# and (optionally) the pinned mcp-publisher binary.
#
# Pins (bump deliberately; do not use releases/latest):
#   MCP_SERVER_SCHEMA_URL / MCP_SERVER_SCHEMA_SHA256
#   MCP_PUBLISHER_VERSION
#
# Usage:
#   ./scripts/mcp-registry-validate.sh
#   ./scripts/mcp-registry-validate.sh /path/to/server.json
#
# Env:
#   MCP_REGISTRY_SKIP_PUBLISHER=1  — schema checks only (no download of mcp-publisher)
#   MCP_REGISTRY_WORKDIR          — scratch dir (default: mktemp)

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Pinned schema (https://modelcontextprotocol.io/registry/quickstart).
MCP_SERVER_SCHEMA_URL="${MCP_SERVER_SCHEMA_URL:-https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json}"
MCP_SERVER_SCHEMA_SHA256="${MCP_SERVER_SCHEMA_SHA256:-3fba09590c99f61735d234822279f4223fab9e300c0a81e81c91ab62a4114de0}"

# Pinned publisher (GitHub Actions OIDC publish uses the same tag).
MCP_PUBLISHER_VERSION="${MCP_PUBLISHER_VERSION:-v1.8.26}"

SERVER_JSON="${1:-${ROOT}/server.json}"
WORKDIR="${MCP_REGISTRY_WORKDIR:-}"
CLEANUP_WORKDIR=0
if [[ -z "${WORKDIR}" ]]; then
  WORKDIR="$(mktemp -d)"
  CLEANUP_WORKDIR=1
fi
cleanup() {
  if [[ "${CLEANUP_WORKDIR}" -eq 1 ]]; then
    rm -rf "${WORKDIR}"
  fi
}
trap cleanup EXIT

if [[ ! -f "${SERVER_JSON}" ]]; then
  echo "mcp-registry-validate: missing ${SERVER_JSON}" >&2
  exit 1
fi

# 1) $schema field must match the pin (no silent drift to another schema date).
SCHEMA_FIELD="$(python3 - "${SERVER_JSON}" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    data = json.load(f)
print(data.get("$schema") or "")
PY
)"
if [[ "${SCHEMA_FIELD}" != "${MCP_SERVER_SCHEMA_URL}" ]]; then
  echo "mcp-registry-validate: server.json \$schema mismatch" >&2
  echo "  got:  ${SCHEMA_FIELD}" >&2
  echo "  want: ${MCP_SERVER_SCHEMA_URL}" >&2
  exit 1
fi

# 2) Download schema and verify SHA-256.
SCHEMA_PATH="${WORKDIR}/server.schema.json"
curl --fail --location --silent --show-error --output "${SCHEMA_PATH}" "${MCP_SERVER_SCHEMA_URL}"
GOT_SHA="$(sha256sum "${SCHEMA_PATH}" | awk '{print $1}')"
if [[ "${GOT_SHA}" != "${MCP_SERVER_SCHEMA_SHA256}" ]]; then
  echo "mcp-registry-validate: schema SHA-256 mismatch for ${MCP_SERVER_SCHEMA_URL}" >&2
  echo "  got:  ${GOT_SHA}" >&2
  echo "  want: ${MCP_SERVER_SCHEMA_SHA256}" >&2
  exit 1
fi

# 3) Structural required fields + remote shape (stdlib only; full draft-07 via publisher).
python3 - "${SERVER_JSON}" "${MCP_SERVER_SCHEMA_URL}" <<'PY'
import json, sys
path, schema_url = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as f:
    data = json.load(f)
errs = []
if data.get("$schema") != schema_url:
    errs.append("$schema")
for key in ("name", "description", "version", "remotes"):
    if key not in data:
        errs.append(f"missing {key}")
if data.get("name") != "io.github.barzoj/dad-joke":
    errs.append(f"name={data.get('name')!r}")
desc = data.get("description") or ""
if not (1 <= len(desc) <= 100):
    errs.append(f"description length {len(desc)}")
repo = data.get("repository") or {}
if repo.get("url") != "https://github.com/barzoj/dad-joke" or repo.get("source") != "github":
    errs.append(f"repository={repo!r}")
if data.get("websiteUrl") != "https://github.com/barzoj/dad-joke":
    errs.append(f"websiteUrl={data.get('websiteUrl')!r}")
remotes = data.get("remotes")
if not isinstance(remotes, list) or len(remotes) != 1:
    errs.append("remotes length")
else:
    r0 = remotes[0]
    if r0.get("type") != "streamable-http":
        errs.append("remote type")
    if r0.get("url") != "https://dj.barzoj.co/mcp":
        errs.append(f"remote url={r0.get('url')!r}")
    headers = r0.get("headers") or []
    auth = next((h for h in headers if h.get("name") == "Authorization"), None)
    if not auth:
        errs.append("Authorization header missing")
    else:
        if auth.get("isSecret") is not True:
            errs.append("Authorization isSecret")
        if auth.get("isRequired") is not False:
            errs.append("Authorization isRequired should be false (OAuth primary)")
if errs:
    raise SystemExit("mcp-registry-validate structural errors: " + "; ".join(errs))
print("structural ok")
PY

# 4) Official publisher validate (exhaustive schema + semantic rules).
if [[ "${MCP_REGISTRY_SKIP_PUBLISHER:-}" == "1" ]]; then
  echo "mcp-registry-validate: skipped mcp-publisher (MCP_REGISTRY_SKIP_PUBLISHER=1)"
  echo "mcp-registry-validate passed (schema pin + structural)"
  exit 0
fi

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
archive="mcp-publisher_${os}_${arch}.tar.gz"
base_url="https://github.com/modelcontextprotocol/registry/releases/download/${MCP_PUBLISHER_VERSION}"
curl --fail --location --silent --show-error --output "${WORKDIR}/${archive}" "${base_url}/${archive}"
curl --fail --location --silent --show-error --output "${WORKDIR}/${archive}.sigstore.json" "${base_url}/${archive}.sigstore.json"

if command -v cosign >/dev/null 2>&1; then
  cosign verify-blob \
    --bundle "${WORKDIR}/${archive}.sigstore.json" \
    --certificate-identity "https://github.com/modelcontextprotocol/registry/.github/workflows/release.yml@refs/tags/${MCP_PUBLISHER_VERSION}" \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    "${WORKDIR}/${archive}"
else
  echo "mcp-registry-validate: cosign not found; refusing to run unverified mcp-publisher" >&2
  echo "  install cosign, or set MCP_REGISTRY_SKIP_PUBLISHER=1 for structural-only checks" >&2
  exit 1
fi

tar -xzf "${WORKDIR}/${archive}" -C "${WORKDIR}" mcp-publisher
chmod +x "${WORKDIR}/mcp-publisher"
"${WORKDIR}/mcp-publisher" validate "${SERVER_JSON}"

echo "mcp-registry-validate passed (schema ${MCP_SERVER_SCHEMA_URL}, publisher ${MCP_PUBLISHER_VERSION})"
