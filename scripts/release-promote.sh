#!/usr/bin/env bash
# Promote a verified multi-arch image digest to a version tag and :latest.
#
# Guarantees (fail closed):
#   - both tags resolve to the exact candidate digest
#   - the index includes linux/amd64 and linux/arm64
#
# `docker buildx imagetools create` has been observed to exit 255 after a
# successful push (progress/printer teardown). Tag verification is therefore
# the success gate; a non-zero create exit is only fatal when verification fails.
#
# Usage:
#   ./scripts/release-promote.sh <image> <tag> <digest>
#
# Env (optional):
#   RELEASE_PROMOTE_MAX_ATTEMPTS  default 10
#   RELEASE_PROMOTE_RETRY_SLEEP   seconds between inspect retries (default 2)
#
# Sourced by scripts/release-promote_test.sh for unit tests.

set -euo pipefail

digest_from_manifest_json() {
  # Prefer jq; fall back to python3 so unit tests work without jq.
  if command -v jq >/dev/null 2>&1; then
    jq -r '.digest // empty'
  else
    python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("digest") or "")'
  fi
}

platform_set_from_manifest_json() {
  if command -v jq >/dev/null 2>&1; then
    jq -r '.manifests[]? | select(.platform.os != null and .platform.architecture != null) | "\(.platform.os)/\(.platform.architecture)"' | sort -u
  else
    python3 -c '
import json,sys
d=json.load(sys.stdin)
plats=set()
for m in d.get("manifests") or []:
  p=m.get("platform") or {}
  os_=p.get("os"); arch=p.get("architecture")
  if os_ and arch:
    plats.add(f"{os_}/{arch}")
print("\n".join(sorted(plats)))
'
  fi
}

assert_manifest_matches() {
  local want_digest="$1"
  local json got plats
  json="$(cat)"
  got="$(printf '%s' "${json}" | digest_from_manifest_json)"
  if [[ -z "${got}" ]]; then
    echo "missing digest in imagetools Manifest JSON" >&2
    return 1
  fi
  if [[ "${got}" != "${want_digest}" ]]; then
    echo "digest mismatch: got ${got} want ${want_digest}" >&2
    return 1
  fi
  plats="$(printf '%s' "${json}" | platform_set_from_manifest_json)"
  if ! printf '%s\n' "${plats}" | grep -qx 'linux/amd64'; then
    echo "manifest missing platform linux/amd64" >&2
    return 1
  fi
  if ! printf '%s\n' "${plats}" | grep -qx 'linux/arm64'; then
    echo "manifest missing platform linux/arm64" >&2
    return 1
  fi
  return 0
}

default_inspect_manifest() {
  local ref="$1"
  docker buildx imagetools inspect --format '{{json .Manifest}}' "${ref}"
}

default_create() {
  docker buildx imagetools create "$@"
}

verify_ref_digest() {
  local ref="$1"
  local want_digest="$2"
  local inspect_cmd="${3:-default_inspect_manifest}"
  local max_attempts="${RELEASE_PROMOTE_MAX_ATTEMPTS:-10}"
  local sleep_s="${RELEASE_PROMOTE_RETRY_SLEEP:-2}"
  local attempt json irc assert_err arc errf

  errf="$(mktemp)"
  for attempt in $(seq 1 "${max_attempts}"); do
    : >"${errf}"
    set +e
    json="$("${inspect_cmd}" "${ref}" 2>"${errf}")"
    irc=$?
    set -e
    if [[ -s "${errf}" ]]; then
      echo "inspect ${ref} stderr (attempt ${attempt}/${max_attempts}):" >&2
      cat "${errf}" >&2
    fi
    if [[ "${irc}" -eq 0 && -n "${json}" ]]; then
      set +e
      assert_err="$(printf '%s' "${json}" | assert_manifest_matches "${want_digest}" 2>&1)"
      arc=$?
      set -e
      if [[ "${arc}" -eq 0 ]]; then
        rm -f "${errf}"
        echo "verified ${ref} -> ${want_digest} (attempt ${attempt}/${max_attempts})"
        return 0
      fi
      echo "manifest check failed (attempt ${attempt}/${max_attempts}): ${assert_err}" >&2
    else
      echo "inspect ${ref} failed (attempt ${attempt}/${max_attempts}, exit ${irc})" >&2
    fi
    if [[ "${attempt}" -lt "${max_attempts}" ]]; then
      sleep "${sleep_s}"
    fi
  done
  rm -f "${errf}"
  echo "failed to verify ${ref} resolves to ${want_digest} with linux/amd64+linux/arm64" >&2
  # One final inspect for diagnostics (best-effort).
  "${inspect_cmd}" "${ref}" >&2 || true
  return 1
}

promote_image() {
  local image="$1"
  local tag="$2"
  local digest="$3"
  local create_cmd="${4:-default_create}"
  local inspect_cmd="${5:-default_inspect_manifest}"
  local ref="${image}@${digest}"
  local create_rc=0

  if [[ -z "${image}" || -z "${tag}" || -z "${digest}" ]]; then
    echo "usage: release-promote.sh <image> <tag> <digest>" >&2
    return 2
  fi
  if [[ "${digest}" != sha256:* ]]; then
    echo "digest must start with sha256:, got: ${digest}" >&2
    return 2
  fi

  set +e
  "${create_cmd}" -t "${image}:${tag}" -t "${image}:latest" "${ref}"
  create_rc=$?
  set -e

  if [[ "${create_rc}" -ne 0 ]]; then
    echo "warning: imagetools create exited ${create_rc}; continuing to verify tags (known spurious non-zero after successful push)" >&2
  fi

  echo "candidate=${digest}"
  verify_ref_digest "${image}:${tag}" "${digest}" "${inspect_cmd}"
  verify_ref_digest "${image}:latest" "${digest}" "${inspect_cmd}"
  echo "promoted ${ref} -> ${image}:${tag} and ${image}:latest"
}

# Only run main when executed, not when sourced by tests.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  promote_image "${1:-}" "${2:-}" "${3:-}"
fi
