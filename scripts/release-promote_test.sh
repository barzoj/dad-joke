#!/usr/bin/env bash
# Self-test for scripts/release-promote.sh (bats-free).
# Covers: digest extract; missing/mismatched digest; single-arch; retry-through-lag;
# create-255-with-good-verify; create-255-with-bad-verify (mismatch + single-arch).
#
# Usage: ./scripts/release-promote_test.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/release-promote.sh
source "${ROOT}/scripts/release-promote.sh"

PASS=0
FAIL=0

assert_fails_with() {
  local name="$1"
  local needle="$2"
  shift 2
  local out rc
  set +e
  out="$("$@" 2>&1)"
  rc=$?
  set -e
  if [[ "${rc}" -eq 0 ]]; then
    echo "FAIL: ${name}: expected non-zero exit" >&2
    echo "${out}" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  if ! printf '%s\n' "${out}" | grep -qF -- "${needle}"; then
    echo "FAIL: ${name}: expected output to contain: ${needle}" >&2
    echo "${out}" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  echo "ok: ${name}"
  PASS=$((PASS + 1))
}

assert_passes() {
  local name="$1"
  shift
  local out rc
  set +e
  out="$("$@" 2>&1)"
  rc=$?
  set -e
  if [[ "${rc}" -ne 0 ]]; then
    echo "FAIL: ${name}: expected exit 0" >&2
    echo "${out}" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  echo "ok: ${name}"
  PASS=$((PASS + 1))
}

assert_eq() {
  local name="$1"
  local got="$2"
  local want="$3"
  if [[ "${got}" != "${want}" ]]; then
    echo "FAIL: ${name}: got '${got}' want '${want}'" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  echo "ok: ${name}"
  PASS=$((PASS + 1))
}

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

WANT_DIGEST="sha256:7007b387ccd52bd42a050f2e8020e56e64622c9269bf7bbe257b326fe99daf19"

# Multi-arch index (shape matches buildx `{{json .Manifest}}`).
cat >"${TMP}/multiarch.json" <<EOF
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.index.v1+json",
  "digest": "${WANT_DIGEST}",
  "size": 855,
  "manifests": [
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 673,
      "platform": { "architecture": "amd64", "os": "linux" }
    },
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "size": 674,
      "platform": { "architecture": "arm64", "os": "linux" }
    }
  ]
}
EOF

# Missing top-level digest.
cat >"${TMP}/missing-digest.json" <<'EOF'
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.index.v1+json",
  "size": 200,
  "manifests": [
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 673,
      "platform": { "architecture": "amd64", "os": "linux" }
    },
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "size": 674,
      "platform": { "architecture": "arm64", "os": "linux" }
    }
  ]
}
EOF

# Wrong digest, platforms OK.
cat >"${TMP}/mismatched-digest.json" <<'EOF'
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.index.v1+json",
  "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "size": 855,
  "manifests": [
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 673,
      "platform": { "architecture": "amd64", "os": "linux" }
    },
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "size": 674,
      "platform": { "architecture": "arm64", "os": "linux" }
    }
  ]
}
EOF

# Single-arch index (amd64 only).
cat >"${TMP}/single-arch.json" <<EOF
{
  "schemaVersion": 2,
  "mediaType": "application/vnd.oci.image.index.v1+json",
  "digest": "${WANT_DIGEST}",
  "size": 400,
  "manifests": [
    {
      "mediaType": "application/vnd.oci.image.manifest.v1+json",
      "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "size": 673,
      "platform": { "architecture": "amd64", "os": "linux" }
    }
  ]
}
EOF

check_manifest_file() {
  local want="$1"
  local file="$2"
  assert_manifest_matches "${want}" <"${file}"
}

# --- digest_from_manifest_json ---
got="$(digest_from_manifest_json <"${TMP}/multiarch.json")"
assert_eq "digest_from_manifest_json extracts digest" "${got}" "${WANT_DIGEST}"

got="$(digest_from_manifest_json <"${TMP}/missing-digest.json")"
assert_eq "digest_from_manifest_json empty when missing" "${got}" ""

# --- assert_manifest_matches ---
assert_passes "multi-arch matching digest" \
  check_manifest_file "${WANT_DIGEST}" "${TMP}/multiarch.json"

assert_fails_with "missing digest" "missing digest" \
  check_manifest_file "${WANT_DIGEST}" "${TMP}/missing-digest.json"

assert_fails_with "mismatched digest" "digest mismatch" \
  check_manifest_file "${WANT_DIGEST}" "${TMP}/mismatched-digest.json"

assert_fails_with "single-arch missing arm64" "linux/arm64" \
  check_manifest_file "${WANT_DIGEST}" "${TMP}/single-arch.json"

# --- verify_ref_digest with a fake inspect command (registry lag + success) ---
ATTEMPTS_FILE="${TMP}/attempts"
: >"${ATTEMPTS_FILE}"

fake_inspect_laggy() {
  local ref="$1"
  local n
  n="$(wc -l <"${ATTEMPTS_FILE}" | tr -d ' ')"
  echo "attempt" >>"${ATTEMPTS_FILE}"
  if [[ "${n}" -lt 2 ]]; then
    # First two calls: wrong digest (propagation lag).
    cat "${TMP}/mismatched-digest.json"
    return 0
  fi
  cat "${TMP}/multiarch.json"
}

run_verify_laggy() {
  RELEASE_PROMOTE_MAX_ATTEMPTS=5 RELEASE_PROMOTE_RETRY_SLEEP=0 \
    verify_ref_digest "example.com/app:v1" "${WANT_DIGEST}" fake_inspect_laggy
}

assert_passes "verify_ref_digest retries through lag" run_verify_laggy

n="$(wc -l <"${ATTEMPTS_FILE}" | tr -d ' ')"
if [[ "${n}" -ge 3 ]]; then
  echo "ok: verify_ref_digest retried (${n} attempts)"
  PASS=$((PASS + 1))
else
  echo "FAIL: verify_ref_digest expected >=3 attempts, got ${n}" >&2
  FAIL=$((FAIL + 1))
fi

fake_inspect_always_wrong() {
  cat "${TMP}/mismatched-digest.json"
}

run_verify_always_wrong() {
  RELEASE_PROMOTE_MAX_ATTEMPTS=2 RELEASE_PROMOTE_RETRY_SLEEP=0 \
    verify_ref_digest "example.com/app:latest" "${WANT_DIGEST}" fake_inspect_always_wrong
}

assert_fails_with "verify_ref_digest exhausts retries on mismatch" "digest mismatch" \
  run_verify_always_wrong

# --- promote: create exit 255 must not fail when verify succeeds ---
fake_create_255() {
  echo "fake create: would tag $*" >&2
  return 255
}

fake_inspect_ok() {
  cat "${TMP}/multiarch.json"
}

run_promote_create_255() {
  RELEASE_PROMOTE_MAX_ATTEMPTS=2 RELEASE_PROMOTE_RETRY_SLEEP=0 \
    promote_image "example.com/app" "v1.2.3" "${WANT_DIGEST}" fake_create_255 fake_inspect_ok
}

assert_passes "promote tolerates create exit 255 when tags verify" run_promote_create_255

fake_create_ok() {
  return 0
}

fake_inspect_broken() {
  cat "${TMP}/single-arch.json"
}

run_promote_single_arch() {
  RELEASE_PROMOTE_MAX_ATTEMPTS=1 RELEASE_PROMOTE_RETRY_SLEEP=0 \
    promote_image "example.com/app" "v1.2.3" "${WANT_DIGEST}" fake_create_ok fake_inspect_broken
}

assert_fails_with "promote fails closed when platforms missing" "linux/arm64" \
  run_promote_single_arch

# --- create exit 255 must NOT mask a bad verify (fail closed) ---
fake_inspect_mismatch() {
  cat "${TMP}/mismatched-digest.json"
}

run_promote_create_255_mismatch() {
  RELEASE_PROMOTE_MAX_ATTEMPTS=1 RELEASE_PROMOTE_RETRY_SLEEP=0 \
    promote_image "example.com/app" "v1.2.3" "${WANT_DIGEST}" fake_create_255 fake_inspect_mismatch
}

assert_fails_with "create-255-with-bad-verify (mismatched digest)" "failed to verify" \
  run_promote_create_255_mismatch

fake_inspect_single_arch() {
  cat "${TMP}/single-arch.json"
}

run_promote_create_255_single_arch() {
  RELEASE_PROMOTE_MAX_ATTEMPTS=1 RELEASE_PROMOTE_RETRY_SLEEP=0 \
    promote_image "example.com/app" "v1.2.3" "${WANT_DIGEST}" fake_create_255 fake_inspect_single_arch
}

assert_fails_with "create-255-with-bad-verify (single-arch)" "failed to verify" \
  run_promote_create_255_single_arch

echo
echo "release-promote_test: ${PASS} passed, ${FAIL} failed"
if [[ "${FAIL}" -ne 0 ]]; then
  exit 1
fi
