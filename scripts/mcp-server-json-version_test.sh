#!/usr/bin/env bash
# Self-test for scripts/mcp-server-json-version.sh (bats-free).
#
# Usage: ./scripts/mcp-server-json-version_test.sh

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/mcp-server-json-version.sh
source "${ROOT}/scripts/mcp-server-json-version.sh"

PASS=0
FAIL=0

assert_eq() {
  local name="$1" got="$2" want="$3"
  if [[ "${got}" != "${want}" ]]; then
    echo "FAIL: ${name}: got '${got}' want '${want}'" >&2
    FAIL=$((FAIL + 1))
    return
  fi
  echo "ok: ${name}"
  PASS=$((PASS + 1))
}

assert_fails() {
  local name="$1"
  shift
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

TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT

cp "${ROOT}/server.json" "${TMP}/server.json"
TEMPLATE_VER="$(python3 -c 'import json; print(json.load(open("'"${TMP}/server.json"'"))["version"])')"
assert_eq "committed template version is 0.0.0" "${TEMPLATE_VER}" "0.0.0"

assert_eq "tag_to_version v1.2.3" "$(tag_to_version v1.2.3)" "1.2.3"
assert_eq "tag_to_version 2.0.1" "$(tag_to_version 2.0.1)" "2.0.1"
assert_eq "tag_to_version v0.0.1-rc.1" "$(tag_to_version v0.0.1-rc.1)" "0.0.1-rc.1"
assert_eq "tag_to_version v1.0.0+build.1" "$(tag_to_version v1.0.0+build.1)" "1.0.0+build.1"

assert_fails "empty tag" tag_to_version ""
assert_fails "missing v-only" tag_to_version "v"
assert_fails "template 0.0.0 forbidden" tag_to_version "v0.0.0"
assert_fails "range caret" tag_to_version "^1.2.3"
assert_fails "range tilde" tag_to_version "~1.2.3"
assert_fails "wildcard 1.x" tag_to_version "1.x"
assert_fails "wildcard 1.*" tag_to_version "1.*"
assert_fails "garbage" tag_to_version "not-a-version"
assert_fails "two-segment" tag_to_version "v1.2"
assert_fails "four-segment non-semver" tag_to_version "v1.2.3.4"
assert_fails "leading zero major" tag_to_version "v01.2.3"
assert_fails "leading zero minor" tag_to_version "v1.02.3"
assert_fails "leading zero patch" tag_to_version "v1.2.03"
assert_fails "dot as prerelease separator" tag_to_version "v1.2.3.beta"

# Happy path: rewrite copy and assert version field.
assert_passes "rewrite v1.4.0" \
  "${ROOT}/scripts/mcp-server-json-version.sh" "v1.4.0" "${TMP}/server.json" "${TMP}/out.json"
GOT="$(python3 -c 'import json; print(json.load(open("'"${TMP}/out.json"'"))["version"])')"
assert_eq "out version 1.4.0" "${GOT}" "1.4.0"
NAME="$(python3 -c 'import json; print(json.load(open("'"${TMP}/out.json"'"))["name"])')"
assert_eq "name preserved" "${NAME}" "io.github.barzoj/dad-joke"
REMOTE="$(python3 -c 'import json; print(json.load(open("'"${TMP}/out.json"'"))["remotes"][0]["url"])')"
assert_eq "remote url preserved" "${REMOTE}" "https://dj.barzoj.co/mcp"

# In-place rewrite.
cp "${ROOT}/server.json" "${TMP}/inplace.json"
assert_passes "inplace v9.8.7" \
  "${ROOT}/scripts/mcp-server-json-version.sh" "v9.8.7" "${TMP}/inplace.json"
GOT_IN="$(python3 -c 'import json; print(json.load(open("'"${TMP}/inplace.json"'"))["version"])')"
assert_eq "inplace version" "${GOT_IN}" "9.8.7"

# Script CLI negatives.
assert_fails "cli empty" "${ROOT}/scripts/mcp-server-json-version.sh" ""
assert_fails "cli missing file" "${ROOT}/scripts/mcp-server-json-version.sh" "v1.0.0" "${TMP}/missing.json"
assert_fails "cli malformed tag" "${ROOT}/scripts/mcp-server-json-version.sh" "v" "${TMP}/server.json" "${TMP}/bad.json"

if [[ "${FAIL}" -ne 0 ]]; then
  echo "mcp-server-json-version_test failed: ${FAIL} failure(s), ${PASS} passed" >&2
  exit 1
fi
echo "mcp-server-json-version_test passed (${PASS})"
