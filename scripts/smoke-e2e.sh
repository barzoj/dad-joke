#!/usr/bin/env bash
# End-to-end smoke against a running Docker Compose stack (dev or prod frontend).
# Mirrors docs/SELF_HOST_QUICKSTART.md server-side commands:
#   /healthz → signup modes → PAT + agent token → heartbeat → MCP → negative PAT-on-AgentAPI.
#
# Usage:
#   BASE_URL=http://127.0.0.1:8080 ./scripts/smoke-e2e.sh
#   ALLOW_SIGNUP must be true on BASE_URL for the register path (dev compose default).
#
# Optional admin-CLI paths (same commands as the quickstart):
#   SMOKE_DOCKER_SERVER=<container id or name>  # docker exec … /server create-user|bootstrap
#   SMOKE_COMPOSE_FILE=docker-compose.yml       # unused by exec; documented for operators
#
# Optional signup-closed probe (separate process with ALLOW_SIGNUP=false):
#   SMOKE_SIGNUP_CLOSED_BASE_URL=http://127.0.0.1:…   # expect register 403 JSON
#   SMOKE_SIGNUP_CLOSED_DOCKER_SERVER=<container>      # create-user on that container + login
#   When OAuth is enabled on that base (DAD_JOKE_PUBLIC_BASE_URL), also asserts
#   GET|POST /oauth/signup → 403 HTML. When OAuth is off, those routes 404 and
#   the HTML probe is skipped.

set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
BASE_URL="${BASE_URL%/}"
TIMEOUT_SECS="${TIMEOUT_SECS:-90}"
SMOKE_DOCKER_SERVER="${SMOKE_DOCKER_SERVER:-}"
SMOKE_SIGNUP_CLOSED_BASE_URL="${SMOKE_SIGNUP_CLOSED_BASE_URL:-}"
SMOKE_SIGNUP_CLOSED_DOCKER_SERVER="${SMOKE_SIGNUP_CLOSED_DOCKER_SERVER:-}"

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 2
  }
}

need_cmd curl
need_cmd python3

json_field() {
  # json_field <json> <python-expr>  e.g. json_field "$body" 'd["access_token"]'
  local raw="$1"
  local expr="$2"
  python3 -c "import json,sys; d=json.loads(sys.argv[1]); print(${expr})" "${raw}"
}

wait_healthz() {
  local base="$1"
  local deadline=$((SECONDS + TIMEOUT_SECS))
  local code=""
  while ((SECONDS < deadline)); do
    if code=$(curl -sS -o /tmp/dj-smoke-healthz.json -w '%{http_code}' "${base}/healthz" || true); then
      if [[ "${code}" == "200" ]]; then
        return 0
      fi
    fi
    sleep 2
  done
  echo "healthz not ready after ${TIMEOUT_SECS}s at ${base} (last code=${code:-none})" >&2
  exit 1
}

assert_token_prefix() {
  local value="$1"
  local prefix="$2"
  local label="$3"
  case "${value}" in
    ${prefix}*) ;;
    *) echo "unexpected ${label} (want prefix ${prefix})" >&2; exit 1 ;;
  esac
}

issue_pat() {
  local base="$1"
  local session="$2"
  local name="$3"
  local body
  body=$(curl -sS -X POST "${base}/v1/api-keys" \
    -H "Authorization: Bearer ${session}" \
    -H 'Content-Type: application/json' \
    -d "{\"name\":\"${name}\"}")
  json_field "${body}" 'd["token"]'
}

issue_agent_token() {
  local base="$1"
  local pat="$2"
  local name="$3"
  local body
  body=$(curl -sS -X POST "${base}/v1/agent-tokens" \
    -H "Authorization: Bearer ${pat}" \
    -H 'Content-Type: application/json' \
    -d "{\"name\":\"${name}\"}")
  json_field "${body}" 'd["token"]'
}

# Negative case from the quickstart: AgentAPI rejects a PAT with 401 ErrorResponse.
assert_pat_heartbeat_rejected() {
  local base="$1"
  local pat="$2"
  local machine_id
  machine_id="$(python3 -c 'import uuid; print(str(uuid.uuid4()))')"
  local code body
  code=$(curl -sS -o /tmp/dj-smoke-pat-hb.json -w '%{http_code}' -X POST "${base}/v1/heartbeat" \
    -H "Authorization: Bearer ${pat}" \
    -H 'Content-Type: application/json' \
    -d "{\"machine_id\":\"${machine_id}\",\"agent_version\":\"0.0.1-smoke\",\"hostname\":\"smoke\",\"os_version\":\"linux\",\"applied_policy_version\":0,\"time_zone\":\"UTC\",\"utc_offset_minutes\":0}")
  if [[ "${code}" != "401" ]]; then
    echo "PAT heartbeat expected 401, got ${code}" >&2
    cat /tmp/dj-smoke-pat-hb.json >&2 || true
    exit 1
  fi
  python3 -c 'import json,sys
d=json.load(open("/tmp/dj-smoke-pat-hb.json"))
if d.get("code")!="unauthorized":
  raise SystemExit(f"want code=unauthorized, got {d}")
if "missing or invalid bearer token" not in (d.get("message") or ""):
  raise SystemExit(f"unexpected message: {d}")
if not d.get("request_id"):
  raise SystemExit(f"missing request_id: {d}")
print("pat-on-agentapi 401 ok")
'
}

mcp_list_machines_ok() {
  local base="$1"
  local pat="$2"
  local expect_mid="${3:-}"
  local mcp
  mcp=$(curl -sS -X POST "${base}/mcp" \
    -H "Authorization: Bearer ${pat}" \
    -H 'Content-Type: application/json' \
    -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_machines","arguments":{}}}')
  python3 -c 'import json,sys
raw=sys.argv[1]
mid=sys.argv[2]
d=json.loads(raw)
result=d.get("result") or d
text=""
for c in (result.get("content") or []):
  if c.get("type")=="text":
    text=c.get("text") or ""
    break
if not text:
  raise SystemExit("empty list_machines content")
payload=json.loads(text)
machines=payload.get("machines") if isinstance(payload, dict) else payload
if not isinstance(machines, list):
  raise SystemExit(f"list_machines expected machines array, got {type(machines).__name__}")
sc=result.get("structuredContent")
if sc is not None and not isinstance(sc, dict):
  raise SystemExit(f"structuredContent must be object, got {type(sc).__name__}")
if mid:
  ids=[m.get("machine_id") or m.get("id") for m in machines]
  if mid not in ids:
    raise SystemExit(f"machine {mid} not in {ids}")
print("list_machines ok")
' "${mcp}" "${expect_mid}"
}

heartbeat_ok() {
  local base="$1"
  local agt="$2"
  local machine_id="$3"
  local code
  code=$(curl -sS -o /tmp/dj-smoke-hb.json -w '%{http_code}' -X POST "${base}/v1/heartbeat" \
    -H "Authorization: Bearer ${agt}" \
    -H 'Content-Type: application/json' \
    -d "{\"machine_id\":\"${machine_id}\",\"agent_version\":\"0.0.1-smoke\",\"hostname\":\"smoke\",\"os_version\":\"linux\",\"applied_policy_version\":0,\"time_zone\":\"UTC\",\"utc_offset_minutes\":0}")
  if [[ "${code}" != "200" ]]; then
    echo "heartbeat failed: ${code}" >&2
    cat /tmp/dj-smoke-hb.json >&2 || true
    exit 1
  fi
}

echo "==> waiting for ${BASE_URL}/healthz"
wait_healthz "${BASE_URL}"
echo "healthz ok"

echo "==> public landing GET / + doc pages (crawl same-origin hrefs)"
LANDING_CODE=$(curl -sS -o /tmp/dj-smoke-landing.html -w '%{http_code}' "${BASE_URL}/")
if [[ "${LANDING_CODE}" != "200" ]]; then
  echo "GET / failed: ${LANDING_CODE}" >&2
  cat /tmp/dj-smoke-landing.html >&2 || true
  exit 1
fi
BASE_URL="${BASE_URL}" python3 - <<'PY'
import os, pathlib, re, urllib.error, urllib.request
origin = os.environ["BASE_URL"].rstrip("/")
base = pathlib.Path("/tmp/dj-smoke-landing.html").read_text(encoding="utf-8")
for n in ("<h1>Dad Joke</h1>", "/privacy", "/safety", "/faq", "/pricing"):
  if n not in base:
    raise SystemExit(f"landing missing {n!r}")
hrefs = sorted(set(re.findall(r'href="(/[^"#]*)', base)))
marks = {
  "/privacy": "Who operates the data",
  "/safety": "Child session and agent privileges",
  "/faq": "What is Dad Joke?",
  "/pricing": "No published price list",
}
for path in hrefs:
  with urllib.request.urlopen(origin + path) as r:
    if r.status != 200:
      raise SystemExit(f"crawl {path} → {r.status}")
    body = r.read().decode("utf-8", errors="replace")
  if path in marks and marks[path] not in body:
    raise SystemExit(f"{path} missing markdown content marker")
try:
  urllib.request.urlopen(origin + "/no-such-smoke-landing-path")
  raise SystemExit("unknown path expected 404")
except urllib.error.HTTPError as e:
  if e.code != 404:
    raise SystemExit(f"unknown path → {e.code}")
req = urllib.request.Request(origin + "/", method="HEAD")
with urllib.request.urlopen(req) as r:
  if r.status != 200:
    raise SystemExit(f"HEAD / → {r.status}")
  ctype = r.headers.get("Content-Type", "")
  if "text/html" not in ctype.lower():
    raise SystemExit(f"HEAD Content-Type={ctype!r}")
print(f"landing ok ({len(hrefs)} same-origin hrefs)")
PY

SUFFIX="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:10])')"
EMAIL="smoke-${SUFFIX}@example.com"
PASSWORD="Smoke!${SUFFIX}Aa1"
TENANT="smoke-${SUFFIX}"

echo "==> register ${EMAIL} (ALLOW_SIGNUP path)"
REG=$(curl -sS -X POST "${BASE_URL}/v1/auth/register" \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"${EMAIL}\",\"password\":\"${PASSWORD}\",\"tenant_name\":\"${TENANT}\"}")
SESSION=$(json_field "${REG}" 'd["access_token"]')
assert_token_prefix "${SESSION}" "dj_ses_" "session token"

echo "==> issue PAT"
PAT=$(issue_pat "${BASE_URL}" "${SESSION}" "smoke-pat")
assert_token_prefix "${PAT}" "dj_pat_" "pat"

echo "==> negative: heartbeat with PAT (non-dj_agt_) must 401"
assert_pat_heartbeat_rejected "${BASE_URL}" "${PAT}"

echo "==> issue agent token"
AGT=$(issue_agent_token "${BASE_URL}" "${PAT}" "smoke-agent")
assert_token_prefix "${AGT}" "dj_agt_" "agent token"

MACHINE_ID="$(python3 -c 'import uuid; print(str(uuid.uuid4()))')"
echo "==> heartbeat machine ${MACHINE_ID}"
heartbeat_ok "${BASE_URL}" "${AGT}" "${MACHINE_ID}"

STREAM_ID="$(python3 -c 'import uuid; print(str(uuid.uuid4()))')"
SENT_AT="$(python3 -c 'from datetime import datetime,timezone; print(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
DAY="$(python3 -c 'from datetime import datetime,timezone; print(datetime.now(timezone.utc).strftime("%Y-%m-%d"))')"
echo "==> POST /v1/facts"
FACTS_CODE=$(curl -sS -o /tmp/dj-smoke-facts.json -w '%{http_code}' -X POST "${BASE_URL}/v1/facts" \
  -H "Authorization: Bearer ${AGT}" \
  -H 'Content-Type: application/json' \
  -d "{\"machine_id\":\"${MACHINE_ID}\",\"stream_id\":\"${STREAM_ID}\",\"seq\":1,\"sent_at\":\"${SENT_AT}\",\"time_zone\":\"UTC\",\"utc_offset_minutes\":0,\"facts\":[{\"ts\":\"${SENT_AT}\",\"kind\":\"proc.sample\",\"plugin\":\"smoke\",\"dur_s\":30,\"data\":{\"exes\":[\"notepad.exe\"]}},{\"ts\":\"${SENT_AT}\",\"kind\":\"fg.sample\",\"plugin\":\"smoke\",\"dur_s\":30,\"data\":{\"exe\":\"notepad.exe\",\"pid\":1,\"title\":\"n\",\"idle_s\":0}}]}")
if [[ "${FACTS_CODE}" != "200" ]]; then
  echo "facts failed: ${FACTS_CODE}" >&2
  cat /tmp/dj-smoke-facts.json >&2 || true
  exit 1
fi
echo "==> GET usage"
USAGE_CODE=$(curl -sS -o /tmp/dj-smoke-usage.json -w '%{http_code}' \
  "${BASE_URL}/v1/machines/${MACHINE_ID}/usage?date=${DAY}" \
  -H "Authorization: Bearer ${PAT}")
if [[ "${USAGE_CODE}" != "200" ]]; then
  echo "usage failed: ${USAGE_CODE}" >&2
  cat /tmp/dj-smoke-usage.json >&2 || true
  exit 1
fi
python3 -c 'import json,sys
d=json.load(open("/tmp/dj-smoke-usage.json"))
apps=d.get("apps") or []
if not apps or apps[0].get("exe")!="notepad.exe":
  raise SystemExit(f"unexpected usage: {d}")
if int(apps[0].get("seconds") or 0)!=30 or int(apps[0].get("fg_seconds") or 0)!=30:
  raise SystemExit(f"unexpected seconds: {d}")
print("usage ok")
'

echo "==> MCP tools/list"
MCP_LIST=$(curl -sS -X POST "${BASE_URL}/mcp" \
  -H "Authorization: Bearer ${PAT}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}')
python3 -c 'import json,sys
raw=sys.argv[1]
d=json.loads(raw)
tools=(d.get("result") or d).get("tools") or []
names={t.get("name") for t in tools}
need={"list_machines","get_machine","assign_policy","run_script","get_job","list_events","list_facts","get_usage","manage_agent_tokens","search_policy_catalog","manage_profile","get_policy_status"}
missing=need-names
if missing:
  raise SystemExit(f"missing tools: {missing}")
if len(names) != len(need):
  raise SystemExit(f"tool count={len(names)} want {len(need)}")
print("tools ok:", ",".join(sorted(names)))
' "${MCP_LIST}"

echo "==> MCP list_machines via tools/call"
mcp_list_machines_ok "${BASE_URL}" "${PAT}" "${MACHINE_ID}"

# --- create-user path (quickstart Path A; same docker exec as the doc) ---
if [[ -n "${SMOKE_DOCKER_SERVER}" ]]; then
  need_cmd docker
  CU_SUFFIX="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:10])')"
  CU_EMAIL="cu-${CU_SUFFIX}@example.com"
  CU_PASS="Create!${CU_SUFFIX}Aa1"
  CU_TENANT="cu-${CU_SUFFIX}"
  echo "==> create-user via docker exec (${SMOKE_DOCKER_SERVER})"
  docker exec "${SMOKE_DOCKER_SERVER}" /server create-user \
    --email "${CU_EMAIL}" --password "${CU_PASS}" --tenant-name "${CU_TENANT}"
  echo "==> login after create-user"
  LOGIN=$(curl -sS -X POST "${BASE_URL}/v1/auth/login" \
    -H 'Content-Type: application/json' \
    -d "{\"email\":\"${CU_EMAIL}\",\"password\":\"${CU_PASS}\"}")
  CU_SESSION=$(json_field "${LOGIN}" 'd["access_token"]')
  assert_token_prefix "${CU_SESSION}" "dj_ses_" "create-user session"
  CU_PAT=$(issue_pat "${BASE_URL}" "${CU_SESSION}" "cu-pat")
  assert_token_prefix "${CU_PAT}" "dj_pat_" "create-user pat"
  assert_pat_heartbeat_rejected "${BASE_URL}" "${CU_PAT}"
  CU_AGT=$(issue_agent_token "${BASE_URL}" "${CU_PAT}" "cu-agent")
  assert_token_prefix "${CU_AGT}" "dj_agt_" "create-user agent"
  CU_MID="$(python3 -c 'import uuid; print(str(uuid.uuid4()))')"
  heartbeat_ok "${BASE_URL}" "${CU_AGT}" "${CU_MID}"
  mcp_list_machines_ok "${BASE_URL}" "${CU_PAT}" "${CU_MID}"
  echo "create-user path ok"

  # --- bootstrap path (quickstart Path B) ---
  BOOT_TENANT="boot-${CU_SUFFIX}"
  echo "==> bootstrap via docker exec --tenant ${BOOT_TENANT}"
  BOOT_PAT="$(docker exec "${SMOKE_DOCKER_SERVER}" /server bootstrap --tenant "${BOOT_TENANT}" | tr -d '\r' | tail -n1)"
  assert_token_prefix "${BOOT_PAT}" "dj_pat_" "bootstrap pat"
  assert_pat_heartbeat_rejected "${BASE_URL}" "${BOOT_PAT}"
  BOOT_AGT=$(issue_agent_token "${BASE_URL}" "${BOOT_PAT}" "boot-agent")
  assert_token_prefix "${BOOT_AGT}" "dj_agt_" "bootstrap agent"
  BOOT_MID="$(python3 -c 'import uuid; print(str(uuid.uuid4()))')"
  heartbeat_ok "${BASE_URL}" "${BOOT_AGT}" "${BOOT_MID}"
  mcp_list_machines_ok "${BASE_URL}" "${BOOT_PAT}" "${BOOT_MID}"
  echo "bootstrap path ok"
fi

# --- signup closed (ALLOW_SIGNUP=false): register 403 + create-user still works ---
if [[ -n "${SMOKE_SIGNUP_CLOSED_BASE_URL}" ]]; then
  CLOSED_BASE="${SMOKE_SIGNUP_CLOSED_BASE_URL%/}"
  echo "==> signup-closed healthz ${CLOSED_BASE}"
  wait_healthz "${CLOSED_BASE}"
  CLOSED_SUFFIX="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:10])')"
  CLOSED_EMAIL="closed-${CLOSED_SUFFIX}@example.com"
  echo "==> register must 403 when ALLOW_SIGNUP=false"
  CLOSED_CODE=$(curl -sS -o /tmp/dj-smoke-closed-reg.json -w '%{http_code}' -X POST "${CLOSED_BASE}/v1/auth/register" \
    -H 'Content-Type: application/json' \
    -d "{\"email\":\"${CLOSED_EMAIL}\",\"password\":\"Closed!${CLOSED_SUFFIX}Aa1\",\"tenant_name\":\"closed-${CLOSED_SUFFIX}\"}")
  if [[ "${CLOSED_CODE}" != "403" ]]; then
    echo "signup-closed register expected 403, got ${CLOSED_CODE}" >&2
    cat /tmp/dj-smoke-closed-reg.json >&2 || true
    exit 1
  fi
  python3 -c 'import json
d=json.load(open("/tmp/dj-smoke-closed-reg.json"))
if d.get("code")!="forbidden":
  raise SystemExit(f"want code=forbidden, got {d}")
if "signups are disabled" not in (d.get("message") or ""):
  raise SystemExit(f"unexpected message: {d}")
print("signup-closed register JSON 403 ok")
'
  # HTML /oauth/signup (requires OAuth / DAD_JOKE_PUBLIC_BASE_URL on the target).
  assert_oauth_signup_disabled_html() {
    local method="$1"
    local url="$2"
    local hdr body code ct
    hdr="$(mktemp)"
    body="$(mktemp)"
    if [[ "${method}" == "GET" ]]; then
      code=$(curl -sS -D "${hdr}" -o "${body}" -w '%{http_code}' "${url}")
    else
      code=$(curl -sS -D "${hdr}" -o "${body}" -w '%{http_code}' -X POST "${url}" \
        -H 'Content-Type: application/x-www-form-urlencoded' \
        --data 'csrf=x&email=blocked@example.com&password=password123&password_confirm=password123')
    fi
    if [[ "${code}" != "403" ]]; then
      echo "oauth signup ${method} expected 403, got ${code}" >&2
      cat "${body}" >&2 || true
      exit 1
    fi
    ct="$(python3 -c 'import sys
h=open(sys.argv[1],encoding="utf-8",errors="replace").read().splitlines()
for line in h:
  if line.lower().startswith("content-type:"):
    print(line.split(":",1)[1].strip()); break
' "${hdr}")"
    case "$(printf '%s' "${ct}" | tr '[:upper:]' '[:lower:]')" in
      text/html*) ;;
      *) echo "oauth signup ${method} Content-Type want text/html, got ${ct}" >&2; exit 1 ;;
    esac
    python3 -c 'import sys
body=open(sys.argv[1],encoding="utf-8",errors="replace").read()
if "Signups are disabled" not in body:
  raise SystemExit(f"missing Signups are disabled: {body[:500]}")
trim=body.lstrip()
if trim.startswith("{") and ("\"code\"" in trim or "\"error\"" in trim):
  raise SystemExit(f"got JSON error body, want HTML: {body[:500]}")
if "<html" not in body.lower() and "<!doctype" not in body.lower():
  raise SystemExit(f"expected HTML body: {body[:500]}")
print("oauth signup", sys.argv[2], "HTML 403 ok")
' "${body}" "${method}"
    rm -f "${hdr}" "${body}"
  }
  # OAuth HTML probe only when OAuth is mounted (PUBLIC_BASE_URL set).
  OAUTH_AS_CODE=$(curl -sS -o /tmp/dj-smoke-oauth-as.json -w '%{http_code}' \
    "${CLOSED_BASE}/.well-known/oauth-authorization-server" || true)
  if [[ "${OAUTH_AS_CODE}" == "200" ]]; then
    echo "==> landing must hide /oauth/signup when ALLOW_SIGNUP=false"
    CLOSED_LANDING=$(curl -sS "${CLOSED_BASE}/")
    if printf '%s' "${CLOSED_LANDING}" | grep -Fq '/oauth/signup'; then
      echo "signup-closed landing still links /oauth/signup" >&2
      exit 1
    fi
    if ! printf '%s' "${CLOSED_LANDING}" | grep -Fq '/account/login'; then
      echo "signup-closed landing missing sign-in link" >&2
      exit 1
    fi
    echo "==> GET|POST /oauth/signup must 403 HTML when ALLOW_SIGNUP=false (OAuth on)"
    assert_oauth_signup_disabled_html GET "${CLOSED_BASE}/oauth/signup"
    assert_oauth_signup_disabled_html POST "${CLOSED_BASE}/oauth/signup"
  elif [[ "${OAUTH_AS_CODE}" == "404" ]]; then
    echo "==> OAuth off on signup-closed target (AS metadata 404); skip HTML /oauth/signup probe"
  else
    echo "unexpected oauth-authorization-server status=${OAUTH_AS_CODE} (want 200 or 404)" >&2
    cat /tmp/dj-smoke-oauth-as.json >&2 || true
    exit 1
  fi
  if [[ -n "${SMOKE_SIGNUP_CLOSED_DOCKER_SERVER}" ]]; then
    need_cmd docker
    CU_PASS="Closed!${CLOSED_SUFFIX}Aa1"
    CU_TENANT="closed-${CLOSED_SUFFIX}"
    echo "==> create-user on signup-closed server"
    docker exec "${SMOKE_SIGNUP_CLOSED_DOCKER_SERVER}" /server create-user \
      --email "${CLOSED_EMAIL}" --password "${CU_PASS}" --tenant-name "${CU_TENANT}"
    LOGIN=$(curl -sS -X POST "${CLOSED_BASE}/v1/auth/login" \
      -H 'Content-Type: application/json' \
      -d "{\"email\":\"${CLOSED_EMAIL}\",\"password\":\"${CU_PASS}\"}")
    CL_SESSION=$(json_field "${LOGIN}" 'd["access_token"]')
    assert_token_prefix "${CL_SESSION}" "dj_ses_" "signup-closed session"
    CL_PAT=$(issue_pat "${CLOSED_BASE}" "${CL_SESSION}" "closed-pat")
    assert_token_prefix "${CL_PAT}" "dj_pat_" "signup-closed pat"
    assert_pat_heartbeat_rejected "${CLOSED_BASE}" "${CL_PAT}"
    CL_AGT=$(issue_agent_token "${CLOSED_BASE}" "${CL_PAT}" "closed-agent")
    assert_token_prefix "${CL_AGT}" "dj_agt_" "signup-closed agent"
    CL_MID="$(python3 -c 'import uuid; print(str(uuid.uuid4()))')"
    heartbeat_ok "${CLOSED_BASE}" "${CL_AGT}" "${CL_MID}"
    mcp_list_machines_ok "${CLOSED_BASE}" "${CL_PAT}" "${CL_MID}"
    echo "signup-closed create-user path ok"
  fi
fi

echo "smoke-e2e passed"
