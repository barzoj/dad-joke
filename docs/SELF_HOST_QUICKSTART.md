# Self-host quickstart

One path from zero to a healthy Dad Joke server, credentials, Windows enrollment, and an MCP client. Prefer this doc when you are self-hosting. Prefer the [hosted getting started](HOSTED_GETTING_STARTED.md) guide (and the [hosted service](https://dj.barzoj.co)) when you do not want to run the control plane yourself.

Operator reference (env table, backups, upgrades, full agent install flags): [`README.md`](../README.md). Design: [`ARCHITECTURE.md`](ARCHITECTURE.md).

All commands below match the current binaries, Compose files, and HTTP contracts on `main`. Substitute your own email, password, hostnames, and tokens.

---

## 0. Prerequisites

**Dev (local compose)**

- Docker Engine + Compose v2
- Free host ports `8080` (server) and `27017` (MongoDB), or change the published ports in [`docker-compose.yml`](../docker-compose.yml)

**Prod (public image + Caddy)**

- Docker Engine + Compose v2
- DNS name(s) for your API / MCP host
- Host ports **80** and **443** free

---

## 1. Numbered path (dev compose → MCP)

Use this path on a workstation. Production deploy is §3; signup-mode choices are §2.

### 1. Bring up the stack

```bash
docker compose up --build -d
curl -fsS http://127.0.0.1:8080/healthz
# {"status":"ok"}
```

Dev compose sets `ALLOW_SIGNUP=true` and `COOKIE_SECURE=false` (local HTTP). See [`docker-compose.yml`](../docker-compose.yml).

### 2. Create a parent account (signup open)

```bash
curl -fsS -X POST http://127.0.0.1:8080/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"choose-a-strong-password","tenant_name":"family"}'
```

Expect **201** with `access_token` (`dj_ses_…`). When signup is closed, skip this step and use §2 Path A or B instead.

### 3. Issue a PAT

Open **`/account/tokens`** in a browser (after register/login). Sign in at `/account/login` if prompted; create a token with a label. Copy the raw `dj_pat_…` value once — reloads show only the prefix. Revoke from the same page when finished.

Advanced (HTTP API, optional):

```bash
SESSION='dj_ses_<64 hex>'   # access_token from register (or login)

curl -fsS -X POST http://127.0.0.1:8080/v1/api-keys \
  -H "Authorization: Bearer ${SESSION}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"ops"}'
```

Expect **201** with `token` (`dj_pat_…`) once. Store it.

### 4. Issue an agent token

```bash
PAT='dj_pat_<64 hex>'

curl -fsS -X POST http://127.0.0.1:8080/v1/agent-tokens \
  -H "Authorization: Bearer ${PAT}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"living-room-pc"}'
```

Expect **201** with `token` (`dj_agt_…`) once. **Only** this value is valid for Windows `install --token` (see §4 warning).

### 5. Enroll a Windows agent

On the Windows PC (elevated PowerShell), after obtaining the agent binary via winget (`winget install --id Barzoj.DadJoke`, portable only) or downloading and verifying the release exe (see [Install the Windows agent](../README.md#install-the-windows-agent)):

```powershell
dad-joke install --token dj_agt_<64 hex> --backend-url http://127.0.0.1:8080 --heartbeat-interval 60 --sample-interval 60
# Or: .\dad-joke-windows-amd64.exe install --token dj_agt_<64 hex> --backend-url http://127.0.0.1:8080 --heartbeat-interval 60 --sample-interval 60
```

For a remote server, use `https://api.your-server.example` (non-loopback `http://` is rejected). Confirm:

```powershell
Get-Service DadJoke
# Status should be Running
```

The machine should appear via ControlAPI `GET /v1/machines` or MCP `list_machines` (status `online` when last seen within ~3 minutes).

### 6. Connect an MCP client

When OAuth is enabled (`DAD_JOKE_PUBLIC_BASE_URL` set), prefer pointing Claude / ChatGPT / Cursor remote MCP at `/mcp` and completing browser login. (The hosted offer is also installable from the official MCP Registry as `io.github.barzoj/dad-joke` — see [Connect an MCP client](../README.md#connect-an-mcp-client).) For local compose without OAuth, or clients that only accept a header, use a **PAT** bearer from `/account/tokens` (not the agent token):

```json
{
  "mcpServers": {
    "dad-joke": {
      "url": "http://127.0.0.1:8080/mcp",
      "headers": {
        "Authorization": "Bearer dj_pat_<64 hex>"
      }
    }
  }
}
```

For production, use `https://mcp.your-server.example/mcp` (OAuth and/or the same header shape). PAT/session bearer auth remains valid with OAuth on or off. Details: [Connect an MCP client](../README.md#connect-an-mcp-client). Hosted parent walkthrough: [`HOSTED_GETTING_STARTED.md`](HOSTED_GETTING_STARTED.md).

Smoke the same path CI uses:

```bash
BASE_URL=http://127.0.0.1:8080 ./scripts/smoke-e2e.sh
```

---

## 2. Signup modes (decision tree)

`create-user` and `bootstrap` each create a **new** tenant. Use **one** first-credential path per tenant — not both.

```text
Need a parent email/password account?
├─ Yes, and HTTP signup may be open (dev / ALLOW_SIGNUP=true)
│    → POST /v1/auth/register  (or HTML /oauth/signup when OAuth is enabled)
├─ Yes, but signup is closed (prod default ALLOW_SIGNUP=false)
│    → Path A: server create-user → POST /v1/auth/login → PAT → agent token
└─ No email user; PAT-only automation is enough
     → Path B: server bootstrap → agent token
```

| Mode | When | Creates | Login? |
| --- | --- | --- | --- |
| `ALLOW_SIGNUP=true` + `POST /v1/auth/register` | Dev compose default; opt-in for open registration | Tenant + user + session | Yes (`dj_ses_…`) |
| Path A: `create-user` | **Prod default** (`ALLOW_SIGNUP=false`) | Tenant + user (no session until login) | Yes, after `POST /v1/auth/login` |
| Path B: `bootstrap` | PAT-only ops; no parent password | Tenant + one `dj_pat_…` | No — there is no email/password user |

With `ALLOW_SIGNUP=false` (prod compose / [`deploy/env.example`](../deploy/env.example) prefer this):

| Path | When available | Closed-signup response |
| --- | --- | --- |
| `POST /v1/auth/register` | Always | **403** JSON `ErrorResponse`: `code: forbidden`, `message: signups are disabled` |
| `GET\|POST /oauth/signup` | Only when OAuth is enabled (`DAD_JOKE_PUBLIC_BASE_URL` set) | **403** HTML (`Content-Type: text/html`), title/h1 **Signups are disabled** — not JSON |

When OAuth is off, `/oauth/signup` is not mounted (**404**). The OAuth login page also omits the “No account? Sign up” link when signup is closed.

### Path A — `create-user` (signup closed)

```bash
docker compose -f deploy/compose.prod.yml --env-file deploy/.env \
  exec server /server create-user --email you@example.com --password 'choose-a-strong-password'
# optional: --tenant-name family   (default tenant name = email)
# password may come from DAD_JOKE_CREATE_USER_PASSWORD instead of --password
# stdout: created user <id> (tenant <id>)
```

On the **dev** stack the same binary works:

```bash
docker compose exec server /server create-user \
  --email you@example.com --password 'choose-a-strong-password' --tenant-name family
```

Then sign in and open **`/account/tokens`** to create a PAT (or use the advanced curl below). Issue an agent token with that PAT (replace the base URL for prod):

```bash
curl -fsS -X POST http://127.0.0.1:8080/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"choose-a-strong-password"}'

SESSION='dj_ses_<64 hex>'

# Advanced alternative to /account/tokens:
curl -fsS -X POST http://127.0.0.1:8080/v1/api-keys \
  -H "Authorization: Bearer ${SESSION}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"ops"}'

PAT='dj_pat_<64 hex>'

curl -fsS -X POST http://127.0.0.1:8080/v1/agent-tokens \
  -H "Authorization: Bearer ${PAT}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"living-room-pc"}'
```

### Path B — `bootstrap` (PAT only)

```bash
docker compose -f deploy/compose.prod.yml --env-file deploy/.env \
  exec server /server bootstrap --tenant family
# stdout: dj_pat_<64 hex>  (once)
```

Dev:

```bash
docker compose exec server /server bootstrap --tenant family
```

Then create an agent token with that PAT (same `POST /v1/agent-tokens` as above). You cannot `POST /v1/auth/login` for a bootstrap-only tenant.

---

## 3. Production deploy

```bash
cp deploy/env.example deploy/.env
# Edit API_DOMAIN and MCP_DOMAIN (may be identical). Prefer ALLOW_SIGNUP=false.
docker compose -f deploy/compose.prod.yml --env-file deploy/.env up -d
```

- Image: `ghcr.io/barzoj/dad-joke-server` (tag via `IMAGE_TAG`)
- Only Caddy publishes **80/443**; MongoDB and `:8080` stay on the internal network
- Templates: [`deploy/compose.prod.yml`](../deploy/compose.prod.yml), [`deploy/Caddyfile`](../deploy/Caddyfile), [`deploy/env.example`](../deploy/env.example)

Then use §2 Path A or B for first credentials, §1 steps 3–6 for PAT / agent token / enroll / MCP (with `https://` URLs).

Optional: set `DAD_JOKE_PUBLIC_BASE_URL` to the public origin clients use (`https://host[:port]`, no path) to enable OAuth discovery and password-reset links.

---

## 4. Agent token warning (`dj_agt_`)

Enrollment **must** use an agent token (`dj_agt_…`) from `POST /v1/agent-tokens` (or MCP `manage_agent_tokens` with `action=create`).

| Credential | Use for | Not for |
| --- | --- | --- |
| `dj_agt_…` | Windows `install --token`, AgentAPI (`/v1/heartbeat`, `/v1/policy`, …) | ControlAPI, MCP `/mcp` |
| `dj_pat_…` / `dj_ses_…` | ControlAPI, MCP `/mcp`, creating agent tokens | AgentAPI / `install --token` for a working enrollment |

**Install / enroll fail closed on the wrong credential:**

1. `install --token` requires the `dj_agt_…` prefix. A PAT (`dj_pat_…`), session token, or any other non-agent value exits non-zero with a clear error and does **not** install or start the service.
2. When `--backend-url` is set, install verifies the token with AgentAPI (`POST /v1/heartbeat`) before the service is left running. An unknown or revoked `dj_agt_…` token (HTTP **401**, message includes `agent token rejected by server`) fails enroll loudly, rolls back the install, and leaves no silently running service. Unreachable backends, timeouts, and other non-401 failures also fail closed with `enroll: heartbeat failed…` (do not treat that as a bad-token diagnosis).
3. Create a real `dj_agt_…` from `POST /v1/agent-tokens` (or MCP `manage_agent_tokens` with `action=create`) before enrolling.
4. Reinstall / upgrade **without** `--token` preserves the on-disk token. A legacy PAT left from an older agent therefore keeps the old silent-401 heartbeat loop until you re-run `install --token dj_agt_…` (and `--backend-url` if needed) to repair enrollment. A failed rotation to a bad `dj_agt_…` restores the previous config and restarts the service.

---

## 5. MCP client snippet (Cursor / Claude)

Prefer **OAuth** (browser login) for Claude Connectors, ChatGPT-style clients, and Cursor remote MCP when `DAD_JOKE_PUBLIC_BASE_URL` is set: point the client at `/mcp` and complete authorize in the browser. Parent-oriented hosted steps: [`HOSTED_GETTING_STARTED.md`](HOSTED_GETTING_STARTED.md).

Bearer PAT header (works with or without OAuth; use when a client has no OAuth path):

```json
{
  "mcpServers": {
    "dad-joke": {
      "url": "https://mcp.your-server.example/mcp",
      "headers": {
        "Authorization": "Bearer dj_pat_<64 hex>"
      }
    }
  }
}
```

Required HTTP `Accept` for raw Streamable calls: `application/json, text/event-stream`. Clients that speak MCP Streamable HTTP set this themselves.

---

## 6. Verify

| Check | Command / expectation |
| --- | --- |
| Server ready | `GET /healthz` → `{"status":"ok"}` |
| Signup closed (API) | `ALLOW_SIGNUP=false` → `POST /v1/auth/register` **403** JSON (`forbidden` / `signups are disabled`) |
| Signup closed (HTML) | With OAuth on → `GET\|POST /oauth/signup` **403** HTML (“Signups are disabled”) |
| PAT works on MCP | `Authorization: Bearer dj_pat_…` → `tools/list` / `list_machines` |
| Agent enrolled | `GET /v1/machines` or MCP `list_machines` shows the PC |
| Wrong token on AgentAPI | `POST /v1/heartbeat` with a PAT → **401** |

Automated coverage of this server-side path: `./scripts/smoke-e2e.sh` (compose CI) and `go test -tags=e2e ./e2e/linux/...`.
