# Dad Joke

**Parental control like never before — drive your child's Windows PC from Claude, ChatGPT, or Cursor.**

Dad Joke is open-source parental control for **Windows Home** (Pro/Enterprise compatible). A small hardened agent on the child's PC enforces native Windows limits; you manage machines, policies, and usage by talking to the AI assistant you already use — or via the HTTP API. Run the control plane yourself, or use the hosted service.

| | |
| --- | --- |
| **Self-host** | Deploy the open-source server and agent. Start at the [self-host quickstart](docs/SELF_HOST_QUICKSTART.md) (zero → MCP). |
| **Hosted** | Connect in minutes at [https://dj.barzoj.co](https://dj.barzoj.co). Parent walkthrough: [hosted getting started](docs/HOSTED_GETTING_STARTED.md). |

## Table of contents

- [What it does](#what-it-does)
- [Architecture at a glance](#architecture-at-a-glance)
- [Quick start](#quick-start)
- [Self-host quickstart](docs/SELF_HOST_QUICKSTART.md)
- [Hosted getting started](docs/HOSTED_GETTING_STARTED.md)
- [Install the server (self-host)](#install-the-server-self-host)
- [Connect an MCP client](#connect-an-mcp-client)
- [Install the Windows agent](#install-the-windows-agent)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Public pages](#public-pages)
- [Development](#development)
- [License](#license)

## What it does

Only what exists on `main` today. Technical inventory: [`docs/FEATURES.md`](docs/FEATURES.md).

- **Drive the PC from your AI** — remote MCP at `/mcp` with twelve tools (human titles + annotations). When `DAD_JOKE_PUBLIC_BASE_URL` is set, clients use OAuth 2.1 + PKCE (browser login); no manual token paste. Bearer PAT/session auth still works. Details: [`docs/FEATURES.md`](docs/FEATURES.md#remote-mcp), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#remote-mcp-streamable-http).
- **Set limits parents care about** — school-hours / logon windows (with optional warn-before-logoff), block apps by hash/publisher/path, scheduled evening app blocks, daily foreground app quotas, hide Task Manager / Control Panel. Built-in catalog + blueprints; assign via MCP or API. Details: [`docs/FEATURES.md`](docs/FEATURES.md#agent--enforcement), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#policy-composition-gpo-port-model).
- **See usage** — per-app time and foreground time for a machine-local day (including path / Authenticode publisher / AppLocker file-hash identity when the agent reports them); raw session/process/window facts over a range. Details: [`docs/FEATURES.md`](docs/FEATURES.md#agent--enforcement).
- **Hardened Windows agent** — `LocalSystem` service + per-session helper; install paths locked to `SYSTEM` + `Administrators`; SHA-256–verified self-update from GitHub Releases. Details: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#two-process-windows-agent).
- **Accounts you control** — email/password auth; optional self-serve signup (`ALLOW_SIGNUP`); password reset when SMTP (or explicit dev log-link) and a public base URL are configured. Details: [`docs/FEATURES.md`](docs/FEATURES.md#control-plane--auth).
- **One-shot remote scripts** — enqueue `powershell` / `cmd` jobs with hard timeouts and I/O caps. Details: [`docs/FEATURES.md`](docs/FEATURES.md#agent--enforcement).

Threat model: [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md). Reporting: [`SECURITY.md`](SECURITY.md).

## Architecture at a glance

AgentAPI and ControlAPI share a single `cmd/server` binary and one MongoDB-backed DAL: agents speak **AgentAPI** with `dj_agt_…` bearer tokens; parents and MCP clients speak **ControlAPI** / **MCP** with `dj_pat_…`, session credentials, or OAuth access tokens. The Windows agent reconciles desired state and runs claimed jobs — it does not own product schedules or quotas.

On Windows the agent is **two processes, one binary**: a `LocalSystem` service in Session 0 (network, secrets, facts queue, job worker, session supervision, IPC, policy apply) and a per-user `dad-joke.exe session` process in each interactive session (GUI access; no token, no network, no `config.json`).

```mermaid
flowchart LR
  Service[dad-joke service Session 0]
  SessionAgent[dad-joke session user session]
  Service -->|CreateProcessAsUser| SessionAgent
  Service -->|AgentAPI Bearer dj_agt_| Server[cmd/server]
  Parent[Parent / MCP client] -->|ControlAPI or /mcp| Server
  Server --> DAL[internal/store]
  DAL --> Mongo[(MongoDB)]
```

Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Quick start

Five minutes on a machine with Docker Compose v2. Full numbered path (signup modes, agent token warning, MCP client snippet): [`docs/SELF_HOST_QUICKSTART.md`](docs/SELF_HOST_QUICKSTART.md).

```bash
docker compose up --build
curl -fsS http://127.0.0.1:8080/healthz
# {"status":"ok"}
```

Register a user (dev compose sets `ALLOW_SIGNUP=true`). `POST /v1/auth/register` creates a tenant + parent and returns a session (`access_token` + `dj_session` cookie):

```bash
curl -fsS -X POST http://127.0.0.1:8080/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"choose-a-strong-password","tenant_name":"family"}'
```

With `DAD_JOKE_PUBLIC_BASE_URL` set and `ALLOW_SIGNUP=true`, the OAuth login page also links to `/oauth/signup`. With email delivery configured (SMTP or `DAD_JOKE_PASSWORD_RESET_LOG_LINK`), it links to forgot-password and preserves any pending authorize query through reset so a mid-connect password change can finish at `/oauth/authorize?<params>` (standalone reset lands on a stable “return to your app/client” page with no bare authorize link). Auth details: [`docs/FEATURES.md`](docs/FEATURES.md#control-plane--auth).

Or run the full smoke path the CI job uses (register → PAT → agent token → heartbeat → MCP):

```bash
BASE_URL=http://127.0.0.1:8080 ./scripts/smoke-e2e.sh
```

Dev compose publishes MongoDB `27017` and server `8080`. The server runs non-root with a read-only root filesystem.

## Install the server (self-host)

Zero-to-MCP walkthrough (dev + prod, signup decision tree, `dj_agt_` warning): [`docs/SELF_HOST_QUICKSTART.md`](docs/SELF_HOST_QUICKSTART.md).

### Prerequisites

- Docker Engine + Compose v2
- A DNS name pointing at the host (for automatic HTTPS)
- Host ports **80** and **443** free

### Deploy with the public image

Public templates live under [`deploy/`](deploy/):

| File | Role |
| --- | --- |
| [`deploy/compose.prod.yml`](deploy/compose.prod.yml) | MongoDB + `ghcr.io/barzoj/dad-joke-server` + Caddy. Does **not** publish `27017` or `8080`. |
| [`deploy/Caddyfile`](deploy/Caddyfile) | TLS template; reverse-proxies to `server:8080`. |
| [`deploy/caddy-entrypoint.sh`](deploy/caddy-entrypoint.sh) | Renders one Caddy site block from `API_DOMAIN` / `MCP_DOMAIN`. |
| [`deploy/env.example`](deploy/env.example) | Copy to `deploy/.env` and edit. |

```bash
cp deploy/env.example deploy/.env
# Edit API_DOMAIN and MCP_DOMAIN (may be identical). Prefer ALLOW_SIGNUP=false.
docker compose -f deploy/compose.prod.yml --env-file deploy/.env up -d
```

`API_DOMAIN` is the ControlAPI / AgentAPI hostname; `MCP_DOMAIN` is the MCP hostname (`/mcp`). When both are the same value, the entrypoint emits a single-host site address. When they differ, it emits `{$API_DOMAIN}, {$MCP_DOMAIN}` in one block (Caddy rejects duplicate site addresses).

### Environment variables

Compose / `.env` values and server process env (defaults from `cmd/server` and `deploy/`):

<!-- docs-check:env-vars -->

| Variable | Default | Where | Purpose |
| --- | --- | --- | --- |
| `API_DOMAIN` | (required in prod `.env`) | `deploy/env.example`, Caddy | Public hostname for ControlAPI / AgentAPI |
| `MCP_DOMAIN` | (required in prod `.env`) | `deploy/env.example`, Caddy | Public hostname for `/mcp` (may equal `API_DOMAIN`) |
| `IMAGE_TAG` | `latest` | `deploy/env.example`, prod compose | `ghcr.io/barzoj/dad-joke-server` tag |
| `DAD_JOKE_MONGODB_URI` | `mongodb://127.0.0.1:27017` | server / compose | MongoDB connection URI (compose sets `mongodb://mongo:27017`) |
| `DAD_JOKE_MONGODB_DATABASE` | `dadjoke` | server / compose / `.env` | Database name |
| `DAD_JOKE_FACTS_RETENTION_DAYS` | `30` | server / compose / `.env` | Facts TTL and max fact age on ingest (valid `1..365`; invalid → process exits before listen) |
| `DAD_JOKE_HTTP_ADDR` | `:8080` | server / compose | HTTP listen address (stay internal behind the proxy) |
| `ALLOW_SIGNUP` | `true` in process default; prod compose / `.env` prefer `false` | server / compose / `.env` | When `false`, `POST /v1/auth/register` and `GET\|POST /oauth/signup` return `403` (no signup link on the OAuth login page) |
| `COOKIE_SECURE` | `true` | server / compose | Session cookie `Secure` flag (`false` only for local HTTP) |
| `DAD_JOKE_PUBLIC_BASE_URL` | (empty) | server / compose / `.env` | Absolute public origin (`https://host[:port]`, no path) for OAuth issuer + MCP resource metadata + password-reset links. Empty disables OAuth and password reset; PAT/session auth still works |
| `DAD_JOKE_OAUTH_CIMD_ALLOW_LOOPBACK` | `false` | server / `.env` | Test-only: when `true`, allow fetching Client ID Metadata Documents from loopback addresses (local HTTPS fixtures). Never enable in production |
| `DAD_JOKE_OAUTH_CIMD_FETCH_TIMEOUT` | `5s` | server / `.env` | CIMD HTTPS fetch timeout (`1s`..`1m`) |
| `DAD_JOKE_OAUTH_CIMD_MAX_BYTES` | `65536` | server / `.env` | Max CIMD document body size in bytes (`1024`..`1048576`) |
| `DAD_JOKE_OAUTH_CIMD_CACHE_TTL` | `1h` | server / `.env` | In-process TTL for successfully validated CIMD clients (`1s`..`24h`) |
| `DAD_JOKE_CREATE_USER_PASSWORD` | (empty) | server (`create-user`) | Password for `server create-user` when `--password` is omitted |
| `DAD_JOKE_SMTP_HOST` | (empty) | server / `.env` | SMTP host for password-reset email. Empty (and log-link off) disables password reset |
| `DAD_JOKE_SMTP_PORT` | `587` | server / `.env` | SMTP port (`1..65535`) |
| `DAD_JOKE_SMTP_USERNAME` | (empty) | server / `.env` | SMTP AUTH username (optional when the relay allows unauthenticated submit) |
| `DAD_JOKE_SMTP_PASSWORD` | (empty) | server / `.env` | SMTP AUTH password |
| `DAD_JOKE_SMTP_FROM` | (empty) | server / `.env` | From address for reset mail (required with `DAD_JOKE_SMTP_HOST`) |
| `DAD_JOKE_SMTP_TLS` | `starttls` | server / `.env` | SMTP TLS mode: `none`, `starttls`, or `tls` (implicit TLS) |
| `DAD_JOKE_PASSWORD_RESET_TOKEN_TTL` | `45m` | server / `.env` | Single-use reset token lifetime (`5m`..`24h`, Go duration) |
| `DAD_JOKE_PASSWORD_RESET_LOG_LINK` | `false` | server / `.env` | Dev-only: when `true` and SMTP is unset, log the reset link instead of sending email (off by default) |

<!-- /docs-check:env-vars -->

### TLS reverse proxy

Production compose bundles **Caddy** for automatic HTTPS on 80/443. Any reverse proxy works if it:

- Terminates TLS for your API / MCP hostnames
- Forwards to `server:8080` on the internal Docker network
- Does **not** publish MongoDB (`27017`) or the app port (`8080`) to the internet

### First credentials (`ALLOW_SIGNUP=false`)

`create-user` and `bootstrap` each create a **new** tenant. Use **one** path, not both — running both leaves an orphan tenant/PAT.

#### Path A (recommended): `create-user` → login → tokens

Creates a tenant + email/password user (works even when HTTP signup is disabled):

```bash
docker compose -f deploy/compose.prod.yml --env-file deploy/.env \
  exec server /server create-user --email you@example.com --password 'choose-a-strong-password'
# optional: --tenant-name family  (default tenant name = email)
```

Log in (`POST /v1/auth/login`; body fields `email`, `password` from TypeSpec `LoginRequest`):

```bash
curl -fsS -X POST https://api.your-server.example/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"choose-a-strong-password"}'
```

`200` JSON (`AuthSession`): `access_token` (`dj_ses_…`), `token_type` (`"Bearer"`), `expires_at`, and `user` (`id`, `email`, `tenant_id`). The same session is also set as an `HttpOnly` cookie `dj_session`. Use the bearer session for the next calls:

```bash
SESSION='dj_ses_<64 hex>'   # from access_token above

# Preferred: open /account/tokens in a browser (sign in at /account/login) to create a PAT.
# Advanced alternative (CreateApiKeyRequest: name):
curl -fsS -X POST https://api.your-server.example/v1/api-keys \
  -H "Authorization: Bearer ${SESSION}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"ops"}'
# 201 CreatedApiKey: id, name, prefix, token (dj_pat_… once), created_at, last_used_at, expires_at

PAT='dj_pat_<64 hex>'       # from /account/tokens or token above; or keep using SESSION

# Agent token for the Windows install (CreateAgentTokenRequest: name)
curl -fsS -X POST https://api.your-server.example/v1/agent-tokens \
  -H "Authorization: Bearer ${PAT}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"living-room-pc"}'
# 201 CreatedAgentToken: id, name, prefix, token (dj_agt_… once), created_at, last_used_at, expires_at
```

Store the raw `dj_agt_…` for [`install --token`](#install). Then [install the Windows agent](#install-the-windows-agent) and [connect an MCP client](#connect-an-mcp-client) with the PAT (or session). You can also create agent tokens via MCP `manage_agent_tokens` (`action=create`).

#### Path B (alternative): `bootstrap` only (PAT, no user)

Creates a tenant and prints one `dj_pat_…` to stdout (name `bootstrap`). There is **no** email/password user — you cannot `POST /v1/auth/login`. Use the PAT for ControlAPI / MCP / agent-token creation only:

```bash
docker compose -f deploy/compose.prod.yml --env-file deploy/.env \
  exec server /server bootstrap --tenant family
# stdout: dj_pat_<64 hex>  (once)

curl -fsS -X POST https://api.your-server.example/v1/agent-tokens \
  -H "Authorization: Bearer dj_pat_<64 hex>" \
  -H 'Content-Type: application/json' \
  -d '{"name":"living-room-pc"}'
```

### Backups and upgrades

```bash
MONGO_CONTAINER=dad-joke-mongo-1 ./scripts/backup-mongo.sh
# or: MONGO_URI='mongodb://…' RETENTION_DAYS=14 ./scripts/backup-mongo.sh
```

Upgrade by bumping `IMAGE_TAG` in `deploy/.env` (prefer a release tag such as `v0.0.x`), then:

```bash
docker compose -f deploy/compose.prod.yml --env-file deploy/.env pull
docker compose -f deploy/compose.prod.yml --env-file deploy/.env up -d
```

Release artifacts on each `v0.0.x` tag: Windows `dad-joke-windows-amd64.exe` (+ `.sha256`), generated winget multi-file manifests (`Barzoj.DadJoke*.yaml`), and multi-arch (`linux/amd64`, `linux/arm64`) image `ghcr.io/barzoj/dad-joke-server` tagged `v0.0.x` and `latest`.

## Connect an MCP client

- **Hosted offer (registry):** Dad Joke is published to the [official MCP Registry](https://registry.modelcontextprotocol.io) as `io.github.barzoj/dad-joke` (remote Streamable HTTP at `https://dj.barzoj.co/mcp`). Install from the registry in clients that support it, or paste that MCP URL. Metadata lives in repo-root [`server.json`](server.json); each `v*` release publishes the tag’s version via `mcp-publisher` (GitHub OIDC).
- **Self-host endpoint:** `https://mcp.your-server.example/mcp` (Streamable HTTP)
- **Auth (OAuth, preferred):** When `DAD_JOKE_PUBLIC_BASE_URL` is set to the public origin clients use, the server is its own OAuth 2.1 authorization server with PKCE. MCP clients discover protected-resource metadata (including from a `401` `WWW-Authenticate` challenge), use an HTTPS Client ID Metadata Document URL as `client_id` when advertised (`client_id_metadata_document_supported`), or fall back to dynamic client registration, then complete authorize + token in the browser. CIMD fetches are https-only with size/time limits, no redirects, and SSRF allowlisting of resolved IPs with DialContext pinned to those addresses only (optional test-only loopback via `DAD_JOKE_OAUTH_CIMD_ALLOW_LOOPBACK`). Authorization responses include RFC 9207 `iss` (issuer = that public origin); metadata also advertises `authorization_response_iss_parameter_supported`. The consent page supports Allow and Deny. No third-party IdP. When `ALLOW_SIGNUP=true`, login links to `/oauth/signup`. When email delivery is configured, login also links to forgot-password.
- **Auth (PAT, Advanced):** `Authorization: Bearer dj_pat_…` (or a user session `dj_ses_…`) remains available when a client cannot do OAuth. Create, list, and revoke PATs on **`/account/tokens`** (sign in at `/account/login`).

Example generic client config (Advanced PAT header):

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

For Claude Connectors / ChatGPT-style OAuth clients, point the connector at the MCP URL (or install `io.github.barzoj/dad-joke` from the registry) and complete browser login/consent with a parent account. Set `DAD_JOKE_PUBLIC_BASE_URL` to that same public origin (scheme + host [+ port] only; no path).

**Tools (12):** each has a human `title` and MCP annotations (`readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`). Read-only: `list_machines`, `get_machine`, `list_events`, `list_facts`, `get_usage`, `search_policy_catalog`, `manage_profile`, `get_policy_status`. Not read-only (destructive): `assign_policy`, `run_script` (`openWorldHint=true`; arbitrary script payload), `get_job` (includes `action=cancel`), `manage_agent_tokens` (`create`/`list`/`revoke`). Full contract: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#remote-mcp-streamable-http).

Sample prompt: *List my machines, then create an agent token named `laptop` and show the new token id (not the secret if already shown).*

## Install the Windows agent

### Requirements

- Windows 10/11 **Home** or higher (Pro/Enterprise compatible)
- Elevated PowerShell (Administrator) for enrollment (`install`)

### Install with winget (binary only)

When the package is available in winget community sources:

```powershell
winget install --id Barzoj.DadJoke
```

`winget` installs the portable `dad-joke` command only — it does **not** register the Windows service, write `config.json`, or enroll with a backend. After winget finishes, open an **elevated** PowerShell and run enrollment (`install --token` / `--backend-url`) as in [Install](#install) below (same flags as a manual download).

Each GitHub Release also attaches the generated multi-file winget manifests (`Barzoj.DadJoke*.yaml`) produced from that tag’s asset SHA-256 so they can be submitted to `microsoft/winget-pkgs` without hand-maintained version drift. Manifests contain no tokens or secrets.

### Download and verify (manual)

1. Download `dad-joke-windows-amd64.exe` and `dad-joke-windows-amd64.exe.sha256` from the [latest Release](https://github.com/barzoj/dad-joke/releases/latest).
2. Verify the checksum:

```powershell
Get-FileHash .\dad-joke-windows-amd64.exe -Algorithm SHA256
Get-Content .\dad-joke-windows-amd64.exe.sha256
# Compare the hashes; abort if they differ.
```

### Install

Create an agent token on the server first (`dj_agt_…`). Then, from an elevated PowerShell (download directory, or any directory if `dad-joke` is already on `PATH` via winget):

<!-- docs-check:install-flags -->

```powershell
.\dad-joke-windows-amd64.exe install --token dj_agt_<64 hex> --backend-url https://api.your-server.example --heartbeat-interval 60 --sample-interval 60
```

| Flag | Required | Notes |
| --- | --- | --- |
| `--token` | No | Backend-issued agent token; must start with `dj_agt_…` (PAT/`dj_pat_…` and other prefixes are rejected). If omitted, a local 64-char hex token is generated and printed once. Empty/whitespace values are rejected. With `--backend-url`, install verifies the token via `POST /v1/heartbeat` before leaving the service running: unknown/revoked → HTTP **401** and rollback; unreachable backend / timeout / non-401 HTTP errors also fail closed (distinct `enroll: heartbeat failed…` message, not mistaken for a bad token). Reinstall without `--token` preserves an existing token (including a legacy PAT); to repair a silent-401 install, re-run with a live `dj_agt_…`. |
| `--backend-url` | No | AgentAPI base URL. Must be `https://` except loopback `http://` (`127.0.0.1` / `::1` / `localhost`). No URL userinfo. Empty = local-only (no heartbeat / no facts upload; sampler still queues non-empty batches locally). |
| `--heartbeat-interval` | No | Seconds (≥ 1). Default when unset in config is `60`. |
| `--sample-interval` | No | Facts sampling period in seconds (`15..300`). Default when unset in config is `60`. Preserved across reinstall/self-update unless this flag is passed. |

<!-- /docs-check:install-flags -->

Install outcome lines include `machine_id=…` and `token=…` / `token=(set from --token)` / `token=(preserved)`.

### What install changes on the machine

- Copies the binary to `C:\Program Files\DadJoke\dad-joke.exe`
- Writes `C:\ProgramData\DadJoke\config.json` (`machine_id`, `token`, optional `backend_url` / `heartbeat_interval_seconds` / `sample_interval_seconds`, release poll settings; optional `policy_drift_interval_seconds` for a non-default drift compare period — not an install flag)
- Creates `C:\ProgramData\DadJoke\facts\` durable upload queue (`SYSTEM` + `Administrators` only)
- Registers Windows service **`DadJoke`** (LocalSystem, delayed auto-start, SCM restart recovery)
- Adds outbound firewall rule **`DadJoke`** for the installed binary
- Applies `SYSTEM` + `Administrators` ACLs on install and data paths

### Verify

```powershell
Get-Service DadJoke
# Status should be Running
```

Confirm the machine appears via ControlAPI `GET /v1/machines` or MCP `list_machines` (status `online` when last seen within ~3 minutes).

### Update behaviour

The running service polls GitHub Releases (default `poll_interval_seconds=60`), downloads `dad-joke-windows-amd64.exe`, verifies the published `.sha256`, applies the staged binary, and restarts the service. The agent token is never sent on updater HTTP.

### Reinstall

Running `install` again is idempotent:

- Stops the `DadJoke` service and any remaining interactive session agents (`dad-joke.exe session`) before replacing the binary, then restarts the service.
- `machine_id` is **never** replaced once present.
- `token` is preserved unless you pass `--token` (then the new value is stored verbatim).
- `--backend-url` / `--heartbeat-interval` alone update those fields only; they do **not** rotate the token.

### Uninstall

```powershell
& 'C:\Program Files\DadJoke\dad-joke.exe' uninstall
```

Stops the service and session agents, then removes the `DadJoke` service, firewall rule, `C:\Program Files\DadJoke`, and `C:\ProgramData\DadJoke` (including `config.json`). Requires Administrator. Safe to run when nothing is installed.

## Troubleshooting

| Symptom | Likely cause | Fix |
| --- | --- | --- |
| `administrator privileges required` / access denied | Not elevated | Re-run from an elevated PowerShell |
| SmartScreen / Defender blocks the `.exe` | Unsigned download prompt | Unblock only after verifying the `.sha256`; prefer the official GitHub Release asset |
| `--backend-url` rejected | `http://` non-loopback, missing scheme, or userinfo in the URL | Use `https://api.your-server.example` (loopback `http://` only for local debug) |
| No heartbeat / machine stays offline | Firewall, DNS, wrong URL, or revoked token (`401`) | Check `Get-Service DadJoke`, resolve the API host, confirm the agent token is active |
| Event ingest `400` (timestamp) | Client clock skewed more than ~5 minutes ahead | Sync Windows time; retry |
| Uninstall hangs then continues | Service stop wait (~60s) timed out | Wait for uninstall to finish; confirm with `Get-Service DadJoke` (should be absent) |
| Server `/healthz` → `503` | MongoDB down or unreachable | Check the `mongo` container / `DAD_JOKE_MONGODB_URI`; fix connectivity then retry |
| Login / auth `429` | Repeated failed logins (per-IP / per-email limits) | Wait for `Retry-After`; use a valid password; avoid brute-force scripts |
| Caddy cannot obtain a certificate | DNS not pointing at the host, or ports 80/443 blocked | Fix DNS A/AAAA records; open 80/443; ensure `API_DOMAIN` / `MCP_DOMAIN` match public names |

## Security notes

- Never commit `deploy/.env` or real tokens.
- Prefer `ALLOW_SIGNUP=false` in production; create users with `server create-user`.
- Treat `dj_pat_…` / `dj_agt_…` / `dj_ses_…` as secrets; raw values appear only at creation time.
- See [`SECURITY.md`](SECURITY.md) for reporting vulnerabilities and [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md) for the threat model.

## Public pages

`cmd/server` serves a public HTML landing at `GET /` and renders the stable markdown pages as HTML (same prose; embedded at build time):

| Page | HTTP | Repo markdown (directory forms) |
| --- | --- | --- |
| Landing | `/` | — |
| Privacy | `/privacy` | [`PRIVACY.md`](PRIVACY.md) |
| Safety | `/safety` | [`SAFETY.md`](SAFETY.md) |
| FAQ | `/faq` | [`FAQ.md`](FAQ.md) |
| Pricing | `/pricing` | [`PRICING.md`](PRICING.md) |

Signup CTA on the landing links to `/oauth/signup` only when `ALLOW_SIGNUP` is true and OAuth is enabled (`DAD_JOKE_PUBLIC_BASE_URL` set); otherwise the primary CTA is sign-in (`/account/login`). Trailing-slash doc URLs redirect to the canonical path. These routes do not shadow `/mcp`, `/oauth/*`, `/.well-known/*`, `/healthz`, `/account/*`, or the HTTP APIs.

## Development

```bash
make generate   # TypeSpec → OpenAPI → oapi-codegen (gen/ is gitignored)
make test       # go test ./...
make vet
make build
make build-windows
make build-server
make cover      # race + coverage floor (needs CGO; set DAD_JOKE_MONGODB_URI for DAL tests)
```

Windows VERSIONINFO, Pro interactive E2E, docs gates, and contribution rules: [`docs/DEVELOPMENT.md`](docs/DEVELOPMENT.md). Agent/review guidance: [`AGENTS.md`](AGENTS.md). Canonical architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

```bash
./scripts/docs-check.sh
./scripts/docs-check_test.sh
./scripts/no-leak-check.sh
./scripts/release-promote_test.sh
```

## License

[AGPL-3.0](LICENSE) — see [`LICENSE`](LICENSE).

Assistant plugins and connector packages (when packaged separately for assistant directories) use a **permissive** license; this repository’s server and agent remain AGPL-3.0.
