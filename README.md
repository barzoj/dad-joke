# Dad Joke

Open-source parental control and native policy enforcement for **Windows Home** — a hardened LocalSystem agent plus a self-hosted control plane you can drive from an API or a remote MCP client.

[![CI](https://github.com/barzoj/dad-joke/actions/workflows/ci.yml/badge.svg)](https://github.com/barzoj/dad-joke/actions/workflows/ci.yml)
[![Security](https://github.com/barzoj/dad-joke/actions/workflows/security.yml/badge.svg)](https://github.com/barzoj/dad-joke/actions/workflows/security.yml)
[![Coverage](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/barzoj/dad-joke/badges/coverage.json)](https://github.com/barzoj/dad-joke/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/barzoj/dad-joke)](https://github.com/barzoj/dad-joke/releases/latest)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)

## Table of contents

- [What & why](#what--why)
- [Features](#features)
- [Architecture at a glance](#architecture-at-a-glance)
- [Quick start](#quick-start)
- [Install the server (self-host)](#install-the-server-self-host)
- [Connect an MCP client](#connect-an-mcp-client)
- [Install the Windows agent](#install-the-windows-agent)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Development](#development)
- [License](#license)

## What & why

Windows Home families need real parental controls without buying Enterprise tooling or sending traffic to a vendor cloud. Dad Joke is built for that:

- The **child session** is a Standard User.
- The **agent** is a Windows Service under `LocalSystem`, with binaries and config locked to `SYSTEM` + `Administrators`.
- A **self-hosted control plane** (AgentAPI + ControlAPI + remote MCP) lets a parent — or an assistant talking MCP — manage machines, policies, jobs, and tokens.
- Everything is **open source** and **self-hosted**. There is no Dad Joke SaaS; you run the server.

Design and threat-model details live in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md), and [`SECURITY.md`](SECURITY.md).

## Features

Only what exists on `main` today:

- **Windows service agent** — delayed auto-start under `LocalSystem`, SCM failure recovery (restart), outbound firewall allow rule for the agent binary, strict `SYSTEM` + `Administrators` ACLs on install and data directories.
- **Heartbeat & machine inventory** — agent posts `POST /v1/heartbeat` (includes `time_zone` / `utc_offset_minutes`); ControlAPI lists machines with computed `online` / `offline` status.
- **Versioned low-level policies** — typed `PolicyDocument` desired state per machine (`schema: 1`, `machine[]` / `users` SID map of MS-GPREG registry entries, optional `extras.logon_hours` / `extras.scheduled_app_blocks`). The assignment is the source of truth; `policies` is a derived document recomputed by the pure resolver. ControlAPI `PUT /v1/machines/{id}/assignment` and MCP `assign_policy` resolve before any write; `preview=true` returns the would-be document and writes nothing. Invalid assignment → `400` (nothing written); assignment `expected_version` mismatch → client `409` only; internal policy version conflicts are retried and never surface as client `409` (persistent failure → `5xx`, repaired by startup reconcile of all assignments). `policies.version` bumps only on semantic change; semantic no-ops refresh `source_rev`. Compiled policy is read-only via ControlAPI `GET .../policy` and AgentAPI `GET /v1/policy`. The Windows service fetches the document via AgentAPI when `desired_policy_version` is ahead of `applied_policy_version` and reconciles Administrative Templates into Local GPO `Registry.pol` (machine + per-user), with live `HKU\<SID>` writes when that hive is loaded. Ordinary `machine[]` AppLocker `SrpV2\Exe` entries are also applied on Pro/Server (`AppIDSvc` + effective `Set-AppLockerPolicy` + policy conversion); a stopped `AppIDSvc` is started, a running one is left running (never restarted); Deny is SID-scoped; teardown removes only our rules and flushes via `gpupdate` + conversion (no service restart). `applied_policy_version` advances only after a clean apply. `extras.logon_hours` is applied to the local SAM via `NetUserGetInfo`/`NetUserSetInfo` (single API; Get returns raw GMT; Set converts local→GMT; equal-skip/drift compare in the GMT domain; removal always writes); the product 168-bit mask is local wall-clock (bit 0 = Sunday 00:00). When a listed SID has an Active/Disc interactive session and the mask forbids now, the service ends that session with `WTSLogoffSession` (never `WTSDisconnectSession`, never AutoLogon/`LogonUser` to create a session). Privileged SIDs and the agent service account are refused. Removal always writes the captured previous hours (or all-allowed); re-applying the same owned mask is a no-op. `extras.scheduled_app_blocks` is evaluated locally by the agent (offline-capable): while a weekly window is active it synthesizes the same AppLocker Exe path as `block_exe` (allow baseline guaranteed), warns in the child's session `warn_minutes` before start (`WTSQueryUserToken` + `CreateProcessAsUser`), and at window start applies AppLocker first (stamp immediately before that write), confirms enforcement (event 8001 strictly after the stamp and effective deny rules present; no lookback; bounded timeout + unconfirmed fact + retry), then terminates only matching processes in that SID's session (confirm/terminate `policy.result` facts carry timestamps; never other users / protected / the agent). `get_policy_status` reports scheduled-block active/next-transition. Every ~5 minutes the same serialized apply path compares live owned state (registry `.pol` + live HKLM/HKU when loaded, AppLocker Exe rule IDs, SAM hours) against the manifest; on drift it re-applies and emits one `policy.drift` fact (clean ticks emit none; foreign entries are ignored; registry/AppLocker drift never logs anyone off). The session agent does not apply policy.
- **One-shot jobs** — enqueue `powershell` or `cmd` scripts; agent claims under a Job Object with hard timeouts, 64 KiB I/O caps, and local JSONL audit.
- **Events** — agent telemetry ingest with idempotent `event_id`s and a 30-day MongoDB TTL.
- **Facts & usage** — Windows agent samples interactive sessions (`session.state`) and per-user processes (`proc.sample`) on `sample_interval_seconds` (default 60), queues batches under `ProgramData\DadJoke\facts\` (20 MiB cap, `SYSTEM`+`Administrators` ACL), and uploads to AgentAPI `POST /v1/facts` with durable retry. The per-session agent also tracks the **foreground app** (`fg.sample`: exe/path/pid/title≤256 runes/raw `idle_s`) over versioned IPC; the service validates and enqueues into the same queue (no agent → no fabricated samples). Ingest is append-only and idempotent on `(stream_id, seq)` (retention via `DAD_JOKE_FACTS_RETENTION_DAYS`, default 30 days). ControlAPI `GET /v1/machines/{machine_id}/facts?from&to` (and MCP `list_facts`) returns raw facts including window titles over a time range and accepts kinds `policy.result` / `policy.drift` (`dur_s` must be 0; optional `version` / `ok`); `GET /v1/machines/{machine_id}/usage?date=` returns per-app `seconds` / `fg_seconds` for one machine-local calendar day.
- **Self-update** — SHA-256–verified updates from GitHub Releases (poll interval default 60s); automatic service restart after apply.
- **Multi-tenant backend** — local email/password auth, revocable sessions (`dj_ses_…`), agent tokens (`dj_agt_…`), API keys (`dj_pat_…`).
- **Builtin policy catalog** — product-global definitions (`GET /v1/policy-definitions`, optional `?q=`; `GET /v1/policy-definitions/{id}`) seeded at server startup (`builtin:logon_hours` with optional `warn_minutes` before logoff toast, `builtin:applocker.block_exe`, `builtin:applocker.block_apps_scheduled`, `builtin:disable_taskmgr`, `builtin:no_control_panel`). Keys exist only as emit of a known definition; privileged SIDs and unsafe AppLocker path-only rules are refused. MCP `search_policy_catalog` lists/searches the same set. Assignment is the sole writer of compiled T-25 documents (no direct ControlAPI PUT of a raw `PolicyDocument`).
- **Builtin policy profiles (blueprints)** — product-global named compositions of catalog settings (`GET /v1/profiles`; `GET /v1/profiles/{id}`) seeded at server startup (`builtin:school_hours`, `builtin:block_exe`, `builtin:lockdown_ui`, `builtin:games_evening`). Settings reference `definition_id` only; child-specific params use `$CHILD_SID` / `$EXE_SHA256` placeholders bound at assignment time. **Builtin-only** (no tenant CRUD). `builtin:games_evening` is schedule-only (20:00–08:00 daily, warn 10m) with no concrete apps — assign with a `rules` override. MCP `manage_profile` (`action=list|get`); MCP `assign_policy` / ControlAPI assignment PUT compile profiles onto a machine.
- **Remote MCP** — Streamable HTTP at `/mcp` with twelve tools (each with a human `title` and MCP annotations: `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`): `list_machines`, `get_machine`, `assign_policy`, `run_script`, `get_job`, `list_events`, `list_facts`, `get_usage`, `manage_agent_tokens`, `search_policy_catalog`, `manage_profile`, `get_policy_status`. Optional OAuth 2.1 + PKCE (own authorization server) when `DAD_JOKE_PUBLIC_BASE_URL` is set; bearer PAT/session auth always remains available.

## Architecture at a glance

AgentAPI and ControlAPI share a single `cmd/server` binary and one MongoDB-backed DAL: agents speak **AgentAPI** with `dj_agt_…` bearer tokens; parents and MCP clients speak **ControlAPI** / **MCP** with `dj_pat_…` or session credentials. The Windows agent never applies product logic itself beyond reconciling desired state and running claimed jobs.

On Windows the agent is **two processes, one binary**: a `LocalSystem` service in Session 0 (network, secrets, facts queue, job worker, **session supervision**, IPC server, **Administrative Templates + AppLocker Exe + logon-hours apply**) and a per-user `dad-joke.exe session` process in each interactive session (GUI access; no token, no network, no `config.json`; IPC client). The service launches, restarts, and stops session agents, and speaks a versioned named-pipe protocol (`ProtocolVersion` = 1) with each session agent.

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

Full design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md). Threat model: [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md). Reporting: [`SECURITY.md`](SECURITY.md).

## Quick start

Five minutes on a machine with Docker Compose v2:

```bash
docker compose up --build
curl -fsS http://127.0.0.1:8080/healthz
# {"status":"ok"}
```

Register a user (dev compose sets `ALLOW_SIGNUP=true`). `POST /v1/auth/register` creates a tenant + parent and returns a session (`access_token` + `dj_session` cookie):

```bash
curl -fsS -X POST http://127.0.0.1:8080/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"you@example.com","password":"choose-a-strong-password","tenant_name":"home"}'
```

When OAuth is enabled (`DAD_JOKE_PUBLIC_BASE_URL` set) and `ALLOW_SIGNUP=true`, the authorize login page also links to a server-rendered **Sign up** form at `/oauth/signup` (email, password, confirmation). Success creates the same tenant + parent + session, then continues the pending OAuth authorize redirect when authorize parameters were preserved through signup.

When email delivery is configured (SMTP or explicit dev log-link mode) and `DAD_JOKE_PUBLIC_BASE_URL` is set, the login page shows **Forgot password?** → `/oauth/forgot-password`. The emailed link opens `/oauth/reset-password?token=…` to set a new password. Matching JSON APIs: `POST /v1/auth/password-reset/request` (`{"email":…}` → identical `{"ok":true}` whether or not the address exists, and the same ack when token store or mail delivery fails after lookup) and `POST /v1/auth/password-reset/confirm` (`token`, `password`, `password_confirm` → `204`). Confirm claims the single-use token, then writes the new argon2id hash and `password_changed_at` in one user-document update (no multi-document transaction). Web sessions and OAuth access/refresh tokens issued at or before that instant are rejected at auth time; outstanding reset tokens and auth codes with the same cutoff are likewise invalid. Login/authorize re-check the password hash after verify and after mint (fail closed on lookup errors), and mint credentials with `CreatedAt` strictly after `password_changed_at` so same-millisecond post-reset login works. Physical cleanup of old sessions/tokens is best-effort. Personal access tokens and agent tokens are unchanged. Without delivery configured, the feature is disabled (no login link; endpoints return `403`).

Or run the full smoke path the CI job uses (register → PAT → agent token → heartbeat → MCP):

```bash
BASE_URL=http://127.0.0.1:8080 ./scripts/smoke-e2e.sh
```

Dev compose publishes MongoDB `27017` and server `8080`. The server runs non-root with a read-only root filesystem.

## Install the server (self-host)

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
# optional: --tenant-name home  (default tenant name = email)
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

# Optional but recommended for MCP / automation: issue a PAT (CreateApiKeyRequest: name)
curl -fsS -X POST https://api.your-server.example/v1/api-keys \
  -H "Authorization: Bearer ${SESSION}" \
  -H 'Content-Type: application/json' \
  -d '{"name":"ops"}'
# 201 CreatedApiKey: id, name, prefix, token (dj_pat_… once), created_at, last_used_at, expires_at

PAT='dj_pat_<64 hex>'       # from token above; or keep using SESSION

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
  exec server /server bootstrap --tenant home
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

Release artifacts on each `v0.0.x` tag: Windows `dad-joke-windows-amd64.exe` (+ `.sha256`) and multi-arch (`linux/amd64`, `linux/arm64`) image `ghcr.io/barzoj/dad-joke-server` tagged `v0.0.x` and `latest`.

## Connect an MCP client

- **Endpoint:** `https://mcp.your-server.example/mcp` (Streamable HTTP)
- **Auth (PAT):** `Authorization: Bearer dj_pat_…` (or a user session `dj_ses_…`)
- **Auth (OAuth):** When `DAD_JOKE_PUBLIC_BASE_URL` is set to the public origin clients use (for example `https://mcp.your-server.example`), the server is its own OAuth 2.1 authorization server with PKCE. MCP clients discover protected-resource metadata (and get `WWW-Authenticate: … resource_metadata=…` on `401`), register via dynamic client registration if needed, and complete authorize + token. The login/consent page accepts the existing parent email/password. When `ALLOW_SIGNUP=true`, that page links to `/oauth/signup` for self-serve registration (same tenant + session as `POST /v1/auth/register`, then continues authorize). When email delivery is configured, that page also links to forgot-password (`/oauth/forgot-password` / `/oauth/reset-password`). Access tokens are opaque `dj_oat_…` bound to `{DAD_JOKE_PUBLIC_BASE_URL}/mcp`. No third-party IdP is required. PAT auth keeps working with OAuth on or off.

Example generic client config (PAT):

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

For Claude Connectors / ChatGPT-style OAuth clients, point the connector at the MCP URL above and complete the browser login/consent with a parent account. Set `DAD_JOKE_PUBLIC_BASE_URL` to that same public origin (scheme + host [+ port] only; no path).

**Tools (12):** each has a human `title` and MCP annotations (`readOnlyHint` / `destructiveHint` / `idempotentHint` / `openWorldHint`). Read-only: `list_machines`, `get_machine`, `list_events`, `list_facts`, `get_usage`, `search_policy_catalog`, `manage_profile`, `get_policy_status`. Not read-only (destructive): `assign_policy`, `run_script` (`openWorldHint=true`; arbitrary script payload), `get_job` (includes `action=cancel`), `manage_agent_tokens` (`create`/`list`/`revoke`).

Sample prompt: *List my machines, then create an agent token named `laptop` and show the new token id (not the secret if already shown).*

## Install the Windows agent

### Requirements

- Windows 10/11 **Home** or higher (Pro/Enterprise compatible)
- Elevated PowerShell (Administrator)

### Download and verify

1. Download `dad-joke-windows-amd64.exe` and `dad-joke-windows-amd64.exe.sha256` from the [latest Release](https://github.com/barzoj/dad-joke/releases/latest).
2. Verify the checksum:

```powershell
Get-FileHash .\dad-joke-windows-amd64.exe -Algorithm SHA256
Get-Content .\dad-joke-windows-amd64.exe.sha256
# Compare the hashes; abort if they differ.
```

### Install

Create an agent token on the server first (`dj_agt_…`). Then, from an elevated PowerShell in the download directory:

<!-- docs-check:install-flags -->

```powershell
.\dad-joke-windows-amd64.exe install --token dj_agt_<64 hex> --backend-url https://api.your-server.example --heartbeat-interval 60 --sample-interval 60
```

| Flag | Required | Notes |
| --- | --- | --- |
| `--token` | No | Backend-issued agent token (e.g. `dj_agt_…`). If omitted, a local 64-char hex token is generated and printed once. Empty/whitespace values are rejected. |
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

The coverage badge is a free [shields.io endpoint](https://shields.io/badges/endpoint-badge) reading `coverage.json` from the orphan `badges` branch (updated on each push to `main` by the Coverage job; no third-party coverage SaaS or secrets).

Dependency updates: install the free [Renovate GitHub App](https://github.com/apps/renovate) on this repository so `renovate.json` can open weekly grouped patch/minor PRs (and immediate security updates). PRs are also gated by GitHub Dependency Review (`fail-on-severity: high` plus a deny-list for licenses incompatible with AGPL-3.0).

## Development

```bash
make generate   # TypeSpec → OpenAPI → oapi-codegen (gen/ is gitignored)
make test       # go test ./...
make vet
make build      # local dad-joke binary
make build-windows  # windows/amd64 exe + VERSIONINFO (go-winres from VERSION)
make build-server
make cover      # race + coverage floor (needs CGO; set DAD_JOKE_MONGODB_URI for DAL tests)
```

Windows agent builds (`scripts/build.ps1`, `make build-windows`, CI/release) embed a PE `VERSIONINFO` resource via pinned `go tool go-winres` so Explorer / Task Manager show `FileDescription` (`Dad Joke Parental Control Agent`), `ProductName` (`Dad Joke`), `CompanyName` / `LegalCopyright` (`Barzoj B.V.`), `OriginalFilename` (`dad-joke.exe`), and `FileVersion` / `ProductVersion` from the same build version as `-ldflags` (dev default `0.0.1-dev`; release tags strip a leading `v`). Generated `*.syso` files are gitignored and produced at build time; plain `go build` / `go test` without the generator still work (including non-Windows targets).

Agent and review guidance: [`AGENTS.md`](AGENTS.md). Canonical architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

Native policy spike (T-24): `go test -tags=spike ./e2e/policy-spike/...` on Windows (CI workflow [`.github/workflows/policy-spike.yml`](.github/workflows/policy-spike.yml)); findings in [`docs/policy-spike-findings.md`](docs/policy-spike-findings.md).

Windows E2E (`go test -tags=e2e ./e2e/...`) runs Administrative Templates apply, AppLocker Exe enforce, logon-hours SAM apply, scheduled app-block terminate (hosted), and policy drift restore against a mock AgentAPI on GitHub-hosted `windows-latest`. Hosted AppLocker cases require CreateProcess of the probe as the target user to fail to create after deny with AppLocker/group policy (Win32 1260 / `blocked by group policy`); 1314, scheduled-task registration failures, and `0xC0000142` (console init / no window station) are not a pass. Launch helpers use `CreateProcessWithLogonW` with `CREATE_NO_WINDOW` (not `CreateProcessAsUser` / `CREATE_NEW_CONSOLE`) so elevated Pro SSH without `SeAssignPrimaryTokenPrivilege` still creates the probe. Effective XML and `Test-AppLockerPolicy` are failure evidence only. Hosted logon-hours cases assert real `LogonUser` failure with Win32 **1328** (`ERROR_INVALID_LOGON_HOURS`) outside the window (not a mask read-back). Hosted drift cases assert the live registry value / effective AppLocker deny / SAM hours are restored and exactly one `policy.drift` is ingested (zero on no-op intervals). Hosted scheduled-block cases assert termination of only the target user's matching processes plus a `policy.result` terminate fact. Windows 11 Pro interactive cases (`TestPolicyApplyPro_*`, `TestAppLockerPro_*`, `TestLogonHoursPro_*`, `TestPolicyDriftPro_*`, `TestAssignmentPro_*`, `TestScheduledBlockPro_*`) are in the same package and `t.Skip` unless `DAD_JOKE_E2E_WIN11_PRO=1` (hosted CI must not set this; Pro is run by us after CI is green — SKIP when off, never vacuous PASS). AppLocker Pro restore/clear helpers use the product `SetAppLockerPolicyXML` convert-until-fresh path (stamp before Set, require `Exe.AppLocker` newer, bounded converter retry; never restart `AppIDSvc`; clear does not `FlushAppLockerCache`); `TestAppLockerPro_TeardownFlushRequired`'s restored control must allow launch within 10 s. Logon-hours / drift / assignment / scheduled-block Pro cases additionally require `DAD_JOKE_E2E_CONSOLE_USER` naming an already Active console standard user; when the Pro gate is on, a missing env var or no Active session fails the test (the product never AutoLogon / `LogonUser`-to-create-session / unlock / logoff / kill / restart AppIDSvc). `TestScheduledBlockPro_*` targets that console user's SID and launches the probe into their non-zero WTS session through an `e2ediag`-only agent control path (`WTSQueryUserToken` + `CreateProcessAsUser`, same as the warn toast) — a plain elevated remote shell lacks `SeTcbPrivilege`, and session-0 CPWL throwaway launches are skipped by the product on purpose. After terminate it launches again immediately (no test-side wait for enforcement) and requires AppLocker deny (1260) plus an 8004 event newer than the window start. Assignment Pro builds documents with the real resolver from builtin profiles + `vars` (including `builtin:block_exe` AppLocker then open):

`go test` runs with the `e2e` directory as its working directory, so `DAD_JOKE_BIN` must be an absolute path to an `e2ediag`-built `dad-joke.exe` (same tags as CI Windows E2E).

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_E2E_CONSOLE_USER='consoleuser'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestPolicyApplyPro_|TestAppLockerPro_|TestLogonHoursPro_|TestPolicyDriftPro_|TestAssignmentPro_|TestScheduledBlockPro_'
```

Scheduled-block Pro only:

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_E2E_CONSOLE_USER='consoleuser'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestScheduledBlockPro_'
```

Contributions: open a PR against `main`. Any change that affects user-visible behaviour, install/upgrade steps, config keys, env vars, CLI flags, release artifacts, or an HTTP/MCP API **must** update this README (and `docs/` when design changes) in the same PR.

Docs gate (links, install flags, env vars, Mermaid):

```bash
./scripts/docs-check.sh
./scripts/docs-check_test.sh
./scripts/no-leak-check.sh
./scripts/release-promote_test.sh
```

## License

[AGPL-3.0](LICENSE) — see [`LICENSE`](LICENSE).
