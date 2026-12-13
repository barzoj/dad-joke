# Privacy

Stable public page for directory listings and operators. Describes **current** control-plane and agent behaviour in this repository. Hosted offers use the same mechanisms configured by environment variables; nothing here is specific to one deployment.

Related: [`SAFETY.md`](SAFETY.md), [`FAQ.md`](FAQ.md), [`PRICING.md`](PRICING.md), [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

## Who operates the data

| Mode | Who holds the data |
| --- | --- |
| **Self-host** | You run `cmd/server` and MongoDB. All tenant data stays in your deployment. |
| **Hosted** | A third party runs the same open-source server. The public hosted offer is at [https://dj.barzoj.co](https://dj.barzoj.co). Features and retention are still controlled by the same env vars and code defaults documented below. |

## Account data

When email/password auth is used, the control plane stores:

- Parent **email** (lowercased/trimmed) and **argon2id** `password_hash` (never returned in API JSON or logs)
- **Tenant** membership (`tenant_id`)
- Optional `password_changed_at` when a password is replaced
- Revocable **sessions** (`dj_ses_…`, hashed at rest)
- Optional **OAuth** clients, auth codes, and opaque access/refresh tokens (`dj_oat_…` / `dj_ort_…`, hashed at rest) when `DAD_JOKE_PUBLIC_BASE_URL` is set
- **API keys** (`dj_pat_…`) and **agent tokens** (`dj_agt_…`): SHA-256 hash + non-secret prefix only after creation; the raw secret is returned once on `201 Created` (HTTP) or once on the parent `/account/tokens` create response (HTML)

Signup and password reset are env-gated (see [Signup and password reset](#signup-and-password-reset)).

## Machine and telemetry data

### Heartbeat / machines

Agents send heartbeats with `machine_id`, agent version, hostname, OS version, applied policy version, and timezone fields. The server upserts a per-tenant machine document and derives online/offline from `last_seen_at` at read time.

### Facts (usage samples and markers)

The Windows agent uploads append-only **facts** to AgentAPI `POST /v1/facts`. Current kinds include:

- `session.state` — interactive session presence
- `proc.sample` — per-user process samples (feeds usage buckets `app:<exe>`)
- `fg.sample` — foreground window samples: executable path/name, PID, **window title** (truncated to 256 runes), and raw idle seconds
- `policy.result` / `policy.drift` — policy apply / drift markers (`dur_s` must be 0)
- Other marker kinds the agent may emit (for example `queue.dropped`, `session.restarted`)

ControlAPI `GET /v1/machines/{machine_id}/facts` and MCP `list_facts` return raw facts for a required `[from,to)` range (including window titles when present). Daily usage aggregates live in `usage_daily` (per-exe `seconds` / `fg_seconds`) and are **not** expired by the facts TTL.

### Events

AgentAPI `POST /v1/events` accepts compact telemetry batches: `event_id`, `ts`, `type`, and an opaque JSON `payload`. ControlAPI / MCP `list_events` lists them tenant-scoped.

### Jobs / script output

One-shot jobs (`powershell` / `cmd`) store the script payload and terminal `stdout` / `stderr` (each capped at 64 KiB) on the job record. MCP `run_script` / `get_job` and ControlAPI job routes expose that data to the authenticated tenant. Jobs use a mandatory `expires_at` for unclaimed work; there is **no** Mongo TTL index that auto-deletes completed job documents in the current code.

### Audit logs

Sensitive control-plane actions append to `audit_logs` (for example token issue/revoke, job create/claim/complete/cancel). Audit entries are not covered by the facts/events TTLs.

## Retention

<!-- docs-drift:retention -->

| Data | Retention | Env / constant |
| --- | --- | --- |
| **Facts** | Default **30** days (valid **1..365**). Mongo TTL index `ttl_facts_ts_server` on `ts_server`; list APIs omit rows older than retention. Invalid env values prevent server start. | `DAD_JOKE_FACTS_RETENTION_DAYS` (default `30`) |
| **Events** | Fixed **30** days. Mongo TTL index `ttl_events_ts` on `ts` with `expireAfterSeconds = 30*24*3600`. **Not** configurable by env today. | code constant `EventTTLSeconds` |
| **usage_daily** | Not TTL'd by facts retention | — |
| **Password-reset tokens** | Single-use; default lifetime **45m** (valid `5m`..`24h`) | `DAD_JOKE_PASSWORD_RESET_TOKEN_TTL` (default `45m`) |
| **OAuth access tokens** | **1 hour** | code constant (not env) |
| **OAuth refresh tokens** | **30 days**; expired OAuth tokens are TTL-cleaned on `expires_at` | code constant (not env) |
| **User sessions** | **7 days** | code constant `SessionTTL` |
| **Completed jobs** | No Mongo TTL auto-delete in current indexes | — |

<!-- /docs-drift:retention -->

## Who can access what

- **Tenant isolation:** every persisted domain record and API decision is scoped by `tenant_id`. Cross-tenant access returns not-found (never another tenant’s data). Product-global exceptions: builtin `policy_definitions` and `profiles` (no `tenant_id`; every authenticated caller sees the same builtins).
- **Agent tokens (`dj_agt_…`):** AgentAPI only (heartbeat, policy download, facts/events ingest, job claim/result). Rejected on ControlAPI / MCP.
- **Personal access tokens (`dj_pat_…`):** ControlAPI and MCP for that tenant.
- **Sessions (`dj_ses_…` / `dj_session` cookie):** ControlAPI and MCP for the signed-in parent.
- **OAuth access (`dj_oat_…`):** when OAuth is enabled, audience-bound to `{PUBLIC_BASE}/mcp`; usable for MCP / ControlAPI like a session/PAT for that tenant.
- Operators of a **self-hosted** deployment (and the host of a **hosted** deployment) can access the underlying MongoDB and server logs for that deployment. Raw token secrets and password hashes are not written to logs by design.

## Signup and password reset

<!-- docs-drift:env-flags -->

| Flag | Effect today |
| --- | --- |
| `ALLOW_SIGNUP` | Default `true` in process; prod compose prefers `false`. When `false`, `POST /v1/auth/register` and `GET\|POST /oauth/signup` return `403` (no signup link on the OAuth login page). |
| `DAD_JOKE_PUBLIC_BASE_URL` | Absolute public origin (`http`/`https`, no path). Empty disables OAuth and password-reset link building; PAT/session auth still works. |
| `DAD_JOKE_SMTP_HOST` (+ related SMTP env) | Enables password-reset email delivery when a public base URL is set. |
| `DAD_JOKE_PASSWORD_RESET_LOG_LINK` | Dev-only: when `true` and SMTP is unset, log the reset link instead of sending email (default `false`). |
| `DAD_JOKE_PASSWORD_RESET_TOKEN_TTL` | Reset token lifetime (default `45m`). |
| `DAD_JOKE_FACTS_RETENTION_DAYS` | Facts TTL / max list age (default `30`, valid `1..365`). |

<!-- /docs-drift:env-flags -->

Password-reset request always returns the same success body (no account enumeration). Confirm sets a new password and updates `password_changed_at`; sessions and OAuth credentials at or before that instant are rejected. PATs and agent tokens are unchanged by password reset. Without delivery configured (no SMTP and log-link off), reset endpoints return `403` and the login page omits “Forgot password?”.

## Self-host vs hosted

Privacy obligations follow **who runs the server**. Self-host operators set retention and signup/reset flags themselves. A hosted operator runs the same binary and the same defaults unless they change those env vars. This document does not invent hosted-only data practices.

## Contact / changes

This page tracks the current design in-repo. Behavioural changes land with matching doc updates in the same PR ([`AGENTS.md`](AGENTS.md) docs rule).
