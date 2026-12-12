# Architecture

This document defines the enduring architectural invariants of **Dad Joke**: a Windows Home parental-control and native policy-enforcement system. It is the canonical reference for design and review. Future work belongs in issues—not here. Security invariants and the Zero-Trust threat model live in [`SECURITY_MODEL.md`](SECURITY_MODEL.md).

## Privilege & Runtime Model

- **Target OS:** Windows Home, compatible with Pro and Enterprise.
- **Child session:** runs as a **Standard User**.
- **Agent (two processes, one binary):** the same `dad-joke.exe` runs as (1) a **Windows Service** under `LocalSystem` in Session 0, and (2) a **session agent** (`dad-joke.exe session`) inside each interactive user session. See [Two-process Windows agent](#two-process-windows-agent).
- **Hardening:** agent binaries and configuration are protected by strict Windows ACLs—`SYSTEM` and `Administrators` only. The session agent runs as the logged-on user and therefore cannot read those secrets.
- **Persistent identity & AgentAPI settings:** `C:\ProgramData\DadJoke\config.json` holds a stable `machine_id` (RFC 4122 UUIDv4) and a secret `token` (auto-generated as 256-bit `crypto/rand` → 64-char lowercase hex, or an explicit install `--token` stored verbatim). Optional `backend_url` (AgentAPI base URL; empty = local-only, no heartbeat/upload), `heartbeat_interval_seconds` (default `60`), and `sample_interval_seconds` (default `60`, valid `15..300`) are set via `dad-joke.exe install --backend-url` / `--heartbeat-interval` / `--sample-interval`. Identity and backend settings are created on first install and preserved across reinstalls/self-updates (unless the matching flag replaces them). Loaded at **service** startup only. The raw `token` must never appear in service logs or outbound updater / GitHub Releases HTTP. The session agent never receives the token, backend URL, or `DAD_JOKE_*` secrets on its command line or environment and does not open `config.json`.

## Strict Two-Layer Separation

The system is split into two layers with a one-way desired-state flow. Product logic must not leak into enforcement, and enforcement must not own product state.

### Lower layer — Policy Enforcement Engine

Intentionally dumb. A **stateless / desired-state reconciler** that applies native Windows policy primitives:

- Registry policies under `HKLM` and `HKU\<SID>` (Administrative Templates / Local GPO `Registry.pol`)
- Windows Firewall (when present in desired state)
- Logon Hours (SAM)
- AppLocker Exe via ordinary `SrpV2` registry entries on Pro/Server (`AppIDSvc` + effective policy). Home-edition AppLocker emulation is out of scope.

The lower layer does not schedule, quota, or run interactive product flows. It reconciles whatever desired state the upper layer supplies.

### Upper layer — Control Plane / Product Logic

Owns **stateful** logic: schedules, quotas, and interactive user flows. It pushes desired state to the lower layer over **explicit contracts**. It never applies Windows policy primitives directly.

### Policy composition (GPO-port model)

Desired state for a machine is composed the same way Group Policy is thought about operationally — not as a raw registry dump from a client:

1. **Catalog** (`policy_definitions`) — named bricks with params; only Emit produces registry/hours fragments.
2. **Profiles** (blueprints) — ordered compositions of catalog settings; child-specific values use `$CHILD_SID` / `$EXE_SHA256` placeholders.
3. **Assignment** — which profiles (+ definition-level overrides and `vars`) apply to one machine. Overrides use the same `{definition_id, state, params}` shape as profile settings (never raw registry keys). Builtin profiles are examples; a parent can set any hours/days via a `builtin:logon_hours` override.
4. **Compiled document** — `policies` is a **derived** document. The assignment is the source of truth; the pure resolver (`assignment + profiles → PolicyDocument`) always recomputes it. Writing the compiled document is idempotent (write only on semantic change). `source_rev` records the assignment version and profile versions used. On a semantic no-op, `source_rev` is refreshed without bumping `policies.version`. Unbound placeholders / conflicts → `400`, nothing written. Agent downloads only that document via AgentAPI `GET /v1/policy` and never sees profiles. A conflict means the same `(side, sid, key, value)` slot with a **different** payload; identical payloads (for example the shared AppLocker allow baseline) merge.

## API-First

Every boundary is an explicit, **versioned** contract defined **before** implementation:

- Control plane ↔ agent
- CLI surfaces
- Internal service interfaces
- Policy / desired-state formats

Contracts are the source of truth for compatibility and review. Implementations follow the contract; they do not invent ad-hoc cross-layer coupling.

### HTTP contract pipeline (TypeSpec → OpenAPI → Go)

Two independent HTTP APIs are defined as separate TypeSpec `@service` packages and never hand-spliced:

| Service | TypeSpec | Generated OpenAPI 3.0.0 | Generated Go package |
| --- | --- | --- | --- |
| **AgentAPI** | `api/agent` | `gen/openapi/agent/openapi.yaml` | `gen/go/agentapi` |
| **ControlAPI** | `api/control` | `gen/openapi/control/openapi.yaml` | `gen/go/controlapi` |

Pipeline (single entry point: `make generate`):

1. **TypeSpec** (`@typespec/openapi3`) emits OpenAPI **3.0.0** YAML per service (`warn-as-error`, `operation-id-strategy: explicit-only`, `omit-unreachable-types`).
2. **`oapi-codegen` v2** (`go tool oapi-codegen`, configs under `api/oapi-codegen/`) generates `models`, `client`, `std-http-server`, and `strict-server` into the Go packages above (`resolve-type-name-collisions: true`).
3. **`gen/` is gitignored**; CI runs codegen before any job that compiles packages importing `gen/go/...`.

Shared error shapes live in `api/common/errors.tsp` and are imported by both services (native TypeSpec imports only; the two OpenAPI YAML documents stay independent).

### Auth, tokens, heartbeat, and machines (current contracts)

| Surface | Security | Notable routes |
| --- | --- | --- |
| **AgentAPI** | `AgentBearerAuth` (HTTP Bearer `dj_agt_...`); `GET /healthz` uses `@useAuth(NoAuth)` | `POST /v1/heartbeat` — machine identity + applied policy + IANA `time_zone` / required `utc_offset_minutes` (`*int32` binding so omission/null → `400`); response includes `server_time`, `desired_policy_version`, `pending_job_ids`. `GET /v1/policy?machine_id=` — versioned low-level desired policy for that `(tenant_id, machine_id)` (missing → `404`). `POST /v1/jobs/{id}/claim` and `POST /v1/jobs/{id}/result` — atomic claim and terminal result for one-shot jobs. `POST /v1/events` — compact telemetry batch ingest. `POST /v1/facts` — append-only facts ingest with usage aggregation (`FactsAck`); `utc_offset_minutes` likewise required/non-null |
| **ControlAPI** | `ControlBearerAuth` (HTTP Bearer `dj_pat_...` **or** user session `dj_ses_...` / `dj_session` cookie **or** OAuth access `dj_oat_...`); `GET /healthz`, `POST /v1/auth/register`, `POST /v1/auth/login` use `@useAuth(NoAuth)` | `POST /v1/auth/register\|login\|logout`, `GET /v1/auth/me`, `POST/GET/DELETE /v1/agent-tokens`, `POST/GET/DELETE /v1/api-keys`, `GET /v1/machines`, `GET /v1/machines/{machine_id}`, `GET /v1/machines/{machine_id}/policy` (compiled, read-only), `GET/PUT /v1/machines/{machine_id}/assignment`, `GET /v1/machines/{machine_id}/policy-status`, `GET /v1/policy-definitions` (optional `?q=` search) / `GET /v1/policy-definitions/{id}`, `GET /v1/profiles` / `GET /v1/profiles/{id}`, `POST/GET /v1/machines/{machine_id}/jobs`, `GET /v1/machines/{machine_id}/events`, `GET /v1/machines/{machine_id}/facts?from&to`, `GET /v1/machines/{machine_id}/usage?date=`, `GET /v1/jobs/{id}`, `POST /v1/jobs/{id}/cancel` |
| **OAuth AS** (when `DAD_JOKE_PUBLIC_BASE_URL` is set) | Unauthenticated discovery + DCR; authorize requires email/password consent; token endpoint requires PKCE | `GET /.well-known/oauth-protected-resource` (+ `/mcp` path form), `GET /.well-known/oauth-authorization-server`, `POST /oauth/register`, `GET\|POST /oauth/authorize`, `POST /oauth/token` |

Unified failures use `ErrorResponse` (`code`, `message`, `request_id`) for `400` / `401` / `403` / `404` / `409` / `413` / `429` / `500` / `503`. `429` responses declare a `Retry-After` header.

Raw token secrets appear **only** on `201 Created` models (`CreatedAgentToken`, `CreatedApiKey`) and register/login session responses (`AuthSession.access_token`); they are absent from every `GET` summary/list model. Domain endpoints are added in TypeSpec first, then regenerated—no parallel hand-written HTTP contracts.

### Remote MCP (Streamable HTTP)

`cmd/server` mounts a **stateless Streamable HTTP** MCP endpoint at `/mcp` (`internal/mcp`). The MCP layer is a thin adapter over the generated `gen/go/controlapi` HTTP client (in-process RoundTripper to the same process's ControlAPI handler). MCP packages **must not** import `internal/store` or `go.mongodb.org/mongo-driver` (enforced by `internal/mcp` architecture tests).

| Concern | Behavior |
| --- | --- |
| **Auth** | Every MCP HTTP request requires `Authorization: Bearer dj_pat_...` **or** `dj_ses_...` Bearer / `dj_session` cookie **or** OAuth access `dj_oat_...` (audience-bound to the MCP resource). Credentials (including empty/missing) are probed via ControlAPI (`GET /v1/machines`) before the MCP session proceeds so ControlAPI's `AuthFailureLimiter` is charged by the real MCP peer `RemoteAddr` (propagated on the in-process RoundTrip; never from `X-Forwarded-For`). Probe outcomes map to HTTP `401`/`403`→`401`, `429`→`429` (with `Retry-After`), `5xx`→`503`, with no raw token details. The same credentials are forwarded on every tool → ControlAPI call so tenant scoping stays in ControlAPI. When OAuth is enabled, `401` responses include `WWW-Authenticate` with `resource_metadata` (RFC 9728). |
| **OAuth (optional)** | Enabled only when `DAD_JOKE_PUBLIC_BASE_URL` is set (absolute `http`/`https` origin: scheme + host [+ port]; no path). Dad Joke is its own OAuth 2.1 authorization server: protected-resource metadata, authorization-server metadata (`code_challenge_methods_supported: S256`), dynamic client registration (`token_endpoint_auth_method=none`, per-IP rate limit + field bounds), authorize + email/password login/consent page, and token endpoint (authorization_code + refresh_token with refresh rotation). Access tokens are opaque `dj_oat_...` (hashed at rest) bound to resource `{PUBLIC_BASE}/mcp` (RFC 8707). Refresh tokens are opaque `dj_ort_...`. Expired OAuth tokens are TTL-cleaned in Mongo. No third-party IdP is required. Bearer PAT/session auth remains fully supported when OAuth is on or off. |
| **Tools (exactly 12)** | `list_machines`, `get_machine`, `assign_policy`, `run_script`, `get_job` (read or `action=cancel`), `list_events`, `list_facts` (`machine_id`, required `from`/`to`, optional `kind`/`limit`/`cursor`), `get_usage` (`machine_id`, `date`), `manage_agent_tokens` (`action=create\|list\|revoke`), `search_policy_catalog` (optional `q`; product-global builtins), `manage_profile` (`action=list\|get`; product-global builtin blueprints), `get_policy_status` |
| **`structuredContent`** | Every successful tool result sets `CallToolResult.structuredContent` to a **JSON object** (`Record<string, unknown>`) — never a top-level array, primitive, or `null` — and keeps `content[0].text` as the same JSON. List wrappers: `list_machines` → `{"machines":[...]}`; `manage_agent_tokens` (`action=list`) → `{"tokens":[...]}`; `list_events` → `{"events":[...],"next_cursor":...}`; `list_facts` → `{"facts":[...],"next_cursor":...}`; `search_policy_catalog` → `{"definitions":[...]}`; `manage_profile` (`action=list`) → `{"profiles":[...]}`. Empty lists serialize as `[]` (never JSON `null`). |
| **Errors** | Upstream ControlAPI `400` / `401` / `404` / `409` / `413` / `429` (and tool argument validation) map to clean MCP tool errors: no stack traces; raw `dj_pat_` / `dj_agt_` / `dj_ses_` / `dj_oat_` / `dj_ort_` secrets are redacted from logs and error bodies. Streamable HTTP rejects missing/invalid `Accept` per the MCP transport. |

## Control-plane server & data layer (current)

### DAL boundary (`internal/store`)

Domain models are plain Go structs (string UUIDs, no `bson` tags, no `ObjectID`). Repository interfaces live in `internal/store`:

`TenantStore`, `UserStore`, `SessionStore`, `OAuthClientStore`, `OAuthAuthCodeStore`, `OAuthTokenStore`, `TokenStore`, `MachineStore`, `PolicyStore`, `AssignmentStore`, `PolicyDefinitionStore`, `ProfileStore`, `JobStore`, `EventStore`, `FactStore`, `UsageStore`, `AuditStore`, plus `Pinger` and a `Store` facade (`EnsureIndexes`, `Close`).

HTTP handlers and product logic talk only to these interfaces. An architecture test (`internal/archtest`) fails CI if any package outside `internal/store/mongo` imports `go.mongodb.org/mongo-driver`. MCP packages additionally fail CI if they import `internal/store` or `mongo-driver`.

Collections / models of note:

- `users`: `id`, `tenant_id`, `email` (lowercased/trimmed, unique), `password_hash` (argon2id; never in JSON/logs), `created_at`
- `user_identities`: `id`, `user_id`, `provider`, `subject` (unique on `(provider, subject)`), `created_at`
- `sessions`: hashed `dj_ses_...` credentials with expiry and revoke timestamp
- `oauth_clients`: dynamically registered OAuth public clients (`redirect_uris`, `token_endpoint_auth_method=none`)
- `oauth_auth_codes`: hashed single-use authorization codes with PKCE challenge, redirect URI, resource audience, and TTL
- `oauth_tokens`: hashed opaque OAuth access (`dj_oat_...`) and refresh (`dj_ort_...`) tokens with resource audience, expiry (TTL index on `expires_at`), and refresh-family revoke
- `policies`: one document per `(tenant_id, machine_id)` with monotonic `version`, JSON `document` (`PolicyDocument` schema 1), optional `source_rev` (assignment version + profile versions used to compile), and `updated_at`. Derived from the assignment (sole writer path is assignment resolve / reconcile). `PolicyStore.Put` uses `expected_version` (0 creates version 1; otherwise the stored version must match or `ErrConflict`). `policies.version` is bumped only when the compiled document's semantic content changes; on a semantic no-op `UpdateSourceRev` refreshes provenance without bumping version.
- `assignments`: one document per `(tenant_id, machine_id)` with monotonic `version`, `profile_ids[]`, `overrides[]` (same shape as profile settings), `vars` (`CHILD_SID` / `EXE_SHA256`), and `updated_at`. Assignment version always bumps on write. `ListAll` supports startup reconcile of every assignment; `ListByProfile` supports targeted fan-out.
- `policy_definitions`: product-global catalog bricks (no `tenant_id`). Unique on `id`. Seeded at startup with `source=builtin` and `import_rev` (identical rev upsert is a no-op). Auth required to list/get/search; no tenant-scoped write of definitions.
- `profiles`: product-global blueprints (no `tenant_id`). Unique on `id`. Seeded at startup with `source=builtin` and `import_rev` (identical rev upsert is a no-op). Each profile has `settings[]` of `{definition_id, state, params}` only — no registry `key`. Builtin delete is refused (`ErrConflict`). **Current design is builtin-only** (`source=builtin`); there is no tenant CRUD for profiles. After seed and listen, a one-shot background reconcile recompiles every assignment (non-fatal; own timeout).
- `jobs`: one-shot command/script assignments with interpreter `type` (`powershell`/`cmd`), mandatory `expires_at`, optional `timeout_seconds` (1..300), hard 64 KiB caps on `payload`/`stdout`/`stderr`, and status `pending` → `running` → terminal (`succeeded`/`failed`/`canceled`/`timed_out`)
- `events`: agent telemetry with client `event_id` idempotency key, `ts`, `type`, and opaque JSON `payload`. `EventStore.InsertBatch` skips duplicate `(tenant_id, machine_id, event_id)` idempotently (within and across batches). `EventStore.List` is tenant-scoped, ordered by `ts` ascending then `event_id`, and supports opaque cursor pagination.
- `facts`: append-only agent samples/markers. Unique `(tenant_id, machine_id, stream_id, seq, idx)` makes batch replays idempotent. Application code never updates or deletes facts — only the TTL index on `ts_server` expires them (`DAD_JOKE_FACTS_RETENTION_DAYS`, default 30; `collMod` reconciles TTL at startup). The **day** of a fact is the calendar date of skew-corrected `ts_server` in the batch's IANA `time_zone`. `FactStore.List` is tenant-scoped, ordered by `ts` ascending then fact `id`, supports opaque cursor pagination, optional exact `kind`, required `[from,to)` on agent `ts`, and omits rows whose `ts_server` is older than retention.
- `usage_daily`: per-machine local-day × bucket aggregates (`_id = "<tenant>|<machine>|<YYYY-MM-DD>|<bucket>"`). Buckets `app:<exe>` (from `proc.sample`) and `fg:<exe>` (from `fg.sample`); guarded `$inc` with per-stream high-water `hw.<stream_id>` so replays and out-of-order `seq` never double-count. Not TTL'd by facts retention. ControlAPI / MCP merge buckets into per-exe `{seconds, fg_seconds}` sorted by `exe`.
- `machines` also stores `time_zone` from the latest heartbeat (loadable IANA id).

### MongoDB implementation (`internal/store/mongo`)

Built on `go.mongodb.org/mongo-driver/v2`. Private BSON mapper structs stay inside the package. `EnsureIndexes(ctx)` creates idempotent unique/compound/TTL indexes at startup (tenant name, user email, identity provider+subject, session hash, OAuth auth-code hash + TTL on `expires_at`, OAuth token kind+hash and refresh-family index, token kind+hash, unique `(tenant_id, machine_id)` on machines, unique `(tenant_id, machine_id, event_id)` event idempotency, compound `(tenant_id, machine_id, ts)` event listing, TTL index `ttl_events_ts` on `ts` with `expireAfterSeconds = 30*24*3600` (30 days), unique `(tenant_id, machine_id, stream_id, seq, idx)` on facts, compound `(tenant_id, machine_id, ts_server)`, compound `(tenant_id, machine_id, ts)` for fact listing, TTL `ttl_facts_ts_server` on `ts_server` (retention days × 86400, reconciled via `collMod`), `(tenant_id, machine_id, date)` on `usage_daily`, audit listing, etc.).

### `cmd/server`

- HTTP server with `GET /healthz`: `200` + `{"status":"ok"}` when MongoDB `Ping` succeeds; `503` + `{"status":"unavailable"}` when it fails. Unauthenticated by design.
- **Local email/password auth** (ControlAPI):
  - `POST /v1/auth/register` atomically creates a tenant + user (`argon2id` via `golang.org/x/crypto/argon2`, random salt). Duplicate email → `409` with compensating tenant delete (no orphan). `ALLOW_SIGNUP=false` → `403`.
  - `POST /v1/auth/login` verifies with constant-time compare; unknown email runs a dummy argon2id verify so timing matches wrong-password. Identical `401` body for both cases. Failed logins are rate-limited per IP and per email (`429` + `Retry-After`); store infra errors return `503` without burning the budget.
  - Successful register/login issues a revocable `dj_ses_...` session (hashed at rest) returned as `access_token` and as an `HttpOnly; SameSite=Lax` cookie (`Secure` default `true`, overridable with `COOKIE_SECURE=false` for local HTTP).
  - `POST /v1/auth/logout` revokes the session; subsequent `/v1/auth/me` with that session is `401`.
  - `GET /v1/auth/me` returns the user profile for a session (never `password_hash`).
- **Zero-Trust auth middleware** (process-local):
  - AgentAPI routes (`POST /v1/heartbeat`, `GET /v1/policy`, `POST /v1/events`, `POST /v1/jobs/{id}/claim|result`): `Authorization: Bearer dj_agt_...` only; SHA-256 verified via `TokenStore.GetByHash` with constant-time compare; revoked/expired/wrong-prefix (including user sessions) → `401` `ErrorResponse`.
  - ControlAPI routes: `Authorization: Bearer dj_pat_...` **or** `dj_ses_...` Bearer / `dj_session` cookie; same verification; agent tokens → `401`.
  - Successful auth puts `tenant_id` and actor id on `context.Context` (`internal/authctx`); user sessions also set `user_id` / `session_id`. Handlers are strictly tenant-scoped (cross-tenant → `404`).
- **Token CRUD** (ControlAPI): create/list/delete agent tokens and API keys (session or PAT). Raw secret returned only on `201 Created`; at rest only SHA-256 hash + non-secret prefix. Issue and revoke append to `audit_logs` (`internal/audit`; hooks also exist for policy create and job create/claim/complete/cancel).
- **Machine assignment → compiled policy:**
  - `PUT /v1/machines/{machine_id}/assignment` (ControlAPI) and MCP `assign_policy` are the sole writers of the stored T-25 `PolicyDocument` (via resolve). Body: `expected_version`, `profile_ids`, optional `overrides` / `vars` (`CHILD_SID`, `EXE_SHA256`) / `preview`. Compiles via the pure resolver (`internal/policyresolve`) **before any write**; unknown profile, unbound placeholder, privileged SID, or conflict → `400` and nothing is written. `expected_version` 0 creates assignment version 1; mismatch → client `409` (the only client-facing 409 on this path). `preview=true` returns the would-be assignment+policy and writes nothing. Assignment version always bumps on write; `policies.version` bumps only when compiled content changes (semantic no-op still refreshes `source_rev`). The internal policy write uses the current policy version with a short bounded retry on internal version conflict (re-read, re-resolve, write); that conflict never surfaces as a client `409`. If the policy write still fails after the assignment is written → `5xx`; startup reconcile repairs it. Immediately visible to heartbeats as `desired_policy_version`. Invalid JSON → `400`; body over the global `http.MaxBytesReader` limit (1 MiB) → `413`.
  - After catalog/profile seed at server startup, once the HTTP listener is up, a one-shot background **reconcile of all assignments** runs with its own timeout (derived from the process shutdown context — not the 15s open/seed budget). It recompiles every machine and writes the derived policy only when content changed (same bounded policy-version retry as assign). It does not block serving or readiness. Per-machine or aggregated reconcile errors are logged without secrets and are never fatal to startup — only open, index, and seed failures abort the process. Fan-out / reconcile never stop on the first machine error: they continue, collect errors, and return an aggregated error.
  - `GET /v1/machines/{machine_id}/policy` (ControlAPI) / `GET /v1/policy?machine_id=` (AgentAPI): read-only compiled document; tenant-scoped; missing → `404` (never an empty document). AgentAPI rejects `dj_pat_` / session credentials with `401`. ControlAPI requires PAT or session.
  - `GET /v1/machines/{machine_id}/policy-status` (ControlAPI) / MCP `get_policy_status`: desired vs applied versions (heartbeat), optional assignment version / source_rev / last `policy.result` / `policy.drift`. Cross-tenant → `404`.
  - The Windows service applies Administrative Templates, AppLocker Exe, and logon hours from the compiled document (see [Administrative Templates apply](#administrative-templates-apply), [AppLocker Exe apply](#applocker-exe-apply), [Logon hours apply](#logon-hours-apply)).
- **Heartbeat & machines:**
  - `POST /v1/heartbeat` (AgentAPI): tenant from auth context only. `machine_id` must be RFC 4122 UUIDv4 (version + variant bits); otherwise `400` `ErrorResponse`. Atomically upserts one `machines` document per `(tenant_id, machine_id)` (unique index; Mongo `_id` = `tenant_id|machine_id`), setting `last_seen_at` from the injectable server clock (UTC) plus `agent_version`, `hostname`, `os_version`, `applied_policy_version`. Response: `server_time`, `desired_policy_version` (from `PolicyStore`, else `0`), `pending_job_ids` (from `JobStore` non-expired pending ids, else `[]`—never JSON `null`). Newly enqueued jobs appear immediately.
  - `GET /v1/machines` / `GET /v1/machines/{machine_id}` (ControlAPI): tenant-scoped. `status` is computed at read time as `online` when `now - last_seen_at <= 3m`, else `offline` (not persisted). Missing/other-tenant machine → `404`; empty list → `[]`.
- **One-shot job queue** (`JobStore`; ControlAPI enqueue + AgentAPI claim/result):
  - State machine: `pending` → `running` → `succeeded` | `failed` | `canceled` | `timed_out`. `expires_at` is mandatory on create (TTL for unclaimed jobs). Expired `pending` jobs are omitted from `pending_job_ids`, are not claimable, and transition to `timed_out` (memory and Mongo).
  - Each job has a contract `type` of `powershell` or `cmd`, a `payload` (script/command), and optional `timeout_seconds` (1..300; agent default 60 when omitted).
  - ControlAPI: `POST/GET /v1/machines/{machine_id}/jobs`, `GET /v1/jobs/{id}`, `POST /v1/jobs/{id}/cancel` (cancel only from `pending`; running/terminal → `409`).
  - AgentAPI: `POST /v1/jobs/{id}/claim` and `POST /v1/jobs/{id}/result` require `machine_id` in the body and may act only on that `(tenant_id, machine_id)`. Atomic claim is `pending → running`; second claim → `409`. Result statuses: `succeeded` / `failed` / `timed_out`. Result on canceled/finished → `409`. Cross-tenant (and wrong-machine) access → `404` (never `403`).
  - Hard caps: `payload` and result `stdout`/`stderr` ≤ 64 KiB (`413` when exceeded); request bodies also bounded by the server `MaxBytesReader`.
  - `audit_logs` entries on create, claim, complete, and cancel (`job.create` / `job.claim` / `job.complete` / `job.cancel`).
- **Agent event / telemetry ingest** (`EventStore`; AgentAPI ingest + ControlAPI list):
  - `POST /v1/events` (AgentAPI): body `{machine_id, events:[{event_id, ts, type, payload}]}`. Hard limits: max **100** events per batch (`400` when exceeded) and max **256 KiB** request body (`413` via a route-specific `MaxBytesReader`). Validation is **all-or-nothing** before any persist; duplicate `event_id` values (within a batch or across batches) are skipped idempotently. `ts` must be a valid RFC 3339 timestamp and must not be more than **5 minutes** ahead of the injectable server clock (`400` otherwise). Success → `204`.
  - `GET /v1/machines/{machine_id}/events` (ControlAPI): filters `type`, `from` (inclusive), `to` (exclusive), `limit` (1..100, default 50; invalid → `400`), and opaque `cursor`. Results are strictly tenant-scoped (another tenant's `machine_id` yields an empty page, never their events), ordered by `ts` ascending with `event_id` as tie-breaker, and return `{events, next_cursor?}`.
  - Mongo indexes created at startup: unique `(tenant_id, machine_id, event_id)`, compound `(tenant_id, machine_id, ts)`, and TTL `ttl_events_ts` on `ts` (`expireAfterSeconds = 30*24*3600`).
- **Rate limits** (`internal/ratelimit`): in-memory sliding window per process (no Redis), injectable clock, bounded key set. Auth failures are limited per IP and per `wantKind`+token-hash (wrong-prefix probes charge IP only, so they cannot poison the other API's hash bucket). Mutating requests are limited per token/session id. Exhaustion returns `429` + `Retry-After`. DAL/infra errors from token/session lookup return `503` without burning auth-failure budget.
- Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`), strict server timeouts, `http.MaxBytesReader` body limit, graceful shutdown on `SIGINT`/`SIGTERM`.
- **MCP** at `/mcp` (see [Remote MCP](#remote-mcp-streamable-http)): Streamable HTTP, ControlAPI-client-only, twelve compact tools (including `assign_policy`, `get_policy_status`, `get_usage`, `list_facts`, `search_policy_catalog`, and `manage_profile`), PAT/session auth with tenant isolation.
- **Builtin policy catalog** (`policy_definitions`; product-global, no `tenant_id`): seeded at server startup (`source=builtin` only) via idempotent upsert by `id`/`import_rev`. ControlAPI `GET /v1/policy-definitions` (optional `?q=` substring on id/display_name/explain) and `GET /v1/policy-definitions/{id}`; MCP `search_policy_catalog`. Each definition has `params_schema` and a pure Emit into T-25 `PolicyDocument` fragments (`machine[]` / `users[sid][]` / `extras.logon_hours` / `extras.scheduled_app_blocks`). Builtins: `builtin:logon_hours` (weekly windows + optional `warn_minutes`; emit writes `extras.logon_hours` with mask + warn), `builtin:applocker.block_exe` (always includes the T-27 allow baseline; rejects user-writable path as the only condition), `builtin:applocker.block_apps_scheduled` (weekly local-wall-clock windows + rules + `warn_minutes`; emit writes `extras.scheduled_app_blocks` only — the agent evaluates the schedule offline and synthesizes the same AppLocker Exe path while active), `builtin:disable_taskmgr`, `builtin:no_control_panel` (ADMX key/value/enabled from Microsoft Policy CSP docs). Emit refuses privileged SIDs via `policy.CheckSID`. Nobody invents registry keys — keys exist only as emit output. Assignment resolve is the sole writer of compiled T-25 documents. When an override targets a definition id, profile params for that id are used as a base and override params overlay them (so a schedule blueprint can omit `rules` until the parent supplies them).
- **Builtin policy profiles / blueprints** (`profiles`; product-global, no `tenant_id`): seeded at server startup (`source=builtin` only) via idempotent upsert by `id`/`import_rev`. **Builtin-only** — no tenant CRUD. ControlAPI `GET /v1/profiles` / `GET /v1/profiles/{id}`; MCP `manage_profile` (`action=list|get`). Settings reference `definition_id` only (a raw registry `key` is impossible by type and rejected by validation). Child-specific params use assignment-time placeholders `$CHILD_SID` and `$EXE_SHA256`; validation substitutes fixtures and calls catalog `Emit` (which calls `policy.Validate`) — no duplicated catalog params logic. Seeded builtins: `builtin:school_hours` (Mon–Fri 08:00–20:00 local wall-clock; **Saturday and Sunday are fully denied** — all weekend bits cleared), `builtin:block_exe`, `builtin:lockdown_ui`, `builtin:games_evening` (example schedule-only blueprint: every day 20:00–08:00, warn 10 minutes; **no concrete apps** — assigning without a `rules` override returns `400`). Builtin profiles cannot be deleted (`ErrConflict`). Assignment (`PUT .../assignment` / MCP `assign_policy`) compiles profiles (+ overrides) onto a machine.
- **Facts ingest & usage** (`FactStore` / `UsageStore`; AgentAPI ingest + ControlAPI/MCP read):
  - `POST /v1/facts` (AgentAPI): body `{machine_id, stream_id, seq, sent_at, time_zone, utc_offset_minutes, facts[]}`. Hard limits: max **500** facts (`400`) and **256 KiB** body (`413`). Validation is all-or-nothing. `ts_server = ts + (server_now − sent_at)`. Day bucketing uses the batch IANA zone. `proc.sample` → `app:<exe>` seconds; `fg.sample` with non-empty `exe` → `fg:<exe>` (`idle_s` ignored). Marker kinds `policy.result` and `policy.drift` require `dur_s=0` and do not affect usage; optional `data.version` / `data.ok` are stored and flattened on list. Response `{accepted_seq, duplicate}` — `duplicate:true` only when no new fact was inserted and no usage row changed. Titles longer than 256 runes are truncated (never mid-code-point).
  - `GET /v1/machines/{machine_id}/facts?from&to` (ControlAPI) / MCP `list_facts`: required RFC 3339 `from` (inclusive) / `to` (exclusive); optional exact `kind` (including `policy.result` / `policy.drift`), `limit` (1..100, default 50), opaque `cursor`. Ordered by `ts` ascending with fact `id` tie-breaker (same direction as events). Unknown / cross-tenant machine → `404`; empty page → `facts: []` with `next_cursor` null. Facts older than retention (`ts_server`) are omitted. Kind-specific fields (including `title`, `version`, `ok`) are flattened onto each row.
  - `GET /v1/machines/{machine_id}/usage?date=` (ControlAPI) / MCP `get_usage`: tenant-scoped; missing machine → `404`; empty day → `apps: []`.
  - Retention: `DAD_JOKE_FACTS_RETENTION_DAYS` (default 30, valid 1..365); invalid values prevent server start.
- `cmd/server bootstrap --tenant <name>` creates a tenant and the first 256-bit `dj_pat_...` API key (`crypto/rand`). Only the SHA-256 hash and non-secret prefix/metadata are stored; the raw key is printed once to stdout and must never appear in DB or logs.
- `cmd/server create-user --email ... --password ... [--tenant-name ...]` creates a tenant + argon2id user in MongoDB even when `ALLOW_SIGNUP=false` (password may also come from `DAD_JOKE_CREATE_USER_PASSWORD`).

### Hardened container & self-host templates

Multi-stage `Dockerfile`: Node TypeSpec → OpenAPI, then Go `oapi-codegen` + static compile, then `gcr.io/distroless/static-debian12:nonroot` (final image has no Node/Go toolchain). Works from a fresh checkout because `gen/` is gitignored and rebuilt in-image.

| Surface | Behavior |
| --- | --- |
| **Dev compose** (`docker-compose.yml`) | Builds locally; publishes `8080` / `27017`; `COOKIE_SECURE=false`; server runs non-root (`65532`), `read_only: true`, `no-new-privileges`, `cap_drop: ALL`; MongoDB `--wiredTigerCacheSizeGB` capped. |
| **Prod compose** (`deploy/compose.prod.yml`) | Pulls `ghcr.io/barzoj/dad-joke-server:${IMAGE_TAG:-latest}`; **does not** publish `8080` or `27017`; `COOKIE_SECURE=true`; same hardening flags; Caddy terminates HTTPS on 80/443. `deploy/caddy-entrypoint.sh` renders `deploy/Caddyfile` from `${API_DOMAIN}` / `${MCP_DOMAIN}` only into **one** site block (single host when equal; comma-separated when distinct — Caddy rejects duplicate site addresses). |
| **Ops scripts** | `scripts/backup-mongo.sh` (`mongodump --archive --gzip` + retention); `scripts/smoke-e2e.sh` (healthz → signup → PAT/agent token → heartbeat → MCP `tools/list` / `list_machines`); `scripts/no-leak-check.sh` (CI sterility gate); `scripts/release-promote.sh` (tag a verified multi-arch digest as `v*` + `latest`, then re-inspect both tags). |
| **CI / release** | Trivy `HIGH`/`CRITICAL` image scan; Compose smoke runs `smoke-e2e.sh` end-to-end; Caddyfile validated (`caddy adapt --validate`) for both equal and distinct domains; `v*` tags publish Windows `.exe`+`.sha256` and multi-arch GHCR images by pushing an immutable `sha-<commit>` candidate, smoke-testing that exact digest on `amd64`+`arm64`, then `scripts/release-promote.sh` promotes that same digest to `v0.0.x` and `latest` (create may exit non-zero after a successful push; digest + `linux/amd64`/`linux/arm64` verification is the success gate). |

## Two-process Windows agent

| Process | How it starts | Session / identity | Privileges & I/O |
| --- | --- | --- | --- |
| **Service** (`dad-joke.exe run`) | SCM (`DadJoke` service) | Session 0, `LocalSystem` | Network, secrets (`config.json`), durable facts queue, policy/job loops, **supervises** session agents, **IPC server** |
| **Session agent** (`dad-joke.exe session`) | Service via `WTSQueryUserToken` + `CreateProcessAsUser` into the user's session (`CREATE_NO_WINDOW`, user environment block) | Interactive session (never Session 0), runs as that user | GUI-capable process; **no** agent token, backend URL, network, or `config.json` / ProgramData access; **IPC client** that samples the foreground window / `idle_s` on the `hello_ack` interval and sends raw `fg.sample` messages |

### Session IPC (`internal/ipc`, ProtocolVersion = 1)

Versioned, access-controlled channel between the service and each session agent. Carries raw foreground samples (`msg_type:"fg.sample"`); the service treats every payload as untrusted.

| Concern | Behaviour |
| --- | --- |
| **Transport** | Named pipe `\\.\pipe\DadJoke.session.<sessionID>` per interactive session |
| **Framing** | 4-byte big-endian length + UTF-8 JSON; max frame **64 KiB**; oversize/truncated/garbage closes the connection without allocating the declared size |
| **Messages** | `hello` / `hello_ack` / `reject` / `ping` / `pong`, plus extension envelope `msg{msg_type,payload}` (currently `fg.sample`) |
| **Versioning** | Exact match on `ProtocolVersion` **1**; mismatch → `reject{code:"version_mismatch"}`, not connected; no negotiation |
| **Pipe ACL** | DACL allows `SYSTEM` and the **session user SID** only (from the token queried for launch). No Administrators / Everyone / Authenticated Users. `FILE_FLAG_FIRST_PIPE_INSTANCE` + `PIPE_REJECT_REMOTE_CLIENTS` |
| **Client verification** | After `ConnectNamedPipe`: `GetNamedPipeClientProcessId` + `GetNamedPipeClientSessionId` must equal the child the supervisor launched; otherwise close without reading frames |
| **Handshake** | `hello` within 5 s; service replies `hello_ack` with `interval_seconds` (sample interval) and `server_time`. No secrets cross the pipe. The session agent uses `interval_seconds` for foreground sampling and never reads `config.json` |
| **Reconnect** | Session agent reconnects with backoff 250 ms → 5 s on drop; disconnect does **not** restart the process; supervisor exposes `Connected(sessionID)` |
| **Fail closed** | Framing/handshake errors close the connection; unknown `type` is ignored and counted; supervisor relaunch logic is unaffected |

Lifecycle (level-triggered reconcile — desired state = exactly one session agent per interactive session with a user token):

| Event | Behaviour |
| --- | --- |
| Service start / `Restart-Service` | Enumerate interactive sessions; terminate orphans from a prior instance; launch one agent per session with a user token |
| Logon / unlock / connect | Reconcile → ensure one agent in that session |
| Logoff / disconnect without user | Terminate the child via the **process handle the service created** (never a remembered PID) |
| Unexpected child exit (user kill/crash) | Relaunch after backoff 1 s, 2 s, 4 s … capped 60 s (reset after 5 min stable); max 10 relaunches / 10 min / session then wait for the next session event; enqueue `session.restarted` `{session_id}` (`dur_s=0`) once per relaunch. Relaunch **cap clears** only on logon / console-or-remote connect / power-resume — **not** on lock/unlock/disconnect |
| Sleep/resume (`PBT_APMRESUMEAUTOMATIC`) | Clear relaunch caps, reconcile (relaunch if died); sampler previous-sample state is reset |
| Service stop | Join in-flight `CreateProcessAsUser` launches (≤ stop budget), then terminate all children on owned handles; reach `Stopped` within the SCM stop budget even if a child ignores termination. Launch re-checks cancel immediately before create and reaps any child born after cancel |
| Install / uninstall (after service `Stopped`) | Terminate any remaining interactive session agents for the installed image (path + `session` cmdline + creation-time guards) so the binary can be replaced or deleted |

SCM session/power notifications are accepted (`AcceptSessionChange` / `AcceptPowerEvent`) and forwarded on a non-blocking `service.Events` channel to the supervisor. Nobody logged on / login-screen-only → nothing is launched and no error spam.

## Windows agent runtime (current)

`dad-joke.exe run` (Windows Service under `LocalSystem`) runs seven independent background loops via `service.Group`:

| Loop | Package | Behavior |
| --- | --- | --- |
| **Auto-update** | `internal/updater` | Polls `release_api_url` on `poll_interval_seconds`; SHA-256–verified apply. Never sends `Authorization` / `token`. |
| **Heartbeat** | `internal/heartbeat` | When `backend_url` is non-empty, posts `POST /v1/heartbeat` via the generated `gen/go/agentapi` client with `Authorization: Bearer <token>`, `machine_id`, compile-time `Version`, hostname, OS version, `applied_policy_version` (last cleanly applied document version, else `0`), and the machine's current IANA `time_zone` / `utc_offset_minutes` (`internal/tzmap`: Windows id → CLDR IANA table, with `Etc/GMT±H` / `UTC` fallback). First beat promptly on start, then every `heartbeat_interval_seconds`. On success, `pending_job_ids` are handed off asynchronously (non-blocking) to the job worker, and `desired_policy_version` is handed off (non-blocking) to the policy apply loop. |
| **Job worker** | `internal/jobs` | Sequential consumer of handed-off job ids. For each id: `POST /v1/jobs/{id}/claim` (skip cleanly on `409`/`404`); Zero-Trust validation (only contract types `powershell` / `cmd`; payload ≤ 64 KiB) before spawn; create the process with `CREATE_SUSPENDED` + `CREATE_NO_WINDOW` (Session 0–safe; no console alloc), `AssignProcessToJobObject` on `pi.Process`, then `ResumeThread` so membership is established before any instruction (and before grandchildren) can run; stdio inheritance is restricted with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (NUL + stdout/stderr write ends only); powershell argv includes `-InputFormat None` so redirected stdin cannot block after `-Command`; Job Object uses `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (plus `TerminateJobObject` on timeout) with a bounded pipe-drain wait so result POST cannot hang; hard timeout default **60s**, max **300s** (clamped); bounded stdout/stderr capture capped at **64 KiB** with UTF-8-safe truncation; `POST /v1/jobs/{id}/result` (`succeeded` / `failed` / `timed_out`) and best-effort `POST /v1/events` (`job.result`); append a local JSONL audit line under `C:\ProgramData\DadJoke\jobs-audit.jsonl` with strict `SYSTEM` + `Administrators` ACL (`internal/acl`), scrubbing the agent token. Never logs the raw agent token. |
| **Sampler** | `internal/sampler` (+ `internal/sensor`, `internal/sensor/sessions`, `internal/winsess`) | Every `sample_interval_seconds` collects interactive-session facts via WTS (`session.state` with `active`/`locked`/`disconnected`, `proc.sample` basenames for that SID excluding SYSTEM/LocalService/NetworkService, deduped/sorted, capped at 200). `dur_s` is elapsed since the previous successful sample clamped to `[1, min(2×interval, 300)]` (contract `FactDurMaxSeconds`); a wall-clock jump `> 2×interval` (sleep heuristic) or `Sampler.Reset()` (on power resume) drops the previous timestamp. A tick with **zero** facts does **not** enqueue (no empty keepalive — heartbeat carries zone); when facts are present, batches are written to the durable facts queue even if `backend_url` is empty. |
| **Foreground handler** | `internal/sensor/fg` (+ session-agent `internal/sessionagent/fg`) | Session agent samples `GetForegroundWindow` → image path / basename / pid / title (≤**256 runes**, never mid-code-point) / raw `idle_s` and sends `fg.sample` over IPC. Secure desktop / no window → empty sample (`exe=""`, `pid=0`; `idle_s` still reported when readable). Service validates every field as untrusted (UTF-8, length caps, `exe` has no path separators, `pid`/`idle_s` ≥ 0), rate-limits to one sample per interval per session, stamps `ts` / `session_id` / `user_sid` from the **verified connection** (never the payload), computes `dur_s` like the WTS sampler, and enqueues into the shared facts queue. No connected agent → no fabricated `fg.sample`. `idle_s` is stored only — never interpreted for usage (`fg_seconds` grows by `dur_s` whenever `exe` is non-empty). |
| **Facts uploader** | `internal/factsup` (+ `internal/factsq`) | FIFO upload of immutable batch files from `C:\ProgramData\DadJoke\facts\` to `POST /v1/facts` (one batch in flight). `200` (incl. `duplicate:true`) deletes the batch; `400`/`413` move it to `rejected\`; `401`/`403` retain and back off (token redacted in logs); `5xx`/network retry the same bytes. Exponential backoff with jitter (cap 5 min); honours `Retry-After` on `429`. Empty `backend_url` → idle with no error noise. Honours context cancel so SCM stop stays within budget. |
| **Session supervisor** | `internal/sessionagent` (+ `internal/winsess` launch, `internal/ipc`) | Ensures exactly one `dad-joke.exe session` per interactive user session; hosts the per-session IPC server (see [Session IPC](#session-ipc-internalipc-protocolversion--1)); routes `fg.sample` to the foreground handler; enqueues `session.restarted` markers into the shared facts queue on unexpected child exit + relaunch. The session agent **does not** apply policy. |
| **Policy apply** | `internal/policyapply` (+ `internal/gpreg`) | Dumb idempotent reconciler of a `PolicyDocument` for Administrative Templates, Pro/Server AppLocker Exe (`SrpV2`), and SAM logon hours + `WTSLogoffSession`, plus a periodic drift compare that re-applies owned state when live OS values diverge. See [Administrative Templates apply](#administrative-templates-apply), [AppLocker Exe apply](#applocker-exe-apply), [Logon hours apply](#logon-hours-apply), and [Policy drift reconcile](#policy-drift-reconcile). |

### Facts queue (`C:\ProgramData\DadJoke\facts\`)

- Immutable batch files `<seq>.json` written atomically (temp + fsync + rename); `state.json` `{stream_id, next_seq}` updated after the batch file. `stream_id` (UUIDv4) is minted once when the queue is created and reused across restarts; if `state.json` is missing but batches remain, `stream_id` is recovered from batch metadata (never a silent new seq space).
- On startup, `next_seq = max(state.next_seq, highest existing batch seq + 1)` so a crash between rename and state bump never reuses `seq`.
- Total cap **20 MiB**; overflow deletes oldest batches and the next enqueued batch embeds a `queue.dropped` fact (`dropped_batches`, `dropped_bytes`, `dur_s=0`). Corrupt/zero-byte files are quarantined under `rejected\`.
- Directory and files: `SYSTEM` + `Administrators` only (`internal/acl`).

Independence: backend DNS/5xx/401/outage is logged (with the raw `token` redacted) and must not stop the service, the updater loop, the job worker, the sampler, the session supervisor, or the policy apply loop. A slow or timed-out job must never stall heartbeats, sampling, update polling, session supervision, or policy apply. Empty `backend_url` disables heartbeats/job discovery/upload/policy fetch with no error noise; the sampler still enqueues non-empty batches locally (bounded by the queue cap).

### Administrative Templates apply

The LocalSystem service reconciles the stored `PolicyDocument` (registry entries, AppLocker Exe, and logon hours) as a **stateless desired-state** lower layer. Agent-local product logic for `extras.scheduled_app_blocks` (schedule evaluation, warn, terminate-at-start) lives in the same process but pushes synthesized AppLocker desired state into that reconciler — it does not invent registry keys. Firewall, Home-edition AppLocker emulation, and non-Exe AppLocker collections (beyond what Exe enforce needs) are out of scope.

When heartbeat `desired_policy_version` is greater than the last cleanly applied version, the loop `GET`s `/v1/policy`, validates the document, and applies it. Malformed JSON, schema mismatch, a key outside the T-25 allowlist, a privileged SID, or unsafe AppLocker Exe content → write nothing, emit `policy.result` with `ok=false` (error text in `data.title`, truncated to 256 runes), leave `applied_policy_version` unchanged. Partial element failure tries every hive, does not advance the applied version, and lists per-element errors in that fact.

Apply (serialized on one mutex):

- **Machine:** merge owned instructions into `C:\Windows\System32\GroupPolicy\Machine\Registry.pol`, bump the computer half of `GPT.INI` `Version` (low 16 bits; the first change is `Version=1`), and set registry CSE `{35378EAC-683F-11D2-A89A-00C04FBBCFA2}` / tool `{D02B1F72-3407-48AE-BA88-E8213C6761F1}`. Foreign `.pol` entries we do not own are preserved. Then materialize the same Policies keys in live `HKLM` and `gpupdate /target:computer /force`.
- **User:** per-SID `C:\Windows\System32\GroupPolicyUsers\<SID>\User\Registry.pol` plus per-user `GPT.INI`. `Version` follows MS-GPOL: the high 16 bits are the user configuration version and the low 16 bits are the computer version. A per-user Local GPO is user policy, so the applier bumps the high word (the first change is `Version=65536`) and sets `gPCUserExtensionNames` to the registry CSE / user tool `{D02B1F73-3407-48AE-BA88-E8213C6761F1}`. A user word of 0 is an empty GPO: logon does not materialize `HKU\<SID>`, and `gpresult` reports the per-user Local GPO as not applied. If `HKU\<SID>` is loaded, write the live Policies keys and run `gpupdate /force /target:user` inside that session (`WTSQueryUserToken` + `CreateProcessAsUser`, same model as session-agent launch). If the SID is logged off, leave the `.pol` on disk so the next interactive logon applies it. Offline `NTUSER.DAT` load is not used.
- **Manifest:** `C:\ProgramData\DadJoke\policy\state.json` (`SYSTEM` + `Administrators` only) records which instructions are ours and any foreign value we replaced, so removal from the document rolls back **only our** entries. It also records owned `logon_hours` masks and the previous SAM mask per SID. Unreadable manifest → fail closed (do not apply blindly).
- **Version:** `applied_policy_version` advances only after the whole document applied and the manifest was saved. Re-apply of an already-correct version is a no-op: no `GET /v1/policy`, no `.pol` rewrite, no extra `policy.result` success fact. Success facts are emitted only when the applied version advances.

OS calls stay behind a `Host` interface (`_windows.go` / `_other.go`) so unit tests run on Linux.

### Policy drift reconcile

On a fixed interval (default **5 minutes**; injectable `Loop.DriftInterval` for tests; optional `policy_drift_interval_seconds` in `config.json` or process env `DAD_JOKE_POLICY_DRIFT_INTERVAL_SECONDS` for short E2E/ops waits — not an install flag) the policy loop compares **live effective state** for entries we own against the manifest. Drift and logon-hours enforce timers are independent of heartbeat wake (a wake must not reset them).

| Mechanism | Compare |
| --- | --- |
| Registry | Owned instructions in machine / per-user `Registry.pol`; live `HKLM` always; live `HKU\<SID>` only when the hive is loaded (unloaded → `.pol` / next-logon path only; no `NTUSER.DAT` load) |
| AppLocker Exe | `Get-AppLockerPolicy` rule IDs vs owned SrpV2 Exe GUIDs in the manifest |
| Logon hours | SAM mask via `GetLogonHours` vs owned `logon_hours` in the manifest |

Foreign `.pol` / registry / AppLocker rules we do not own are never treated as drift and are not overwritten. No drift → no fact and no write. On drift: `GET /v1/policy` for the current document, re-apply through the **same mutex-serialized** path as desired-version apply (so a version bump in the same window converges to one clean apply without concurrent `.pol` writers), then emit exactly one `policy.drift` fact (`dur_s=0`, `data.version`, `data.title` describing what was restored). Registry or AppLocker drift never calls `WTSLogoffSession`; only the logon-hours hours-vs-now rule may log a session off after a restore that independently forbids the current hour.

### Logon hours apply

`extras.logon_hours` is desired-state for local SAM account logon hours. The service applies each listed SID's 21-byte mask via the local SAM **NetUser** API only: `GetLogonHours` returns raw `NetUserGetInfo` (level 11) **GMT** bits and `SetLogonHours` writes via `NetUserSetInfo` (level 1020) after `LocalHoursToGMT`, so apply equal-skip and drift compare `LocalHoursToGMT(want)` directly against that raw Get (no GMT→local round-trip in the compare path — a partial fall-back fold tamper that clears only one of two GMT images is still detected). **Removal always writes** the restore target (no equal-skip on Get) so a stale read cannot clear ownership while leaving the account denied. Document / manifest / catalog masks are **local wall-clock** (bit 0 = Sunday 00:00–00:59, LSB-first within each byte, through Saturday 23:00–23:59). Fall-back ambiguous local hours map to both GMT occurrences on write; a spring-forward gap can collapse two civil labels onto one GMT bit. Catalog `builtin:logon_hours` weekly windows map 1:1 onto the local product mask; `HoursAllowedAt` indexes that local mask. Previous-on-first-own converts the GMT Get to local via `GMTHoursToLocal` (never-allowed → all-allowed tradeoff unchanged).

Catalog `builtin:logon_hours` accepts optional `warn_minutes` (integer, default 10, `0` = no warning, max 60; out of range → 400). Emit carries `warn_minutes` on each `extras.logon_hours[]` entry (missing field on older documents defaults to 10). A pure evaluator (`schedule.EvaluateLogonHours`) maps `(mask, now, warn_minutes) → allowed / next allowed→forbidden transition / warn time` using the same local wall-clock bit layout as enforcement (week wrap included; DST-agnostic civil hours).

After SAM write (and on a 1-minute enforce tick while hours are owned): when the current hour is still allowed and `now` is within `warn_minutes` of the next allowed→forbidden transition, show one toast in that SID's interactive session (Active/Locked) via the same `WTSQueryUserToken` + `CreateProcessAsUser` balloon path as scheduled app-block warn (never `LogonUser`, never AutoLogon, never unlock). Show once per transition (keyed by `kind|sid|unix` with `kind=logon` so scheduled-block warns do not collide; re-converges after restart/sleep/clock jump without spamming a transition already passed). Each shown warning emits one `policy.result` fact. If the agent was off for the whole warn window, logoff behaviour is unchanged. Separately: if the mask forbids the current local hour and that SID has an interactive session in Active, Locked, or Disconnected state, call `WTSLogoffSession` for that session. `WTSDisconnectSession` is not the enforcement path (Disc leaves processes alive). Already-absent sessions are a no-op; successful logoff emits one optional `policy.result` fact per transition (not per tick). Privileged SIDs (Administrators / SYSTEM / LocalService / NetworkService / RID-500) and the agent process SID are refused — hours are not set and no session is logged off. Other users' sessions and sshd are untouched. AppLocker denies never trigger logoff. The agent never AutoLogon, never `LogonUser` to create a session, and never unlocks.

Re-applying the same owned mask is a no-op (read equals want → skip write). On first own, if the SAM read reports never-allowed, Previous is stored as all-allowed (brand-new local accounts can report never while logon still succeeds — accepted fail-open tradeoff). Removal of a SID from `extras.logon_hours` **always writes** the captured previous mask, or all-allowed (every bit set) when none was captured. Partial element failure follows the same rule as registry apply: do not advance `applied_policy_version`.

### Scheduled app block (agent-local schedule)

`extras.scheduled_app_blocks` is an agent contract (not a permanent AppLocker write). Each entry names a child SID, AppLocker Exe rules (publisher/hash/path with the same safety checks as `block_exe`), weekly `blocked` windows in machine-local wall-clock time (`HH:MM`, may cross midnight), and `warn_minutes` (default 10). A pure schedule evaluator (`internal/schedule`) maps `(schedule, now) → active / next transition / warn time`. The service upper layer evaluates that schedule offline on apply and on the 1-minute enforce tick (and re-converges after restart / sleep / clock jump from the persisted last document). While active it synthesizes the same SrpV2 Exe `machine[]` entries as `builtin:applocker.block_exe` (T-27 allow baseline + deny rules; never restart `AppIDSvc`) and feeds them into the lower reconciler. `warn_minutes` before start it shows a balloon/toast in the child's interactive session via `WTSQueryUserToken` + `CreateProcessAsUser` (never `LogonUser`, never AutoLogon, never unlock, never logoff). **Block first, then kill:** at window start the agent stamps wall-clock time immediately before the apply that writes the scheduled block rules, then waits (outside the apply mutex) until AppLocker policy-applied event **8001** is strictly after that stamp, `%windir%\System32\AppLocker\Exe.AppLocker` mtime is strictly after that stamp, **and** effective policy still contains those deny rules, and only then terminates matching processes. There is no lookback over older 8001s (install-time converter events must not confirm); 8001 without a fresh Exe.AppLocker cache is not confirmation. If the activation apply was not stamped, terminate is skipped this tick; if stamped but 8001/cache/rules are not confirmed within a bounded timeout, it still terminates, emits one `policy.result` fact that enforcement was unconfirmed (with since/at), and retries confirmation on the next tick. Confirm and terminate each emit `policy.result` facts with timestamps. While the window is active, each enforce tick terminates processes owned by that SID that match the rules (publisher/hash/path, using AppLocker file-hash identity for SHA256, with basename prefilter + path/mtime identity cache; expensive identity work and the confirm wait run outside the apply mutex; `lastActive` is not used to gate AppLocker sync); never other users, session 0, protected/critical processes, or the agent itself. Each successful termination emits one `policy.result` fact. Desired apply and drift restore both expand scheduled rules into the same SrpV2 Exe machine entries before `applyDocument` so drift cannot strip an active window. Permanent `block_exe` AppLocker continues to leave already-running processes alone — termination is allowed only for this scheduled-block feature. `get_policy_status` includes `scheduled_blocks[]` (`active`, `next_transition_at`, …) derived from the compiled document and the machine's heartbeat time zone.

### AppLocker Exe apply

AppLocker is **not** a separate document section. It is ordinary `machine[]` SrpV2 registry entries under `Software\Policies\Microsoft\Windows\SrpV2\Exe` (`EnforcementMode` DWORD; per-rule `\<GUID>\Value` REG_SZ XML). The agent consumes whatever valid Exe entries the document contains and that we own (T-26 manifest), including entries synthesized from an active scheduled app block. DLL/Script/MSI/Appx collections in the document are ignored for effective AppLocker in this path.

On Pro/Server (SKUs where `AppIDSvc` enforces):

1. Validate before write: refuse Exe path-only rules under user-writable roots (`%LOCALAPPDATA%`, `%USERPROFILE%`, `%TEMP%`, …) unless the rule also has a hash or publisher condition; refuse Deny targeting Administrators/SYSTEM/RID-500; refuse `EnforcementMode=Enabled`/`AuditOnly` with zero rules or with Deny and no allow baseline (Everyone `Path=*` / `%WINDIR%\*` / `%PROGRAMFILES%\*`, or Administrators `*`) — AppLocker’s “one rule implies the rest is denied” trap must not lock the machine.
2. After Registry.pol / live HKLM merge for those entries: if `AppIDSvc` is Stopped, **start** it (`sc.exe config AppIDSvc start= auto` then `Start-Service`); if it is already Running, leave it Running — do **not** restart it. Enable `\Microsoft\Windows\AppID\PolicyConverter` (Disabled by default on Server); `Get-AppLockerPolicy -Local`; merge our Exe rules into the effective XML while preserving foreign Exe rules and other collections; `Set-AppLockerPolicy` then run policy conversion so **new** process creation is enforced by `appid.sys` (user-mode `Test-AppLockerPolicy` alone is not enforcement). Conversion requires `%windir%\System32\AppLocker\Exe.AppLocker` mtime newer than a stamp taken before `Set-AppLockerPolicy` / `gpupdate` (so a rewrite from those steps still counts); if a converter run logs event 8001 but leaves that cache stale, wait ~1 s and re-run (bounded, about 5 tries) — 8001 alone is not proof the cache was rewritten. Restarting `AppIDSvc` after Set or conversion is not an apply mechanism and is forbidden. Audit vs Enforce follows the document (`EnforcementMode` 0 = `AuditOnly`, 1 = `Enabled`). Already-running matching processes are left running for ordinary `block_exe` denies (no process killer; no `WTSLogoffSession` on deny). Scheduled app blocks additionally terminate matching processes owned by the target SID while the window is active, but only after confirming enforcement (8001 **and** fresh `Exe.AppLocker` newer than the apply) — see [Scheduled app block](#scheduled-app-block-agent-local-schedule).
3. Teardown (our SrpV2 Exe rules removed from the document): remove **only our** Exe rule IDs from the effective policy, leave foreign rules, and **flush** with `gpupdate /force` plus the same convert-until-fresh path (clearing the local store alone is not enough). Flush must **not** restart `AppIDSvc`. Empty ours must not leave an Enabled empty collection. E2E AppLocker restore/clear helpers call the same `SetAppLockerPolicyXML` convert-until-fresh path (shared `Invoke-DadJokeAppIDPolicyConvert`); they must not restart `AppIDSvc`. Clear stops at Exe NotConfigured + convert (it does not call `FlushAppLockerCache`, which would re-apply still-present Registry.pol SrpV2).
4. `policy.result` records apply / deny-flush success or error. Emitting 8004/8002 as facts is out of scope.

The session agent never applies AppLocker. Home-edition emulation of AppLocker is out of scope.

Transport for `backend_url`: empty allowed; non-empty requires `https://` except loopback `http://` (`127.0.0.1` / `::1` / `localhost`); no URL userinfo; system CA verification; TLS `MinVersion` 1.2; redirects re-validated and strip `Authorization` on cross-host hops.

Job contract fields used by the agent (from `api/common/jobs.tsp`): `type` (`powershell` \| `cmd`), `payload`, optional `timeout_seconds` (1..300), and result status including `timed_out`.

## Engineering Principles

| Principle | Meaning |
| --- | --- |
| **KISS** | Prefer the simplest direct mechanism over speculative abstractions. |
| **Stateless-first** | Prefer idempotent desired-state reconciliation over mutable state wherever possible. |
| **SOLID & clean layering** | Small, cohesive packages with clear interfaces. Isolate all Windows OS calls behind interfaces so core logic stays testable without the OS. |
| **Test-first** | Functional requirements map to automated unit tests (including edge cases) and Windows E2E acceptance tests before or alongside implementation. |

## Independent Review & CI

Every change requires an independent review that verifies alignment with these invariants—layer boundaries, KISS/SOLID/statelessness, Windows security/ACL correctness, edge cases, and test coverage—plus green CI:

- API generate + race test/vet (live MongoDB DAL)
- Windows test/build + native `windows-latest` E2E (`-tags=e2e`: install/ACL, update, heartbeat, jobs Job Object timeout/truncation, **Restart-Service** config+token persistence, session-agent launch/kill/restart/stop + IPC handshake/ACL/spoof/reconnect when an interactive session is available, Administrative Templates / AppLocker Exe / logon-hours apply and **policy drift restore** against a mock AgentAPI — hosted logon-hours asserts `LogonUser` errno 1328; hosted drift asserts live registry / effective AppLocker / SAM hours restored with exactly one `policy.drift`). Windows 11 Pro interactive cases (including AppLocker already-running / flush control, logon-hours session kick + pre-logoff warn toast, HKU registry drift while still logged on, and scheduled app-block warn/terminate/deny) live in the same package; when `DAD_JOKE_E2E_WIN11_PRO` is unset they `t.Skip` (SKIP, not vacuous PASS). Logon-hours / drift / scheduled-block Pro cases additionally require `DAD_JOKE_E2E_CONSOLE_USER` naming an already Active console standard user (missing precondition → fail, not skip). Scheduled-block Pro launches the probe into that console session via an `e2ediag`-only service control path (`WTSQueryUserToken` + `CreateProcessAsUser`); session 0 remains skipped by the product. After terminate it launches again immediately (product must already be enforcing) and asserts AppLocker 8004 events only newer than the window start.
- Linux full-stack E2E (`e2e/linux`, `-tags=e2e`: register → PAT/`dj_agt_` → heartbeat → MCP `list_machines`/`search_policy_catalog`/`manage_profile`/`assign_policy`/`get_policy_status`/`run_script`/`get_job`/`list_events`/`list_facts` → cross-tenant isolation → revocation `401` → fail-closed MongoDB)
- Compose image smoke (non-root, read-only rootfs, `/healthz`) + `scripts/smoke-e2e.sh`
- No-leak gate over public deploy/scripts/docs/workflows
- Linux race+coverage with an `internal/` floor excluding `gen/`
- Security workflow: CodeQL, govulncheck, gosec, golangci-lint, Trivy image scan

