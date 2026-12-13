# Safety

Stable public page for directory listings and operators. Describes **current** Windows agent privilege model and what remote MCP tools can do. Related: [`PRIVACY.md`](PRIVACY.md), [`FAQ.md`](FAQ.md), [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

## Child session and agent privileges

- The person being limited runs as a **Standard User** Windows account (not an Administrator).
- The agent is **two processes, one binary**:
  - **Service** (`dad-joke.exe run`): Windows Service under `LocalSystem` in Session 0 — network, secrets, facts queue, job worker, policy apply, session supervision.
  - **Session agent** (`dad-joke.exe session`): runs as the logged-on user in each interactive session — GUI/foreground sampling only; **no** agent token, backend URL, network, or `config.json` / ProgramData secrets.
- Install and data paths under `C:\Program Files\DadJoke` and `C:\ProgramData\DadJoke` use ACLs for **`SYSTEM` and `Administrators` only**. A Standard User cannot read or tamper with agent config, the durable facts queue, or the policy apply manifest.
- The service treats session-agent IPC as **untrusted** (bounded frames, validated fields; pipe ACL is `SYSTEM` + that session’s user SID).

Threat model detail: [`docs/SECURITY_MODEL.md`](docs/SECURITY_MODEL.md).

## What parents / MCP can change

Authenticated ControlAPI / MCP callers for a tenant can:

- Assign builtin policy profiles and definition overrides (`assign_policy`) — logon hours, AppLocker Exe rules (Pro/Server), scheduled app blocks, Task Manager / Control Panel ADMX, and similar catalog emit
- Enqueue one-shot scripts on a machine (`run_script`) and read or cancel jobs (`get_job`)
- Create, list, and revoke **agent tokens** (`manage_agent_tokens`)
- Read machines, events, facts (including window titles), usage, policy status, and the product-global policy catalog / profiles

They cannot cross tenants. Agent tokens cannot call ControlAPI or MCP.

## MCP tools (exactly 12)

Streamable HTTP endpoint: `/mcp`. Auth: Bearer `dj_pat_…`, session `dj_ses_…` / `dj_session` cookie, or OAuth access `dj_oat_…` when OAuth is enabled. Parents mint and revoke PATs on `/account/tokens` (not via MCP). Each tool publishes MCP annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`).

<!-- docs-drift:mcp-tools -->

| Tool | Title | readOnlyHint | destructiveHint | openWorldHint | What it does |
| --- | --- | --- | --- | --- | --- |
| `list_machines` | List machines | true | false | false | List enrolled machines for the tenant |
| `get_machine` | Get machine | true | false | false | Get one machine by `machine_id` |
| `list_events` | List events | true | false | false | List telemetry events for a machine |
| `list_facts` | List facts | true | false | false | List raw facts over a required `from`/`to` range (includes `fg.sample` titles) |
| `get_usage` | Get usage | true | false | false | Per-app usage for one machine-local calendar day |
| `search_policy_catalog` | Search policy catalog | true | false | false | Search/list product-global builtin policy definitions |
| `manage_profile` | List or get profiles | true | false | false | `action=list\|get` builtin policy profiles/blueprints |
| `get_policy_status` | Get policy status | true | false | false | Desired vs applied policy; scheduled-block active/next when assigned |
| `assign_policy` | Assign policy | false | true | false | Assign profiles (+ overrides); `preview=true` writes nothing |
| `get_job` | Get or cancel job | false | true | false | Read job status/output, or `action=cancel` a pending job |
| `manage_agent_tokens` | Manage agent tokens | false | true | false | `action=create\|list\|revoke` agent tokens |
| `run_script` | Run script | false | true | true | Enqueue arbitrary `powershell` / `cmd` on a machine |

<!-- /docs-drift:mcp-tools -->

All twelve tools set `idempotentHint=false` today.

### `run_script` (open-world)

`run_script` enqueues a one-shot job with interpreter `powershell` or `cmd`, a payload (max 64 KiB), mandatory `expires_at`, and optional `timeout_seconds` (1..300; agent default 60 when omitted). The Windows service claims the job, runs it inside a Job Object with hard timeout and kill-on-close, captures stdout/stderr (64 KiB caps), and posts the result. Because the payload may reach external systems, the tool is annotated `openWorldHint=true` and `destructiveHint=true`. Treat agent tokens and PATs as highly privileged.

## Policy enforcement limits (safety-relevant)

- AppLocker Exe deny/allow via `AppIDSvc` is implemented for **Pro/Server**. Home-edition AppLocker emulation is **out of scope** (see [`FAQ.md`](FAQ.md)).
- Scheduled app blocks are evaluated **offline on the agent** from the last applied document; while active they synthesize the same AppLocker Exe path (so enforcement still needs a SKU where AppLocker applies).
- Logon hours use the local SAM; privileged SIDs and the agent service account are refused.
- Remote jobs are contained (Job Object, timeouts, I/O caps) but still run as `LocalSystem` — only parents who should administer the PC should hold ControlAPI/MCP credentials.

## Reporting

Vulnerability reporting: [`SECURITY.md`](SECURITY.md).
