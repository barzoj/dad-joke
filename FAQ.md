# FAQ

Stable public page for directory listings and operators. Answers reflect **current** behaviour only. Related: [`PRIVACY.md`](PRIVACY.md), [`SAFETY.md`](SAFETY.md), [`PRICING.md`](PRICING.md), [`docs/SELF_HOST_QUICKSTART.md`](docs/SELF_HOST_QUICKSTART.md), [`docs/HOSTED_GETTING_STARTED.md`](docs/HOSTED_GETTING_STARTED.md).

## What is Dad Joke?

Open-source parental control for Windows: a hardened on-PC agent enforces native Windows limits; parents manage machines, policies, and usage through remote MCP (Claude, ChatGPT, Cursor, and similar) or the HTTP API. You can self-host the control plane or use a hosted deployment of the same software.

## Self-host vs hosted

| | Self-host | Hosted |
| --- | --- | --- |
| Control plane | You run MongoDB + `cmd/server` (Compose templates under [`deploy/`](deploy/)) | Someone else runs that stack for you |
| Public offer link | — | [https://dj.barzoj.co](https://dj.barzoj.co) (optional; any host works the same way) |
| Config | Your env file (`ALLOW_SIGNUP`, SMTP, retention, `DAD_JOKE_PUBLIC_BASE_URL`, …) | Operator sets the same env vars |
| Cost | Software is AGPL-3.0; you pay your own infra | Hosted pricing is TBD — see [`PRICING.md`](PRICING.md) |

Walkthroughs: [self-host quickstart](docs/SELF_HOST_QUICKSTART.md), [hosted getting started](docs/HOSTED_GETTING_STARTED.md).

## Windows edition differences (AppLocker)

- **Target:** Windows Home, compatible with Pro and Enterprise.
- **AppLocker Exe** (block by hash/publisher/path, including rules synthesized from scheduled app blocks and daily quotas) is applied through ordinary `SrpV2` registry entries and `AppIDSvc` on **Pro/Server**. Whenever Exe is configured, emit also configures `SrpV2\Appx` with an Everyone Allow-all-signed-packaged-apps publisher rule — required because Windows Event **8027** blocks all packaged apps (including Start Menu) when Exe is enforced with no Packaged app rules. The Exe allow baseline still includes Everyone `Path=*` plus AppContainer `Path=*` Allows (`ALL APPLICATION PACKAGES` / `ALL RESTRICTED APPLICATION PACKAGES`) as harmless extras. **Home-edition AppLocker emulation is out of scope** — those denies do not get a Home-only substitute in the current design.
- **Logon hours**, Administrative Templates (for example hide Task Manager / Control Panel), heartbeats, facts/usage, and one-shot jobs work on the supported Windows targets including Home.
- Prefer a **Standard User** account for the limited person; do not run their day-to-day session as Administrator.

## Offline scheduled app blocks

`builtin:applocker.block_apps_scheduled` emits `extras.scheduled_app_blocks` only. The Windows **service** evaluates the weekly local-wall-clock schedule from the last applied policy document **without needing the control plane online** (apply tick and a one-minute enforce tick; reconverges after restart/sleep/clock jump). While a window is active it synthesizes the same AppLocker Exe path as `builtin:applocker.block_exe` (allow baseline + deny rules), can warn in-session `warn_minutes` before start, and after confirmed AppLocker enforcement may terminate matching processes in that SID’s session. `get_policy_status` reports whether a scheduled block is active and the next transition when assigned.

## Offline daily app quotas

`builtin:applocker.daily_app_quota` accounts foreground usage on the **server** and stamps `blocked_date` / `warn_date` into `extras.daily_app_quotas`. The Windows **service** does not count usage locally: it only compares those stamps to the machine-local calendar day (same apply / one-minute enforce ticks as scheduled blocks). While `blocked_date` is today it synthesizes the same AppLocker Exe path, can show a one-time session warning on `warn_date`, and after confirmed enforcement may terminate matching processes for that SID (path rules use the same recursive AppLocker-style `*` matching as server usage accounting — e.g. `C:\dir\*` matches `C:\dir\sub\app.exe` — and kill runs on every active tick, including after a same-day temporary removal then re-assign). When the local date advances past `blocked_date` with the server offline, the next tick drops the AppLocker denies automatically. `get_policy_status` reports `daily_app_quotas[]` (used/remaining/state) from the control plane.

Because enforcement uses the AppLocker Exe path, **Pro/Server** is required for the deny to take effect; see [Windows edition differences](#windows-edition-differences-applocker).

## Signup and password reset

Behaviour is env-gated (same flags as [`PRIVACY.md`](PRIVACY.md)):

<!-- docs-drift:env-flags -->

- `ALLOW_SIGNUP` — when `false`, register and OAuth HTML signup return `403` (prod compose prefers closed signup).
- `DAD_JOKE_PUBLIC_BASE_URL` — required for OAuth and for password-reset links; empty disables both (PAT/session auth remain).
- SMTP env (`DAD_JOKE_SMTP_HOST`, …) or `DAD_JOKE_PASSWORD_RESET_LOG_LINK=true` — required to enable password reset; otherwise reset endpoints are `403` and the login page omits forgot-password.
- `DAD_JOKE_PASSWORD_RESET_TOKEN_TTL` — reset token lifetime (default `45m`).
- `DAD_JOKE_FACTS_RETENTION_DAYS` — facts retention (default `30`, valid `1..365`).

<!-- /docs-drift:env-flags -->

Ops can still create users with `server create-user` when signup is closed.

## MCP and assistants

- MCP URL path is `/mcp` on your API/MCP host (hosted offer example: `https://dj.barzoj.co/mcp`).
- When `DAD_JOKE_PUBLIC_BASE_URL` is set, clients can use OAuth 2.1 + PKCE (browser login), including HTTPS Client ID Metadata Document URLs when advertised (`client_id_metadata_document_supported`) or DCR. Bearer PAT/session auth always remains available.
- Parents create, list, and revoke personal access tokens (`dj_pat_…`) on **`/account/tokens`** (sign in at `/account/login`). There is no MCP tool for minting PATs.
- There are exactly **twelve** tools; see [`SAFETY.md`](SAFETY.md) for the full list, annotations, and `run_script` warnings.
- Install the Windows agent with an **agent token** (`dj_agt_…`), not a PAT.

## winget package

Package id **`Barzoj.DadJoke`** (publisher `Barzoj`) is a **portable** installer for the Windows agent release exe. `winget install --id Barzoj.DadJoke` drops the binary / `dad-joke` command only — it does not enroll the machine. Enrollment still needs an elevated shell: `dad-joke install --token dj_agt_… --backend-url …` (see [Install the Windows agent](README.md#install-the-windows-agent)). Release tags attach the generated multi-file manifests (no tokens/secrets) for community-repository submission.

## What is not claimed here

This FAQ does not promise marketplace plugins, roadmaps, or open tickets. It describes only what exists in the repository today.

## License

The server and agent in this repository are [AGPL-3.0](LICENSE). Pricing: [`PRICING.md`](PRICING.md).
