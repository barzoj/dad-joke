# Hosted getting started

Parent guide: sign up on a hosted Dad Joke service, connect your AI assistant, enroll a Windows PC, and confirm it is online. Prefer this when you do not want to run the control plane yourself. Prefer the [self-host quickstart](SELF_HOST_QUICKSTART.md) when you operate your own server.

The public hosted offer is at [https://dj.barzoj.co](https://dj.barzoj.co).

This guide describes **current** behaviour for any Dad Joke deployment that has **account signup** and **OAuth** enabled. It does not document private settings of one instance. Operator details (env table, backups, full install flags): [`README.md`](../README.md). Design: [`ARCHITECTURE.md`](ARCHITECTURE.md).

---

## Before you start

**You will need**

- Access to the hosted service (open [https://dj.barzoj.co](https://dj.barzoj.co) in a browser, or use the same origin your operator gave you)
- An AI assistant that can talk to remote MCP (Claude, ChatGPT, or Cursor — see [Connect your assistant](#1-connect-your-assistant))
- A Windows 10 or 11 PC where you can run an **Administrator** PowerShell to install the agent
- A **Standard User** Windows account for the person whose PC you manage (the agent enforces limits in that session; do not run their day-to-day login as an Administrator)

**Safety**

- Treat every token (`dj_pat_…`, `dj_agt_…`, `dj_ses_…`, and OAuth access tokens) as a **secret**. The raw value is shown **once** when created; store it somewhere private and never paste it into chat logs, screenshots, or tickets.
- Installing or uninstalling the Windows agent requires **Administrator**.
- Enrollment must use an **agent token** that starts with `dj_agt_…` (see [Agent token warning](#agent-token-warning-dj_agt_)).

---

## 1. Connect your assistant

Dad Joke exposes Streamable HTTP MCP at `/mcp` on the hosted origin. Example for the public hosted offer:

`https://dj.barzoj.co/mcp`

How you authenticate depends on the client. Client apps change their own screens often; the repo does not ship Claude, ChatGPT, or Cursor UI. Use the **server** requirements below and follow whatever “custom connector” / “MCP server” flow your app shows.

### Claude and ChatGPT (OAuth)

Existing product docs describe **Claude Connectors** and **ChatGPT-style** clients as **OAuth** clients: point the connector at the MCP URL and complete browser login/consent with a parent account.

What the server needs:

- MCP URL: `https://dj.barzoj.co/mcp` (or `{your-origin}/mcp`)
- OAuth discovery (when OAuth is enabled on that deployment):
  - `GET /.well-known/oauth-protected-resource` (also served under `/.well-known/oauth-protected-resource/mcp`)
  - `GET /.well-known/oauth-authorization-server`

Your client should discover those URLs, register if needed, and open the authorize page. You then sign up or sign in in the browser ([step 2](#2-sign-up-or-sign-in)).

### Cursor (bearer header)

Existing docs show **Cursor** (and Claude **custom** connectors that take headers) using a **Personal Access Token** bearer header — not the agent token:

```json
{
  "mcpServers": {
    "dad-joke": {
      "url": "https://dj.barzoj.co/mcp",
      "headers": {
        "Authorization": "Bearer dj_pat_<64 hex>"
      }
    }
  }
}
```

What the server needs: `Authorization: Bearer dj_pat_…` (or a parent session `dj_ses_…`) on every MCP request. Exact Cursor settings labels may differ; paste the URL and header where your build asks for a remote MCP server.

To obtain a `dj_pat_…` after you have a parent session, use ControlAPI `POST /v1/api-keys` as in the [self-host quickstart — Issue a PAT](SELF_HOST_QUICKSTART.md#3-issue-a-pat), substituting the hosted origin for `http://127.0.0.1:8080`. Bearer PAT auth works with OAuth on or off.

OAuth browser login is also available on deployments with `DAD_JOKE_PUBLIC_BASE_URL` set; use it when your Cursor build supports MCP OAuth. This guide does not invent Cursor UI steps beyond the header shape above.

---

## 2. Sign up or sign in

On a deployment with signup and OAuth enabled, connecting an OAuth client opens the Dad Joke authorize page in your browser.

**Sign in (existing account)**

1. You should see the brand **Dad Joke** and a heading like **Authorize …** (the client name varies).
2. Enter **Email** and **Password**.
3. Click **Allow access**.
4. The browser returns to your assistant’s redirect URL with an authorization code; the client finishes the token exchange.

**Create an account (first time)**

1. On the authorize page, open **No account? Sign up** (present only when signup is enabled).
2. On **Create parent account**, enter **Email**, **Password**, and **Confirm password** (at least 8 characters).
3. Click **Create account**.
4. When signup started from a pending authorize request, Dad Joke continues that OAuth redirect so your assistant can finish connecting. Use **Already have an account? Sign in** if you meant to log in instead.

If signup is disabled on that deployment, the signup link is omitted and `/oauth/signup` returns **Signups are disabled** — ask the operator, or use the [self-host quickstart](SELF_HOST_QUICKSTART.md) paths for closed signup.

---

## 3. Create an agent token

With the assistant connected, ask it to create an agent token, or call MCP tool **`manage_agent_tokens`** yourself:

| Field | Value |
| --- | --- |
| `action` | `create` |
| `name` | A short label you will recognize (for example `living-room-pc`) |

The tool returns a raw `token` that starts with `dj_agt_…` **once**. Copy it somewhere safe. You can also list or revoke tokens later with `action=list` / `action=revoke`.

Same capability over HTTP: ControlAPI `POST /v1/agent-tokens` (see [self-host quickstart — Issue an agent token](SELF_HOST_QUICKSTART.md#4-issue-an-agent-token)).

### Agent token warning (`dj_agt_`)

Windows enrollment **must** use an agent token (`dj_agt_…`) from `manage_agent_tokens` (`action=create`) or `POST /v1/agent-tokens`.

| Credential | Use for | Not for |
| --- | --- | --- |
| `dj_agt_…` | Windows `install --token`, AgentAPI (`/v1/heartbeat`, `/v1/policy`, …) | ControlAPI, MCP `/mcp` |
| `dj_pat_…` / `dj_ses_…` | ControlAPI, MCP `/mcp`, creating agent tokens | AgentAPI / `install --token` for a working enrollment |

**Current failure mode if you install with a non-`dj_agt_` value (for example a PAT):**

1. `install --token` accepts any non-empty string and stores it verbatim (`token=(set from --token)`). There is **no** prefix check at install time.
2. The service starts; heartbeats to AgentAPI fail with HTTP **401** (`code: unauthorized`, `message: missing or invalid bearer token`).
3. The heartbeat loop logs `heartbeat: beat failed (continuing): …` and keeps running — the machine never enrolls / never shows as online.

Do not pass a PAT, session token, or local hex placeholder when you intend cloud enrollment. Create a real `dj_agt_…` first. Same warning: [self-host quickstart §4](SELF_HOST_QUICKSTART.md#4-agent-token-warning-dj_agt_).

---

## 4. Install the agent on the Windows PC

Full download, checksum, flags, and uninstall steps: [Install the Windows agent](../README.md#install-the-windows-agent). Summary:

1. On the PC, open an **elevated** (Administrator) PowerShell.
2. Download and verify `dad-joke-windows-amd64.exe` from the [latest GitHub Release](https://github.com/barzoj/dad-joke/releases/latest).
3. Install with your **agent** token and the hosted AgentAPI base URL (the same HTTPS origin as the service, without `/mcp`):

```powershell
.\dad-joke-windows-amd64.exe install --token dj_agt_<64 hex> --backend-url https://dj.barzoj.co --heartbeat-interval 60 --sample-interval 60
```

4. Confirm the Windows service:

```powershell
Get-Service DadJoke
# Status should be Running
```

The person using the PC day to day should stay on a **Standard User** account. Agent install needs Admin; their normal login should not.

---

## 5. Verify

Ask your assistant to list machines, or call MCP **`list_machines`**.

Within a few minutes of a successful heartbeat (status `online` when last seen within about three minutes), the PC should appear in the `machines` list. You can also use ControlAPI `GET /v1/machines` with a parent PAT or session.

If the list stays empty: confirm `Get-Service DadJoke` is Running, the `--backend-url` is the HTTPS hosted origin, and the install token is a live `dj_agt_…` (not a PAT). Wrong-token heartbeats return **401** as described above.

---

## Related

| Doc | When |
| --- | --- |
| [Self-host quickstart](SELF_HOST_QUICKSTART.md) | You run Docker Compose / prod Caddy yourself |
| [README — Connect an MCP client](../README.md#connect-an-mcp-client) | Full MCP auth notes and tool list |
| [README — Install the Windows agent](../README.md#install-the-windows-agent) | Download, verify, flags, uninstall |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Design invariants |

Automated coverage of this hosted server-side path (signup → OAuth connect → MCP `manage_agent_tokens` → `list_machines`, plus related OAuth/reset/self-host cases): `go test -tags=e2e ./e2e/linux/...` and `./scripts/smoke-e2e.sh`.
