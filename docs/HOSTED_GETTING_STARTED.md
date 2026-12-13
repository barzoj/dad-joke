# Hosted getting started

Parent guide: create a parent account on a hosted Dad Joke service, connect your AI assistant, enroll a Windows PC, and confirm it is online. Prefer this when you do not want to run the control plane yourself. Prefer the [self-host quickstart](SELF_HOST_QUICKSTART.md) when you operate your own server.

The public hosted offer is at [https://dj.barzoj.co](https://dj.barzoj.co).

This guide describes **current** behaviour for any Dad Joke deployment that has **account signup** and **OAuth** enabled. It does not document private settings of one instance. Operator details: [`README.md`](../README.md) and [self-host quickstart](SELF_HOST_QUICKSTART.md).

---

## Before you start

**You will need**

- The hosted service URL (for the public offer: [https://dj.barzoj.co](https://dj.barzoj.co))
- An AI assistant that can talk to remote MCP (Claude, ChatGPT, or Cursor — see [Connect your assistant](#3-connect-your-assistant))
- A Windows 10 or 11 PC where you can run an **Administrator** PowerShell to install the agent
- A **Standard User** Windows account for the person whose PC you manage (the agent enforces limits in that session; do not run their day-to-day login as an Administrator)

**Safety**

- Treat every token (`dj_pat_…`, `dj_agt_…`, `dj_ses_…`, and OAuth access tokens) as a **secret**. The raw value is shown **once** when created; store it somewhere private and never paste it into chat logs, screenshots, or tickets.
- Installing or uninstalling the Windows agent requires **Administrator**.
- Enrollment must use an **agent token** that starts with `dj_agt_…` (see [Agent token warning](#agent-token-warning-dj_agt_)).

---

## 1. Create a parent account

On a deployment with signup and OAuth enabled, open the standalone signup page in your browser:

`https://dj.barzoj.co/oauth/signup`

(or `{your-hosted-origin}/oauth/signup`)

1. You should see the brand **Dad Joke** and the heading **Create parent account**.
2. Enter **Email**, **Password**, and **Confirm password** (at least 8 characters).
3. Click **Create account**.
4. You should land on **Account created** (“You are signed in. You can close this window.”). There is no further redirect from this standalone page.

If you already have an account, skip to [step 2](#2-sign-in-when-your-assistant-asks) / [step 3](#3-connect-your-assistant).

If signup is turned off on that deployment, this page shows **Signups are disabled** — ask the operator, or use the [self-host quickstart](SELF_HOST_QUICKSTART.md) closed-signup paths.

---

## 2. Sign in when your assistant asks

After you connect an assistant ([step 3](#3-connect-your-assistant)), the client opens Dad Joke’s authorize page in the browser.

1. You should see **Dad Joke** and a heading like **Authorize …** (the client name varies).
2. Enter the same **Email** and **Password** you used at signup.
3. Click **Allow access**.
4. The browser returns to your assistant; the client finishes connecting.

If you somehow start connect before signup, the authorize page may show **No account? Sign up**, which opens `/oauth/signup` while keeping the pending connect request. After **Create account**, Dad Joke continues that connect redirect. Prefer creating the account first (step 1) so the path is clear.

---

## 3. Connect your assistant

Install **`io.github.barzoj/dad-joke`** from the [official MCP Registry](https://registry.modelcontextprotocol.io) when your client supports registry install, or paste this MCP server URL (labels in the client vary; the repo does not ship Claude, ChatGPT, or Cursor screens):

`https://dj.barzoj.co/mcp`

Prefer **OAuth** (browser sign-in) for every client that supports remote-MCP OAuth. The hosted service is its own OAuth server for that MCP URL: clients can discover metadata (including from a `401` `WWW-Authenticate` challenge), use a Client ID Metadata Document URL when the server advertises `client_id_metadata_document_supported`, or register as a public client via DCR, then complete authorize + token in the browser. No third-party login provider is required.

| Client | How this guide treats it |
| --- | --- |
| **Claude** (Connectors) | OAuth — point the connector at the MCP URL and complete browser login/consent |
| **ChatGPT** (connector-style) | OAuth — same: MCP URL + browser login/consent |
| **Cursor** (remote MCP) | OAuth — paste the MCP URL and use the client’s remote-MCP OAuth / browser login flow when offered |

Exact menu names change between app versions; follow whatever “MCP server”, “connector”, or “OAuth” steps your build shows. You only need to supply the **server URL** above; the client should handle discovery and registration.

If a client build only accepts a fixed bearer header and has no OAuth option, see [Advanced: bearer token](#advanced-bearer-token).

---

## 4. Create an agent token

With the assistant connected, ask it to create an agent token, or call MCP tool **`manage_agent_tokens`**:

| Field | Value |
| --- | --- |
| `action` | `create` |
| `name` | A short label you will recognize (for example `living-room-pc`) |

The tool returns a raw `token` that starts with `dj_agt_…` **once**. Copy it somewhere safe. You can also list or revoke tokens later with `action=list` / `action=revoke`.

### Agent token warning (`dj_agt_`)

Windows enrollment **must** use an agent token (`dj_agt_…`) from `manage_agent_tokens` (`action=create`).

| Credential | Use for | Not for |
| --- | --- | --- |
| `dj_agt_…` | Windows `install --token`, talking to the server as the PC agent | Your assistant / MCP tools |
| Parent session / OAuth access / `dj_pat_…` | Assistant / MCP tools, creating agent tokens | `install --token` for a working enrollment |

**Install / enroll fail closed on the wrong credential:**

1. `install --token` requires the `dj_agt_…` prefix. A PAT, session/OAuth token, or any other non-agent value exits non-zero with a clear error and does **not** install or start the service.
2. Install verifies the token with the server (`POST /v1/heartbeat`) before the service is left running. An unknown or revoked `dj_agt_…` token (HTTP **401**, `agent token rejected by server`) fails enroll loudly, rolls back the install, and leaves no silently running service. Unreachable backends / timeouts / other non-401 errors also fail closed (`enroll: heartbeat failed…`) — that is not the same as a bad token.
3. Create a real `dj_agt_…` with `manage_agent_tokens` (`action=create`) before enrolling. Same behaviour: [self-host quickstart §4](SELF_HOST_QUICKSTART.md#4-agent-token-warning-dj_agt_).
4. Reinstall without `--token` keeps the on-disk token. If an older install left a PAT, re-run install with a live `dj_agt_…` to repair. A failed token rotation restores the previous config and keeps the service Running.

---

## 5. Install the agent on the Windows PC

Full download, checksum, winget, flags, and uninstall steps: [Install the Windows agent](../README.md#install-the-windows-agent). Summary:

1. On the PC, obtain the agent binary — either `winget install --id Barzoj.DadJoke` (portable command only) or download and verify `dad-joke-windows-amd64.exe` from the [latest GitHub Release](https://github.com/barzoj/dad-joke/releases/latest).
2. Open an **elevated** (Administrator) PowerShell. winget does **not** enroll; you still run `install` here.
3. Enroll with your **agent** token and the hosted service URL (same origin as the site, without `/mcp`):

```powershell
dad-joke install --token dj_agt_<64 hex> --backend-url https://dj.barzoj.co --heartbeat-interval 60 --sample-interval 60
# Or, for a manual download in the current directory:
# .\dad-joke-windows-amd64.exe install --token dj_agt_<64 hex> --backend-url https://dj.barzoj.co --heartbeat-interval 60 --sample-interval 60
```

4. Confirm the Windows service:

```powershell
Get-Service DadJoke
# Status should be Running
```

The person using the PC day to day should stay on a **Standard User** account. Agent install needs Admin; their normal login should not.

---

## 6. Verify

Ask your assistant to list machines, or call MCP **`list_machines`**.

Within a few minutes of a successful heartbeat (status `online` when last seen within about three minutes), the PC should appear in the `machines` list.

If the list stays empty: confirm `Get-Service DadJoke` is Running, the `--backend-url` is the HTTPS hosted origin, and install completed with a live `dj_agt_…` (a PAT or revoked agent token fails at install/enroll; offline/network enroll failures also abort — see above). If you upgraded without `--token` and still see offline, re-install with a fresh `dj_agt_…`.

---

## Advanced: bearer token

Some clients (or older builds) only accept a fixed HTTP header instead of OAuth:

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

Create, list, and revoke personal access tokens on the parent page **`/account/tokens`** (sign in at `/account/login` if needed). The raw `dj_pat_…` value is shown once at creation; later views show only the non-secret prefix. There is no MCP tool that mints a PAT. Prefer OAuth in step 3 whenever the client offers it. Advanced operators can still call `POST /v1/api-keys` with a session (see [self-host quickstart — Issue a PAT](SELF_HOST_QUICKSTART.md#3-issue-a-pat)).

---

## Related

| Doc | When |
| --- | --- |
| [Self-host quickstart](SELF_HOST_QUICKSTART.md) | You run Docker Compose / prod Caddy yourself |
| [README — Connect an MCP client](../README.md#connect-an-mcp-client) | Registry install, OAuth, Advanced PAT, tool list |
| [README — Install the Windows agent](../README.md#install-the-windows-agent) | Download, verify, flags, uninstall |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Design invariants |
| [`server.json`](../server.json) | Official MCP Registry metadata for `io.github.barzoj/dad-joke` |

Automated coverage of this hosted server-side path (standalone `/oauth/signup` → OAuth connect → MCP `manage_agent_tokens` → `list_machines`, parent `/account/tokens` PAT journey, registry client-config auth (401/`WWW-Authenticate`, PAT, bad PAT), plus related OAuth/reset/self-host cases): `go test -tags=e2e ./e2e/linux/...` and `./scripts/smoke-e2e.sh`.
