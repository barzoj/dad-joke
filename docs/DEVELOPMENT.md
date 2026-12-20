# Development

Contributor and CI-oriented notes. Install and operator docs: [`README.md`](../README.md). Self-host zero-to-MCP path: [`SELF_HOST_QUICKSTART.md`](SELF_HOST_QUICKSTART.md). Hosted parent walkthrough: [`HOSTED_GETTING_STARTED.md`](HOSTED_GETTING_STARTED.md). Architecture: [`ARCHITECTURE.md`](ARCHITECTURE.md). Agent/review guidance: [`AGENTS.md`](../AGENTS.md).

## Make targets

```bash
make generate   # TypeSpec → OpenAPI → oapi-codegen (gen/ is gitignored)
make test       # go test ./...
make vet
make build      # local dad-joke binary
make build-windows  # windows/amd64 exe + VERSIONINFO (go-winres from VERSION)
make build-server
make cover      # race + coverage floor (needs CGO; set DAD_JOKE_MONGODB_URI for DAL tests)
```

## DAL integration tests

`internal/server` and `internal/store/mongo` talk to Mongo when `DAD_JOKE_MONGODB_URI` is set; without it those tests skip. Each package waits until a ping succeeds (30s, then the package fails). It then uses one database for the process: indexes are created once, and each test deletes documents before it runs so unique keys and counts stay isolated. `createIndexes` and `dropDatabase` take a cross-process lock keyed by that URI, so `go test -p` does not build indexes for two packages on the same server at once. `TestIntegration_EnsureIndexesIdempotent` calls `EnsureIndexes` a second time on that shared database. The facts TTL test uses its own database so `collMod` does not change the shared TTL. Linux E2E (`e2e/linux`, `-tags=e2e`) still opens a database per test after the same ping, and holds the same lock around `EnsureIndexes`. `TestTC16_FailClosedMongoUnavailable` covers a refused connection. `TestTC16_FailClosedMongoHung` covers a listener that accepts TCP and never speaks; the server must exit inside its existing open budget and must not listen.

## Windows VERSIONINFO

Windows agent builds (`scripts/build.ps1`, `make build-windows`, CI/release) embed a PE `VERSIONINFO` resource via pinned `go tool go-winres` so Explorer / Task Manager show `FileDescription` (`Dad Joke Parental Control Agent`), `ProductName` (`Dad Joke`), `CompanyName` / `LegalCopyright` (`Barzoj B.V.`), `OriginalFilename` (`dad-joke.exe`), and `FileVersion` / `ProductVersion` from the same build version as `-ldflags` (dev default `0.0.1-dev`; release tags strip a leading `v`). Generated `*.syso` files are gitignored and produced at build time; plain `go build` / `go test` without the generator still work (including non-Windows targets).

## Policy spike

Native policy spike (T-24): `go test -tags=spike ./e2e/policy-spike/...` on Windows (CI workflow [`.github/workflows/policy-spike.yml`](../.github/workflows/policy-spike.yml)); findings in [`policy-spike-findings.md`](policy-spike-findings.md).

## Windows E2E

Windows E2E (`go test -tags=e2e ./e2e/...`) runs Administrative Templates apply, AppLocker Exe enforce, logon-hours SAM apply, scheduled app-block terminate (hosted), and policy drift restore against a mock AgentAPI on GitHub-hosted `windows-latest`. Hosted AppLocker cases require CreateProcess of the probe as the target user to fail to create after deny with AppLocker/group policy (Win32 1260 / `blocked by group policy`); 1314, scheduled-task registration failures, and `0xC0000142` (console init / no window station) are not a pass. Launch helpers use `CreateProcessWithLogonW` with `CREATE_NO_WINDOW` (not `CreateProcessAsUser` / `CREATE_NEW_CONSOLE`) so elevated Pro SSH without `SeAssignPrimaryTokenPrivilege` still creates the probe. Effective XML and `Test-AppLockerPolicy` are failure evidence only. Hosted logon-hours cases assert real `LogonUser` failure with Win32 **1328** (`ERROR_INVALID_LOGON_HOURS`) outside the window (not a mask read-back). Hosted drift cases assert the live registry value / effective AppLocker deny / SAM hours are restored and exactly one `policy.drift` is ingested (zero on no-op intervals). Hosted scheduled-block cases assert termination of only the target user's matching processes plus a `policy.result` terminate fact. Windows 11 Pro interactive cases (`TestPolicyApplyPro_*`, `TestAppLockerPro_*`, `TestLogonHoursPro_*`, `TestPolicyDriftPro_*`, `TestAssignmentPro_*`, `TestScheduledBlockPro_*`, `TestDailyQuotaPro_*`) are in the same package and `t.Skip` unless `DAD_JOKE_E2E_WIN11_PRO=1` (hosted CI must not set this; Pro is run by us after CI is green — SKIP when off, never vacuous PASS). AppLocker Pro restore/clear helpers use the product `SetAppLockerPolicyXML` convert-until-fresh path (stamp before Set, require `Exe.AppLocker` newer, bounded converter retry; never restart `AppIDSvc`; clear does not `FlushAppLockerCache`); `TestAppLockerPro_TeardownFlushRequired`'s restored control must allow launch within 10 s. Logon-hours / drift / assignment / scheduled-block Pro cases additionally require `DAD_JOKE_E2E_CONSOLE_USER` naming an already Active console standard user; when the Pro gate is on, a missing env var or no Active session fails the test (the product never AutoLogon / `LogonUser`-to-create-session / unlock / logoff / kill / restart AppIDSvc). `TestPolicyApplyPro_LoggedOffThenLogonMaterializesHKU` is the exception on the **harness** side only (`e2e` + `windows` build tag, never linked into `dad-joke.exe`): it arms temporary Winlogon AutoLogon (`AutoAdminLogon` / `DefaultUserName` / `DefaultPassword` / `ForceAutoLogon`) for a throwaway standard user, logs off **only** `SESSIONNAME=console` (refuses if `go test` is itself on the console — run over elevated SSH so the harness survives), waits for that user's HKU to show `DisableTaskMgr=1` (and `NoControlPanel=1`), asserts empty-document removal clears those live HKU values, then scrubs AutoLogon (`AutoAdminLogon=0`, `DefaultPassword` removed, verified) and logs the throwaway off so the console lands at the login screen. `t.Cleanup` always scrubs and verifies even when the logon wait times out. `TestPolicyApplyPro_TempAutoLogonScrubVerified` covers enable→scrub without taking the console. `TestScheduledBlockPro_*` targets that console user's SID and launches the probe into their non-zero WTS session through an `e2ediag`-only agent control path (`WTSQueryUserToken` + `CreateProcessAsUser`, same as the warn toast) — a plain elevated remote shell lacks `SeTcbPrivilege`, and session-0 CPWL throwaway launches are skipped by the product on purpose. After terminate it launches again immediately (no test-side wait for enforcement) and requires AppLocker deny (1260) plus an 8004 event newer than the window start. Assignment Pro builds documents with the real resolver from builtin profiles + `vars` (including `builtin:block_exe` AppLocker then open):

`go test` runs with the `e2e` directory as its working directory, so `DAD_JOKE_BIN` must be an absolute path to an `e2ediag`-built `dad-joke.exe` (same tags as CI Windows E2E).

Unattended logged-off → next-logon HKU materialization (elevated SSH; some user must already be Active on the console so the harness can log that console session off; afterward the console is at the login screen — re-log `consoleuser` before Pro cases that need `DAD_JOKE_E2E_CONSOLE_USER`):

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestPolicyApplyPro_LoggedOffThenLogonMaterializesHKU|TestPolicyApplyPro_TempAutoLogonScrubVerified|TestPolicyApplyPro_AutoLogonFailureOmitsPassword|TestPolicyApplyPro_AutoLogonPartialWriteScrubs|TestPolicyApplyPro_CreateUserFailureOmitsPassword'
```

Fresh-logon AppLocker packaged-shell (same console-poison contract as LoggedOff: AutoLogon throwaway, log off Active console, leave login screen — run separately, then re-log `consoleuser`):

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestAppLockerFreshLogonPro_PackagedShellUnderEnforce'
```

Full Pro suite (Active `consoleuser` on the console for cases that need it; run the LoggedOff and FreshLogon commands above separately, or re-log `consoleuser` after either before continuing — neither matches `TestAppLockerPro_`, so `-run 'TestAppLockerPro_'` keeps an active console for `PackagedShellBaselineUnderEnforce` and other NEED_CONSOLE cases):

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_E2E_CONSOLE_USER='consoleuser'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestPolicyApplyPro_|TestAppLockerPro_|TestLogonHoursPro_|TestPolicyDriftPro_|TestAssignmentPro_|TestScheduledBlockPro_|TestDailyQuotaPro_'
```

Daily-quota Pro only (includes nested path-wildcard terminate + same-day re-apply):

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_E2E_CONSOLE_USER='consoleuser'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 45m ./e2e -run 'TestDailyQuotaPro_'
```

Scheduled-block Pro only:

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_E2E_CONSOLE_USER='consoleuser'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestScheduledBlockPro_'
```

T-23 foreground sampler (`TestT23_ForegroundSampler`) runs on hosted Windows CI (not skipped). It uses a test-owned window (`e2e/fgwin`, not Notepad) so the harness can set titles on Windows 11, and asserts AppLocker FileHash `sha256` is non-empty for that existing path (empty `sha256` fails — #145). Re-run on Windows 11 Pro:

```powershell
$env:DAD_JOKE_E2E_WIN11_PRO='1'
$env:DAD_JOKE_BIN='C:\path\to\dad-joke.exe'
go test -v -count=1 -tags=e2e -timeout 30m ./e2e -run 'TestT23_ForegroundSampler'
```

## Docs & contribution gates

Any change that affects user-visible behaviour, install/upgrade steps, config keys, env vars, CLI flags, release artifacts, or an HTTP/MCP API **must** update [`README.md`](../README.md) (and `docs/` when design changes) in the same PR.

Stable public pages for directory forms: [`PRIVACY.md`](../PRIVACY.md), [`SAFETY.md`](../SAFETY.md), [`FAQ.md`](../FAQ.md), [`PRICING.md`](../PRICING.md). The control-plane server embeds those files (`docpages`) and serves HTML at `/`, `/privacy`, `/safety`, `/faq`, `/pricing` (`internal/publicsite`). Retention / MCP-tool / env-flag claims are also gated by `go test ./internal/publicdocs/...`.

```bash
./scripts/docs-check.sh
./scripts/docs-check_test.sh
./scripts/no-leak-check.sh
./scripts/release-promote_test.sh
./scripts/mcp-server-json-version_test.sh
MCP_REGISTRY_SKIP_PUBLISHER=1 ./scripts/mcp-registry-validate.sh
go test ./internal/publicdocs/...
go test ./internal/wingetmanifest/...
```

Winget manifests for `Barzoj.DadJoke` are generated (not hand-edited) via `go run ./cmd/winget-manifest -tag v0.0.x -sha256 <hex> -out-dir dist/winget` (also invoked from `scripts/package-release.ps1`). Windows E2E covers `winget validate` / install / uninstall when `DAD_JOKE_DIST` is set.

Coverage reporting: a free [shields.io endpoint](https://shields.io/badges/endpoint-badge) reads `coverage.json` from the orphan `badges` branch (updated on each push to `main` by the Coverage job; no third-party coverage SaaS or secrets).

Dependency updates: install the free [Renovate GitHub App](https://github.com/apps/renovate) on this repository so `renovate.json` can open weekly grouped patch/minor PRs (and immediate security updates). PRs are also gated by GitHub Dependency Review (`fail-on-severity: high` plus a deny-list for licenses incompatible with AGPL-3.0).
