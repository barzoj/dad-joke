# AGENTS.md

Guidance for coding and review agents working in this repository. Canonical architecture: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Architectural invariants (summary)

1. **Privilege & runtime**
   - Target: Windows Home (compatible with Pro/Enterprise).
   - Child = Standard User.
   - Agent = **two processes, one binary**: Windows Service under `LocalSystem` (Session 0; network, secrets, queue, supervision) **and** a per-user session agent (`dad-joke.exe session`) in each interactive session (GUI access; no network, no secrets). The service launches/restarts/stops session agents; see `docs/ARCHITECTURE.md`.
   - Agent binaries and config: ACLs allow `SYSTEM` and `Administrators` only.

2. **Two-layer separation**
   - **Lower (Policy Enforcement Engine):** dumb, stateless desired-state reconciler. Applies native Windows primitives (`HKLM`, `HKU\<SID>`, Firewall, Logon Hours, AppLocker Exe/`SrpV2` on Pro/Server). Home-edition AppLocker emulation is out of scope.
   - **Upper (Control Plane / Product Logic):** owns schedules, quotas, interactive flows; pushes desired state via explicit contracts. Never applies OS policy primitives directly.

3. **API-first:** every boundary (control-plane ↔ agent, CLI, internal services, policy formats) has an explicit, versioned contract before implementation.

4. **Do not** put roadmaps, milestones, or temporary version-scope lists in `docs/ARCHITECTURE.md`. Future work lives in issues.

## Go / Windows service conventions

- Prefer small packages with clear ownership; keep Windows-specific code behind interfaces in dedicated packages.
- The agent process is a Windows Service under `LocalSystem`; treat privilege carefully—never weaken install/runtime ACLs.
- Desired-state reconciliation must be **idempotent**: re-applying the same desired state is a no-op when already correct.
- Fail closed on policy apply errors where safe; surface clear errors to the control plane rather than silently drifting.
- Avoid hidden global mutable state in the enforcement path.

## Engineering rules

| Rule | Expectation |
| --- | --- |
| **KISS** | Simplest direct mechanism; no speculative abstractions. |
| **Stateless-first** | Idempotent reconciliation over mutable state. |
| **SOLID** | Cohesive packages; Windows OS calls isolated behind interfaces. |
| **API-first** | Versioned contracts before code at every boundary. |
| **E2E-first** | The E2E harness is the acceptance bar and the most important thing. Every user-visible journey (HTTP API and HTML: OAuth, signup, login, reset, MCP auth) must be covered in the existing harnesses as much as possible in the same PR (`e2e/linux` live server + real Mongo, and/or `scripts/smoke-e2e.sh`); Windows `-tags=e2e` stays mandatory for agent/enforcement behaviour. Cover happy path, negative and edge cases, and where the user lands next (final Location, landing HTML, link hrefs, meta-refresh targets). Status-code or substring-only assertions are not enough for pages/redirects. If the harness cannot run a journey yet, extending it is in scope of the same ticket. Reviewers reject PRs that change a user journey without E2E coverage. |
| **Hardening separate** | Rate limiting and similar hardening are never bundled into feature/test tickets; open them only as separate tickets. |
| **Docs in the same PR** | Any PR that changes user-visible behaviour, install/upgrade steps, config keys, env vars, CLI flags, release artifacts, or an HTTP/MCP API **must** update [`README.md`](README.md) (and [`docs/`](docs/) when design changes) in the **same** PR. Reviewers must reject PRs that ship behaviour or contract changes without matching docs. |

## Code Review Checklist

Reviewers (human or agent) must verify **all** of the following before approving:

- [ ] **Architecture alignment** — Change respects two-layer separation; no product/stateful logic in the enforcement engine; no direct Windows policy application from the control plane.
- [ ] **API / contracts** — Cross-boundary changes update or respect versioned contracts; no ad-hoc coupling.
- [ ] **KISS / SOLID / stateless** — No unnecessary abstraction; OS calls stay behind interfaces; reconciliation remains idempotent where applicable.
- [ ] **Edge cases** — Empty/partial desired state, re-apply, concurrent apply, missing user SID/profile, Home vs Pro capability differences.
- [ ] **Error & rollback paths** — Failures are handled explicitly; partial apply does not leave an unsafe or unexplained state; errors propagate clearly.
- [ ] **Windows security / ACL correctness** — Binaries and config remain `SYSTEM` + `Administrators` only; no privilege escalation or ACL weakening; Standard User cannot tamper with agent assets.
- [ ] **E2E coverage** — The E2E harness is the acceptance bar. Unit tests are necessary but not sufficient. Every changed user-visible journey is covered in `e2e/linux` and/or `scripts/smoke-e2e.sh` (Windows `-tags=e2e` for agent/enforcement); assertions include where the user lands next (Location, landing HTML, hrefs, meta-refresh)—not status-code or substring alone; if the harness cannot run the journey yet, extending it is in scope of this PR; reject otherwise. CI is green.
- [ ] **README / docs currency** — If the PR changes user-visible behaviour, install/upgrade steps, config keys, env vars, CLI flags, release artifacts, or an HTTP/MCP API, `README.md` (and `docs/` when design changes) are updated in this PR; otherwise reject.
