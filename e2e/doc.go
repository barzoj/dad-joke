// Package e2e_test holds Windows acceptance tests for dad-joke.
//
// Enable with: go test -tags=e2e ./e2e/...
// Requires DAD_JOKE_BIN (and optionally DAD_JOKE_DIST / expectation env vars).
//
// Issue #2: TC-01 / TC-02 (//go:build e2e && windows).
// Issue #3: TC-03 / TC-04 / TC-05 update checker E2E (local GitHub Releases mock).
// Issue #10: TC-10 heartbeat to local AgentAPI + non-HTTPS external URL rejection.
// Issue #14: TC-14 job claim/execute/result, timeout kill, truncation, isolation, audit ACL.
// Issue #16: TC-16 Restart-Service config+token persistence; Linux suite in e2e/linux.
// Issue #43 / T-20: TC-20 facts sampler/uploader (sample-interval, queue ACL,
// restart/Stop-Process stream continuity, offline deliver, lost-ack duplicate).
// E2E seeds durable queue batch files while the service is stopped and waits
// for those seqs specifically (Windows runners may have interactive sessions
// that also produce live samples).
// Issue #46 / T-23: TC-23 foreground sampler via IPC (test-owned window
// title cap, title change and close during sampling, minimise empty/no-stale,
// agent-kill gap, spoof refuse, raw idle_s). Hosted Windows CI plus Windows 11
// Pro (`go test -tags=e2e ./e2e -run TestT23_ForegroundSampler`).
// Issue #98: winget multi-file manifest generate + validate + install/uninstall
// (portable command smoke + invalid-token enroll negative) when DAD_JOKE_DIST set.
package e2e_test
