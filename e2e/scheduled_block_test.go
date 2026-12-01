//go:build e2e && windows

package e2e_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/schedule"
)

// Hosted scheduled-block cases: termination targets only the assigned user's
// matching processes and emits one policy.result fact per terminate.
func TestScheduledBlock_TerminateOnlyTargetUser(t *testing.T) {
	backupLocalGPO(t)
	backupAppLocker(t)

	user, pass := createStandardUser(t, "djsb_")
	sid := userSID(t, user)
	other, otherPass := createStandardUser(t, "djsbo_")
	_ = userSID(t, other)

	probe, denyXML := prepareProbeExe(t, alDenyGUID, sid)
	hash := extractAppLockerHashData(t, denyXML)

	// Start probes for both users before the window applies.
	// Long-lived ping so natural exit cannot race apply+terminate (~minutes).
	pidTarget, err := startAsUserAsync(t, user, pass, probe, []string{"-n", "600", "127.0.0.1"})
	if err != nil {
		t.Fatalf("start target probe: %v", err)
	}
	pidOther, err := startAsUserAsync(t, other, otherPass, probe, []string{"-n", "600", "127.0.0.1"})
	if err != nil {
		t.Fatalf("start other probe: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	if !processAlive(t, pidTarget) || !processAlive(t, pidOther) {
		t.Fatal("probes must be alive before scheduled apply")
	}

	now := time.Now()
	start := schedule.FormatHHMM(now.Hour()*60 + now.Minute())
	endMin := now.Hour()*60 + now.Minute() + 30
	if endMin >= 24*60 {
		endMin = 24*60 - 1
	}
	end := schedule.FormatHHMM(endMin)
	day := schedule.DayToken(now.Weekday())

	doc := e2eEmptyDoc()
	doc["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid": sid,
				"rules": []any{
					map[string]any{
						"sha256":           hash,
						"path":             probe,
						"source_file_name": filepath.Base(probe),
					},
				},
				"blocked": []any{
					map[string]any{"days": []any{day}, "start": start, "end": end},
				},
				"warn_minutes": 0,
			},
		},
	}
	mock := startMockPolicyAPI(t)
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	mock.waitApplied(t, 1, 180*time.Second)

	// Apply runs scheduledEdges immediately; enforce tick retries within ~1m.
	deadline := time.Now().Add(150 * time.Second)
	for processAlive(t, pidTarget) {
		if time.Now().After(deadline) {
			t.Fatal("target probe still alive after scheduled block apply")
		}
		time.Sleep(500 * time.Millisecond)
	}
	if !processAlive(t, pidOther) {
		t.Fatal("other user's probe must not be terminated")
	}

	deadline = time.Now().Add(60 * time.Second)
	for {
		if mock.hasScheduledTerminateFact() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected scheduled_block terminate policy.result fact; facts=%v", mock.factsSnapshot())
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (m *mockPolicyAPI) factsSnapshot() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.facts...)
}

func (m *mockPolicyAPI) hasScheduledTerminateFact() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, f := range m.facts {
		if strings.Contains(f, "scheduled_block terminate") && strings.Contains(f, `"kind":"policy.result"`) {
			return true
		}
	}
	return false
}

func TestScheduledBlock_EmptyRulesRefusedByCatalogShape(t *testing.T) {
	// Document-level validate: empty rules array is rejected before apply advances.
	backupLocalGPO(t)
	mock := startMockPolicyAPI(t)
	doc := e2eEmptyDoc()
	doc["extras"] = map[string]any{
		"scheduled_app_blocks": []any{
			map[string]any{
				"sid":   "S-1-5-21-1-2-3-1001",
				"rules": []any{},
				"blocked": []any{
					map[string]any{"days": []any{"mo"}, "start": "20:00", "end": "08:00"},
				},
			},
		},
	}
	mock.SetDocument(1, doc)
	installPolicyAgent(t, mock)
	deadline := time.Now().Add(90 * time.Second)
	for {
		if mock.hasFactError() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("expected policy.result ok=false for empty scheduled rules")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
