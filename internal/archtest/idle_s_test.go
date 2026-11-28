package archtest_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// idle_s must only appear in sampling, validation, and serialisation paths —
// never in usage aggregation / "active" interpretation (T-23).
var idleSAllowedSubstrings = []string{
	"internal/sessionagent/fg/",
	"internal/sensor/fg/",
	"internal/server/contract_validate",
	"internal/server/facts",
	"internal/server/list_facts",
	"internal/apigen/",
	"internal/mcp/",
	"internal/store/",
	"internal/archtest/idle_s_test.go",
	"internal/ipc/doc.go",
	"api/common/facts.tsp",
	"gen/go/agentapi/",
	"docs/",
	"e2e/",
	"README.md",
}

func TestIdleSNotInterpreted(t *testing.T) {
	t.Parallel()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))

	var hits []string
	err := filepath.Walk(repoRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			base := info.Name()
			if base == ".git" || base == "node_modules" || base == "gen" {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		switch filepath.Ext(rel) {
		case ".go", ".tsp", ".md":
		default:
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		body := string(raw)
		if !strings.Contains(body, "idle_s") && !strings.Contains(body, "IdleS") {
			return nil
		}
		for _, allow := range idleSAllowedSubstrings {
			if strings.Contains(rel, allow) {
				return nil
			}
		}
		// usage aggregates fg_seconds from exe+dur_s only; idle_s must not appear.
		hits = append(hits, rel)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) > 0 {
		t.Fatalf("idle_s referenced outside allowed paths: %v", hits)
	}
}
