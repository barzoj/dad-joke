package server

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestArchitectureAccountNextAllowlist(t *testing.T) {
	t.Parallel()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	raw, err := os.ReadFile(filepath.Join(root, "docs", "ARCHITECTURE.md"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)

	if !strings.Contains(body, AccountTokensPath) {
		t.Fatalf("ARCHITECTURE.md must document %s", AccountTokensPath)
	}
	if !strings.Contains(body, AccountLoginPath) {
		t.Fatalf("ARCHITECTURE.md must document %s", AccountLoginPath)
	}
	// Current design: optional ?next= is exact-allowlist only (AccountTokensPath).
	if !strings.Contains(body, "exact path "+AccountTokensPath) &&
		!strings.Contains(body, "exact path `"+AccountTokensPath+"`") {
		t.Fatalf("ARCHITECTURE.md must state that only exact path %s is allowlisted for ?next=", AccountTokensPath)
	}
	if !strings.Contains(body, "successful login always redirects to `"+AccountTokensPath+"`") &&
		!strings.Contains(body, "successful login always redirects to "+AccountTokensPath) {
		t.Fatalf("ARCHITECTURE.md must state successful login always redirects to %s", AccountTokensPath)
	}

	stale := []string{
		"same-origin `/account/…` path",
		"same-origin `/account/...` path",
		"any same-origin `/account/",
	}
	for _, s := range stale {
		if strings.Contains(body, s) {
			t.Fatalf("ARCHITECTURE.md still has stale ?next= wording %q; only exact %s is allowlisted", s, AccountTokensPath)
		}
	}

	for _, rel := range []string{"FAQ.md", "SAFETY.md", "AGENTS.md", "docs/HOSTED_GETTING_STARTED.md", "docs/SELF_HOST_QUICKSTART.md"} {
		page := readSiblingDoc(t, root, rel)
		for _, s := range stale {
			if strings.Contains(page, s) {
				t.Fatalf("%s still has stale ?next= wording %q", rel, s)
			}
		}
	}
}

func readSiblingDoc(t *testing.T, root, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(raw)
}
