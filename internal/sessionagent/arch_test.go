package sessionagent_test

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/tools/go/packages"
)

// TestSessionAgentDoesNotApplyPolicy: apply stays in the LocalSystem service.
func TestSessionAgentDoesNotApplyPolicy(t *testing.T) {
	t.Parallel()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	cfg := &packages.Config{
		Mode:  packages.NeedName | packages.NeedImports,
		Dir:   repoRoot,
		Tests: true,
	}
	pkgs, err := packages.Load(cfg, "./internal/sessionagent", "./internal/sessionagent/...")
	if err != nil {
		t.Fatalf("packages.Load: %v", err)
	}
	if packages.PrintErrors(pkgs) > 0 {
		t.Fatal("packages.Load reported errors")
	}
	forbidden := "github.com/barzoj/dad-joke/internal/policyapply"
	for _, pkg := range pkgs {
		for imp := range pkg.Imports {
			if imp == forbidden || strings.HasPrefix(imp, forbidden+"/") {
				t.Errorf("session agent package %s imports %s (must not apply policy)", pkg.PkgPath, imp)
			}
		}
	}
}
