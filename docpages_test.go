package docpages_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/barzoj/dad-joke"
	"github.com/barzoj/dad-joke/internal/publicdocs"
)

func TestEmbeddedMatchesRepoFiles(t *testing.T) {
	t.Parallel()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	root := filepath.Dir(thisFile)
	for _, name := range publicdocs.StablePublicPages() {
		embedded, err := fs.ReadFile(docpages.FS, name)
		if err != nil {
			t.Fatalf("embed %s: %v", name, err)
		}
		onDisk, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatalf("disk %s: %v", name, err)
		}
		if string(embedded) != string(onDisk) {
			t.Fatalf("embedded %s differs from repository file", name)
		}
	}
}
