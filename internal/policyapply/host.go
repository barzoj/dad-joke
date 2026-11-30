package policyapply

import (
	"context"
	"os"

	"github.com/barzoj/dad-joke/internal/gpreg"
)

// Host is the OS seam: files, ACLs, live registry, policy refresh, and
// AppLocker / AppIDSvc. Unit tests inject fakes so they run on Linux.
type Host interface {
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte) error
	MkdirAll(path string) error
	ApplyACL(path string) error
	HiveLoaded(sid string) bool
	ApplyLive(scope LiveScope, sid string, desired []gpreg.Entry, previous []gpreg.Owned) error
	RefreshMachine(ctx context.Context) error
	RefreshUser(ctx context.Context, sid string) error
	EnsureAppIDRunning(ctx context.Context) error
	GetAppLockerPolicyXML(ctx context.Context) (string, error)
	SetAppLockerPolicyXML(ctx context.Context, xml string) error
	FlushAppLockerCache(ctx context.Context) error
}

// LiveScope selects HKLM vs HKU\<SID>.
type LiveScope int

const (
	LiveMachine LiveScope = iota
	LiveUser
)

type osHost struct{}

func defaultHost() Host {
	return platformHost()
}

func writeFileAtomic(path string, data []byte) error {
	dir := dirOf(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pol-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			if i == 0 {
				return path[:1]
			}
			return path[:i]
		}
	}
	return "."
}
