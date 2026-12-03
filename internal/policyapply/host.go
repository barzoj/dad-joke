package policyapply

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/gpreg"
)

// Host is the OS seam: files, ACLs, live registry, policy refresh,
// AppLocker / AppIDSvc, and SAM logon hours / WTS session logoff.
// Unit tests inject fakes so they run on Linux.
type Host interface {
	ReadFile(path string) ([]byte, error)
	WriteFile(path string, data []byte) error
	MkdirAll(path string) error
	ApplyACL(path string) error
	HiveLoaded(sid string) bool
	ApplyLive(scope LiveScope, sid string, desired []gpreg.Entry, previous []gpreg.Owned) error
	// ReadLive returns the live registry value at key\value under HKLM or HKU\<SID>.
	// present is false when the value (or key) does not exist; err is non-nil only on
	// unexpected failures (permissions, bad hive, …).
	ReadLive(scope LiveScope, sid, key, value string) (typ uint32, data []byte, present bool, err error)
	RefreshMachine(ctx context.Context) error
	RefreshUser(ctx context.Context, sid string) error
	EnsureAppIDRunning(ctx context.Context) error
	GetAppLockerPolicyXML(ctx context.Context) (string, error)
	SetAppLockerPolicyXML(ctx context.Context, xml string) error
	FlushAppLockerCache(ctx context.Context) error
	// AppLockerPolicyAppliedSince reports whether AppLocker enforcement is
	// confirmed after since: EXE/DLL channel event 8001 strictly after since
	// AND %windir%\System32\AppLocker\Exe.AppLocker mtime strictly after since.
	// 8001 alone is not enough (issue #70: converter can log 8001 without
	// rewriting the cache). Used by scheduled app-block before terminate.
	AppLockerPolicyAppliedSince(ctx context.Context, since time.Time) (bool, error)
	// GetLogonHours returns the raw SAM/NetUser logon_hours bitfield (GMT wire
	// layout). SetLogonHours takes a product local-wall-clock mask and writes GMT.
	GetLogonHours(sid string) ([]byte, error)
	SetLogonHours(sid string, hours []byte) error
	EnumerateSessions(ctx context.Context) ([]HostSession, error)
	LogoffSession(ctx context.Context, sessionID uint32) error
	CurrentProcessSID() (string, error)
	// EnumerateProcesses lists processes with session/owner/path metadata.
	EnumerateProcesses(ctx context.Context) ([]HostProcess, error)
	// TerminateProcess terminates pid; must refuse protected / self.
	TerminateProcess(ctx context.Context, pid uint32) error
	// FileSHA256 returns the AppLocker FileHash SHA256 Data for path
	// (optional 0x prefix), matching Get-AppLockerFileInformation.
	FileSHA256(path string) (string, error)
	// FilePublisher returns the Authenticode publisher subject, or "".
	FilePublisher(path string) (string, error)
	// FileIdent returns size + mtime for identity-cache keys (cheap Stat).
	FileIdent(path string) (FileIdent, error)
	// NotifySession shows a toast/balloon in the target interactive session
	// via WTSQueryUserToken + CreateProcessAsUser (never LogonUser).
	NotifySession(ctx context.Context, sessionID uint32, title, body string) error
}

// FileIdent is a cheap on-disk identity for caching AppLocker hash/publisher.
type FileIdent struct {
	Size    int64
	ModTime time.Time
}

// HostSession is one interactive WTS session (Session 0 omitted by EnumerateSessions).
type HostSession struct {
	ID      uint32
	UserSID string
	State   string // active | locked | disconnected
}

// HostProcess is one process snapshot for scheduled-block matching.
type HostProcess struct {
	PID       uint32
	SessionID uint32
	OwnerSID  string
	Path      string
	Protected bool // critical / protected process — never terminate
}

// LiveScope selects HKLM vs HKU\<SID>.
type LiveScope int

const (
	LiveMachine LiveScope = iota
	LiveUser
)

type gpregIdent struct{ key, value string }

func liveID(e gpreg.Entry) gpregIdent {
	return gpregIdent{key: strings.ToLower(e.Key), value: strings.ToLower(e.Value)}
}

type osHost struct{}

func defaultHost() Host {
	return platformHost()
}

// DefaultHost returns the OS Host used by the service loop. E2E AppLocker
// restore/clear helpers call SetAppLockerPolicyXML / FlushAppLockerCache so
// they share the product convert-until-fresh path (issue #82).
func DefaultHost() Host {
	return defaultHost()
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
