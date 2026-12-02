//go:build !windows

package policyapply

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/barzoj/dad-joke/internal/acl"
	"github.com/barzoj/dad-joke/internal/gpreg"
)

func platformHost() Host { return osHost{} }

func (osHost) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) } // #nosec G304

func (osHost) WriteFile(path string, data []byte) error { return writeFileAtomic(path, data) }

func (osHost) MkdirAll(path string) error { return os.MkdirAll(path, 0o700) }

func (osHost) ApplyACL(path string) error { return acl.Apply(path) }

func (osHost) HiveLoaded(string) bool { return false }

func (osHost) ApplyLive(LiveScope, string, []gpreg.Entry, []gpreg.Owned) error {
	return fmt.Errorf("policyapply: live registry is not available on this OS")
}

func (osHost) ReadLive(LiveScope, string, string, string) (uint32, []byte, bool, error) {
	return 0, nil, false, fmt.Errorf("policyapply: live registry is not available on this OS")
}

func (osHost) RefreshMachine(context.Context) error {
	return fmt.Errorf("policyapply: machine policy refresh is not available on this OS")
}

func (osHost) RefreshUser(context.Context, string) error {
	return fmt.Errorf("policyapply: user policy refresh is not available on this OS")
}

func (osHost) EnsureAppIDRunning(context.Context) error {
	return fmt.Errorf("policyapply: AppIDSvc is not available on this OS")
}

func (osHost) GetAppLockerPolicyXML(context.Context) (string, error) {
	return "", fmt.Errorf("policyapply: AppLocker is not available on this OS")
}

func (osHost) SetAppLockerPolicyXML(context.Context, string) error {
	return fmt.Errorf("policyapply: AppLocker is not available on this OS")
}

func (osHost) FlushAppLockerCache(context.Context) error {
	return fmt.Errorf("policyapply: AppLocker flush is not available on this OS")
}

func (osHost) AppLockerPolicyAppliedSince(context.Context, time.Time) (bool, error) {
	return false, fmt.Errorf("policyapply: AppLocker events are not available on this OS")
}

func (osHost) GetLogonHours(string) ([]byte, error) {
	return nil, fmt.Errorf("policyapply: logon hours are not available on this OS")
}

func (osHost) SetLogonHours(string, []byte) error {
	return fmt.Errorf("policyapply: logon hours are not available on this OS")
}

func (osHost) EnumerateSessions(context.Context) ([]HostSession, error) {
	return nil, fmt.Errorf("policyapply: WTS sessions are not available on this OS")
}

func (osHost) LogoffSession(context.Context, uint32) error {
	return fmt.Errorf("policyapply: WTSLogoffSession is not available on this OS")
}

func (osHost) CurrentProcessSID() (string, error) {
	return "", fmt.Errorf("policyapply: process SID is not available on this OS")
}

func (osHost) EnumerateProcesses(context.Context) ([]HostProcess, error) {
	return nil, fmt.Errorf("policyapply: process enumeration is not available on this OS")
}

func (osHost) TerminateProcess(context.Context, uint32) error {
	return fmt.Errorf("policyapply: process terminate is not available on this OS")
}

func (osHost) FileSHA256(string) (string, error) {
	return "", fmt.Errorf("policyapply: file hash is not available on this OS")
}

func (osHost) FilePublisher(string) (string, error) {
	return "", fmt.Errorf("policyapply: file publisher is not available on this OS")
}

func (osHost) FileIdent(path string) (FileIdent, error) {
	st, err := os.Stat(path)
	if err != nil {
		return FileIdent{}, err
	}
	return FileIdent{Size: st.Size(), ModTime: st.ModTime()}, nil
}

func (osHost) NotifySession(context.Context, uint32, string, string) error {
	return fmt.Errorf("policyapply: session notify is not available on this OS")
}
