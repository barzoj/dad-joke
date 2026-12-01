//go:build e2ediag && windows

package sessionagent

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/winsess"
	"golang.org/x/sys/windows"
)

// e2eLaunchAsSession starts exe in an interactive session via the same
// WTSQueryUserToken + CreateProcessAsUser path as scheduled warn toasts.
// e2ediag builds only — used by Win11 Pro scheduled-block E2E (elevated remote
// shells lack SeTcbPrivilege for WTSQueryUserToken).
func e2eLaunchAsSession(sessionID uint32, exe string, args []string, waitMS int) e2eLaunchResult {
	out := e2eLaunchResult{SessionID: sessionID}
	if sessionID == 0 {
		out.Err = "refuse launch into session 0"
		return out
	}
	exe = strings.TrimSpace(exe)
	if exe == "" {
		out.Err = "exe required"
		return out
	}
	cmdline := make([]string, 0, 1+len(args))
	cmdline = append(cmdline, exe)
	cmdline = append(cmdline, args...)

	tok, err := winsess.QueryUserToken(sessionID)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	defer windows.Token(tok).Close()

	child, err := winsess.CreateProcessAsUser(tok, exe, cmdline, sessionID)
	if err != nil {
		out.Err = err.Error()
		return out
	}
	out.OK = true
	out.PID = child.PID()
	if waitMS <= 0 {
		_ = child.Close()
		return out
	}
	defer child.Close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(waitMS)*time.Millisecond)
	defer cancel()
	if err := child.Wait(ctx); err != nil {
		out.OK = false
		out.Err = err.Error()
		_ = child.Terminate()
		return out
	}
	code, err := child.ExitCode()
	if err != nil {
		out.OK = false
		out.Err = err.Error()
		return out
	}
	ec := int(code)
	out.ExitCode = &ec
	if code != 0 {
		out.OK = false
		out.Err = fmt.Sprintf("exit=%d", code)
	}
	return out
}
