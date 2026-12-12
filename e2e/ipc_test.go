//go:build e2e && windows

package e2e_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/ipc"
	"golang.org/x/sys/windows"
)

const (
	ipcStatusPath  = `C:\ProgramData\DadJoke\ipc-status.json`
	ipcControlPath = `C:\ProgramData\DadJoke\ipc-control.json`
)

type ipcStatus struct {
	Connected map[string]bool   `json:"connected"`
	PipeSDDL  map[string]string `json:"pipe_sddl"`
	Stats     ipc.Snapshot      `json:"stats"`
}

func ipcCmdDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(os.TempDir(), "dadjoke-ipc-cmd")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeForceProtocol(t *testing.T, n int) {
	t.Helper()
	path := filepath.Join(ipcCmdDir(t), "force_protocol")
	if n <= 0 {
		_ = os.Remove(path)
		return
	}
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", n)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func setHoldReconnect(t *testing.T, hold bool) {
	t.Helper()
	path := filepath.Join(ipcCmdDir(t), "hold_reconnect")
	if !hold {
		_ = os.Remove(path)
		return
	}
	if err := os.WriteFile(path, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestT22_VersionedIPC covers Issue #45 acceptance on a live Windows session.
func TestT22_VersionedIPC(t *testing.T) {
	bin := testBinary(t)
	cleanupInstall(t, bin)
	t.Cleanup(func() { cleanupInstall(t, bin) })
	t.Cleanup(func() {
		_ = os.RemoveAll(filepath.Join(os.TempDir(), "dadjoke-ipc-cmd"))
	})

	mock := startMockFactsAPI(t)
	token := agentToken("e2e-ipc-token-" + randomSuffix(8))

	pinNoSelfUpdate(t)
	out, err := runAdmin(t, bin,
		"install",
		"--token", token,
		"--backend-url", mock.URL(),
		"--heartbeat-interval", "2",
		"--sample-interval", "15",
	)
	if err != nil {
		t.Fatalf("install: %v\n%s", err, out)
	}
	waitServiceState(t, "Running", 60*time.Second)
	requireInteractiveSession(t)

	pid := waitSessionAgent(t, 45*time.Second)
	status := waitIPCConnected(t, 45*time.Second)
	if status.Stats.HandshakeOK < 1 {
		t.Fatalf("handshake_ok=%d", status.Stats.HandshakeOK)
	}

	sessionID := firstConnectedSession(t, status)
	pipeName := ipc.PipeName(sessionID)
	assertPipeACLFromStatus(t, sessionID, pid)

	// Spoof: hold agent reconnect, drop, open as wrong PID — must be refused.
	refusedBefore := readIPCStatus(t).Stats.RefusedClient
	setHoldReconnect(t, true)
	t.Cleanup(func() { setHoldReconnect(t, false) })
	writeIPCControl(t, map[string]any{"action": "drop"})
	waitIPCStat(t, func(s ipcStatus) bool {
		return !anyConnected(s)
	}, 15*time.Second, "disconnected before spoof")
	spoofHello(t, pipeName, sessionID, uint32(pid+100000))
	waitIPCStat(t, func(s ipcStatus) bool {
		return s.Stats.RefusedClient > refusedBefore
	}, 15*time.Second, "refused_client")
	setHoldReconnect(t, false)
	waitIPCConnected(t, 45*time.Second)

	// Drop/reconnect: PID unchanged.
	pidBefore := waitSessionAgent(t, 15*time.Second)
	writeIPCControl(t, map[string]any{"action": "drop"})
	waitIPCStat(t, func(s ipcStatus) bool {
		return !anyConnected(s)
	}, 15*time.Second, "disconnected after drop")
	waitIPCConnected(t, 30*time.Second)
	pidAfter := waitSessionAgent(t, 15*time.Second)
	if pidAfter != pidBefore {
		t.Fatalf("drop restarted process: %d → %d", pidBefore, pidAfter)
	}

	// Oversize from session agent (e2ediag AfterHello hook via TEMP marker).
	overBefore := readIPCStatus(t).Stats.Oversize
	overMarker := filepath.Join(ipcCmdDir(t), "oversize")
	if err := os.WriteFile(overMarker, []byte("1"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeIPCControl(t, map[string]any{"action": "drop"})
	waitIPCStat(t, func(s ipcStatus) bool {
		return !anyConnected(s)
	}, 15*time.Second, "disconnected before oversize")
	waitIPCStat(t, func(s ipcStatus) bool {
		return s.Stats.Oversize > overBefore
	}, 30*time.Second, "oversize counter")
	waitServiceState(t, "Running", 30*time.Second)
	_ = os.Remove(overMarker)
	// Legitimate reconnect after oversize must succeed (marker already consumed).
	waitIPCConnected(t, 45*time.Second)
	pidAfter = waitSessionAgent(t, 15*time.Second)

	// Version mismatch: TEMP force_protocol marker (user-writable).
	mismatchBefore := readIPCStatus(t).Stats.VersionMismatch
	hsBefore := readIPCStatus(t).Stats.HandshakeOK
	writeForceProtocol(t, 99)
	mustPowershell(t, fmt.Sprintf(`Stop-Process -Id %d -Force`, pidAfter))
	newPID := waitSessionAgentNot(t, pidAfter, 45*time.Second)
	waitIPCStat(t, func(s ipcStatus) bool {
		return !anyConnected(s)
	}, 15*time.Second, "disconnected after mismatch kill")
	waitIPCStat(t, func(s ipcStatus) bool {
		return s.Stats.VersionMismatch > mismatchBefore
	}, 30*time.Second, "version_mismatch counter")
	// Hold !connected for a window; handshake must not succeed for this agent.
	holdUntil := time.Now().Add(5 * time.Second)
	for time.Now().Before(holdUntil) {
		st := readIPCStatus(t)
		if anyConnected(st) {
			t.Fatalf("connected during version mismatch; status=%+v", st)
		}
		if st.Stats.HandshakeOK > hsBefore {
			t.Fatalf("handshake_ok advanced during mismatch: %d → %d", hsBefore, st.Stats.HandshakeOK)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if countSessionAgents(t) != 1 {
		t.Fatalf("respawn storm: agents=%d", countSessionAgents(t))
	}
	cur := sessionAgentPIDs(t)
	if len(cur) != 1 || cur[0] != newPID {
		t.Fatalf("PID churn during mismatch: %v want [%d]", cur, newPID)
	}
	waitServiceState(t, "Running", 10*time.Second)

	// Clear force_protocol; kill → good handshake again.
	writeForceProtocol(t, 0)
	mustPowershell(t, fmt.Sprintf(`Stop-Process -Id %d -Force`, newPID))
	_ = waitSessionAgentNot(t, newPID, 45*time.Second)
	waitIPCConnected(t, 45*time.Second)

	// ACL: different standard user cannot open the pipe (listen window with hold).
	user, pass := createStandardUser(t, "djipc")
	setHoldReconnect(t, true)
	writeIPCControl(t, map[string]any{"action": "drop"})
	waitIPCStat(t, func(s ipcStatus) bool {
		return !anyConnected(s)
	}, 15*time.Second, "disconnected before other-user ACL")
	err = waitOtherUserPipeDenied(t, user, pass, pipeName, 20*time.Second)
	setHoldReconnect(t, false)
	if err != nil {
		t.Fatal(err)
	}
	waitIPCConnected(t, 45*time.Second)

	// No secrets on session agent.
	cmdLine := sessionAgentCommandLine(t, waitSessionAgent(t, 10*time.Second))
	if strings.Contains(strings.ToLower(cmdLine), "--token") || strings.Contains(cmdLine, token) {
		t.Fatalf("token on cmdline: %s", cmdLine)
	}
}

func waitIPCConnected(t *testing.T, timeout time.Duration) ipcStatus {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := readIPCStatus(t)
		if anyConnected(st) && st.Stats.HandshakeOK > 0 {
			return st
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for IPC connected; status=%+v", st)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func waitIPCStat(t *testing.T, ok func(ipcStatus) bool, timeout time.Duration, label string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		st := readIPCStatus(t)
		if ok(st) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; status=%+v", label, st)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func readIPCStatus(t *testing.T) ipcStatus {
	t.Helper()
	raw, err := os.ReadFile(ipcStatusPath)
	if err != nil {
		return ipcStatus{Connected: map[string]bool{}, PipeSDDL: map[string]string{}}
	}
	var st ipcStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return ipcStatus{Connected: map[string]bool{}, PipeSDDL: map[string]string{}}
	}
	if st.Connected == nil {
		st.Connected = map[string]bool{}
	}
	if st.PipeSDDL == nil {
		st.PipeSDDL = map[string]string{}
	}
	return st
}

func anyConnected(st ipcStatus) bool {
	for _, v := range st.Connected {
		if v {
			return true
		}
	}
	return false
}

func firstConnectedSession(t *testing.T, st ipcStatus) uint32 {
	t.Helper()
	for k, v := range st.Connected {
		if !v {
			continue
		}
		var id uint32
		if _, err := fmt.Sscanf(k, "%d", &id); err == nil && id > 0 {
			return id
		}
	}
	t.Fatal("no connected session id")
	return 0
}

func writeIPCControl(t *testing.T, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ipcControlPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func spoofHello(t *testing.T, pipeName string, sessionID, fakePID uint32) {
	t.Helper()
	path, err := windows.UTF16PtrFromString(pipeName)
	if err != nil {
		t.Fatal(err)
	}
	msg := ipc.NewHello(ipc.ProtocolVersion, "spoof", sessionID, fakePID)
	payload, err := ipc.EncodeMessage(msg)
	if err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(15 * time.Second)
	for {
		h, err := windows.CreateFile(
			path,
			windows.GENERIC_READ|windows.GENERIC_WRITE,
			0,
			nil,
			windows.OPEN_EXISTING,
			windows.FILE_ATTRIBUTE_NORMAL,
			0,
		)
		if err != nil {
			// Listen window not ready yet, or server already refused/closed a prior attempt.
			if isExpectedRefusalPipeErr(err) || isPipeBusyErr(err) {
				if time.Now().After(deadline) {
					t.Fatalf("spoof CreateFile(%s) after retries: %v", pipeName, err)
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			t.Fatalf("spoof CreateFile(%s): %v", pipeName, err)
		}
		f := os.NewFile(uintptr(h), pipeName)
		writeErr := ipc.WriteFrame(f, payload)
		_ = f.Close()
		if writeErr == nil {
			time.Sleep(200 * time.Millisecond)
			return
		}
		// Server verifies OS PID at Accept and closes before reading hello; a
		// write/close race is an expected refusal. RefusedClient is the proof.
		if isExpectedRefusalPipeErr(writeErr) {
			return
		}
		t.Fatalf("spoof WriteFrame: %v", writeErr)
	}
}

func isExpectedRefusalPipeErr(err error) bool {
	if err == nil {
		return false
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		// windows.Errno is an alias of syscall.Errno on Windows.
		if errno, ok := e.(syscall.Errno); ok {
			switch windows.Errno(errno) {
			case windows.ERROR_NO_DATA, windows.ERROR_BROKEN_PIPE, windows.ERROR_PIPE_NOT_CONNECTED:
				return true
			}
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "pipe is being closed") ||
		strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "pipe not connected") ||
		strings.Contains(low, "no data is available")
}

func isPipeBusyErr(err error) bool {
	if err == nil {
		return false
	}
	for e := err; e != nil; e = errors.Unwrap(e) {
		if errno, ok := e.(syscall.Errno); ok {
			switch windows.Errno(errno) {
			case windows.ERROR_PIPE_BUSY, windows.ERROR_FILE_NOT_FOUND:
				return true
			}
		}
	}
	low := strings.ToLower(err.Error())
	return strings.Contains(low, "all pipe instances are busy") ||
		strings.Contains(low, "the system cannot find the file")
}

// waitOtherUserPipeDenied retries until the listen instance exists and open is
// ACCESS_DENIED (not PIPE_BUSY from a still-connected instance).
func waitOtherUserPipeDenied(t *testing.T, user, pass, pipeName string, timeout time.Duration) error {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last error
	for {
		last = attemptOpenPipeAs(user, pass, pipeName)
		if last == nil {
			return fmt.Errorf("other user opened pipe")
		}
		if isAccessDeniedErr(last) {
			return nil
		}
		if !isPipeBusyErr(last) && !isExpectedRefusalPipeErr(last) {
			return fmt.Errorf("other user pipe open: %v (want access denied)", last)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("other user pipe open after retries: %v (want access denied)", last)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func assertPipeACLFromStatus(t *testing.T, sessionID uint32, sessionAgentPID int) {
	t.Helper()
	key := fmt.Sprintf("%d", sessionID)
	var sddl string
	deadline := time.Now().Add(15 * time.Second)
	for {
		st := readIPCStatus(t)
		if v := st.PipeSDDL[key]; v != "" {
			sddl = v
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pipe_sddl missing for session %s; status=%+v", key, st)
		}
		time.Sleep(200 * time.Millisecond)
	}

	owner, err := processOwnerSID(uint32(sessionAgentPID))
	if err != nil {
		t.Fatalf("session agent SID: %v", err)
	}
	if owner == "" {
		t.Fatal("empty session agent SID")
	}
	// Compare binary SIDs (LA alias ≡ S-1-5-21-…-500); do not string-match SDDL.
	if err := verifySessionPipeSDDL(sddl, owner); err != nil {
		t.Fatalf("pipe ACL: %v", err)
	}
}

func processOwnerSID(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION, false, pid)
	if err != nil {
		h, err = windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if err != nil {
			return "", err
		}
	}
	defer windows.CloseHandle(h)
	var token windows.Token
	if err := windows.OpenProcessToken(h, windows.TOKEN_QUERY, &token); err != nil {
		return "", err
	}
	defer token.Close()
	tu, err := token.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

func attemptOpenPipeAs(user, pass, pipeName string) error {
	return withUserToken(user, pass, func() error {
		_, err := ipc.OpenPipeFile(pipeName)
		return err
	})
}
