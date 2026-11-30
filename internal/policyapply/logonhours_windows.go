//go:build windows

package policyapply

import (
	"context"
	"fmt"
	"unsafe"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/winsess"
	"golang.org/x/sys/windows"
)

var (
	modNetapi32        = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserGetInfo = modNetapi32.NewProc("NetUserGetInfo")
	procNetUserSetInfo = modNetapi32.NewProc("NetUserSetInfo")
	procNetApiBufferFree = modNetapi32.NewProc("NetApiBufferFree")

	modWtsapi32          = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSLogoffSession = modWtsapi32.NewProc("WTSLogoffSession")
)

const (
	userInfoLogonHoursLevel = 1020
	unitsPerWeek            = 168
	wtsCurrentServer        = 0
)

type userInfo1020 struct {
	UnitsPerWeek uint32
	LogonHours   *byte
}

func (osHost) GetLogonHours(sid string) ([]byte, error) {
	name, err := sidToAccountName(sid)
	if err != nil {
		return nil, err
	}
	var buf unsafe.Pointer
	r0, _, _ := procNetUserGetInfo.Call(
		0, // local
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))),
		uintptr(userInfoLogonHoursLevel),
		uintptr(unsafe.Pointer(&buf)),
	)
	if r0 != 0 {
		return nil, fmt.Errorf("NetUserGetInfo(%s): %w", name, windows.Errno(r0))
	}
	defer procNetApiBufferFree.Call(uintptr(buf))
	info := (*userInfo1020)(buf)
	if info.LogonHours == nil {
		return policy.AllAllowedHours(), nil
	}
	src := unsafe.Slice(info.LogonHours, policy.LogonHoursBytes)
	out := make([]byte, policy.LogonHoursBytes)
	copy(out, src)
	return out, nil
}

func (osHost) SetLogonHours(sid string, hours []byte) error {
	if len(hours) != policy.LogonHoursBytes {
		return fmt.Errorf("logon hours must be %d bytes", policy.LogonHoursBytes)
	}
	name, err := sidToAccountName(sid)
	if err != nil {
		return err
	}
	// NetUserSetInfo copies the pointed-at bytes before return.
	mask := append([]byte(nil), hours...)
	info := userInfo1020{
		UnitsPerWeek: unitsPerWeek,
		LogonHours:   &mask[0],
	}
	var parmErr uint32
	r0, _, _ := procNetUserSetInfo.Call(
		0,
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(name))),
		uintptr(userInfoLogonHoursLevel),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Pointer(&parmErr)),
	)
	if r0 != 0 {
		return fmt.Errorf("NetUserSetInfo(%s): %w (parm=%d)", name, windows.Errno(r0), parmErr)
	}
	return nil
}

func (osHost) EnumerateSessions(ctx context.Context) ([]HostSession, error) {
	sessions, err := winsess.Default().Sessions(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]HostSession, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, HostSession{
			ID:      s.ID,
			UserSID: s.UserSID,
			State:   string(s.State),
		})
	}
	return out, nil
}

func (osHost) LogoffSession(_ context.Context, sessionID uint32) error {
	// WTSLogoffSession — never WTSDisconnectSession (Disc leaves processes alive).
	r1, _, e1 := procWTSLogoffSession.Call(wtsCurrentServer, uintptr(sessionID), 0)
	if r1 == 0 {
		if e1 != windows.ERROR_SUCCESS {
			return fmt.Errorf("WTSLogoffSession(%d): %w", sessionID, e1)
		}
		return fmt.Errorf("WTSLogoffSession(%d) failed", sessionID)
	}
	return nil
}

func (osHost) CurrentProcessSID() (string, error) {
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	tokUser, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tokUser.User.Sid.String(), nil
}

func sidToAccountName(sid string) (string, error) {
	sidObj, err := windows.StringToSid(sid)
	if err != nil {
		return "", fmt.Errorf("SID %s: %w", sid, err)
	}
	name, _, _, err := sidObj.LookupAccount("")
	if err != nil {
		return "", fmt.Errorf("LookupAccount(%s): %w", sid, err)
	}
	if name == "" {
		return "", fmt.Errorf("LookupAccount(%s): empty name", sid)
	}
	return name, nil
}
