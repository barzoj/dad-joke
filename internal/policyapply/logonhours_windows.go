//go:build windows

package policyapply

import (
	"context"
	"fmt"
	"time"
	"unsafe"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/winsess"
	"golang.org/x/sys/windows"
)

var (
	modWtsapi32          = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSLogoffSession = modWtsapi32.NewProc("WTSLogoffSession")
	modNetapi32          = windows.NewLazySystemDLL("netapi32.dll")
	procNetUserSetInfo   = modNetapi32.NewProc("NetUserSetInfo")
)

const (
	wtsCurrentServer = 0
	// unitsPerWeek is UNITS_PER_WEEK for USER_INFO_1020 / USER_INFO_11 logon hours.
	unitsPerWeek = 168
	// netUserGetInfoLevel11 returns USER_INFO_11 (includes logon_hours).
	netUserGetInfoLevel11 = 11
	// netUserSetInfoLevel1020 sets only logon hours (USER_INFO_1020).
	netUserSetInfoLevel1020 = 1020
)

// userInfo11 matches Netapi32 USER_INFO_11 (amd64 layout; Go inserts MSVC padding).
type userInfo11 struct {
	Name         *uint16
	Comment      *uint16
	UsrComment   *uint16
	FullName     *uint16
	Priv         uint32
	AuthFlags    uint32
	PasswordAge  uint32
	HomeDir      *uint16
	Parms        *uint16
	LastLogon    uint32
	LastLogoff   uint32
	BadPwCount   uint32
	NumLogons    uint32
	LogonServer  *uint16
	CountryCode  uint32
	Workstations *uint16
	MaxStorage   uint32
	UnitsPerWeek uint32
	LogonHours   *byte
	CodePage     uint32
}

// userInfo1020 matches Netapi32 USER_INFO_1020.
type userInfo1020 struct {
	UnitsPerWeek uint32
	LogonHours   *byte
}

func (osHost) GetLogonHours(sid string) ([]byte, error) {
	name, err := sidToAccountName(sid)
	if err != nil {
		return nil, err
	}
	u16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, fmt.Errorf("GetLogonHours(%s): %w", name, err)
	}
	var buf *byte
	if err := windows.NetUserGetInfo(nil, u16, netUserGetInfoLevel11, &buf); err != nil {
		return nil, fmt.Errorf("GetLogonHours(%s): NetUserGetInfo: %w", name, err)
	}
	defer windows.NetApiBufferFree(buf)
	info := (*userInfo11)(unsafe.Pointer(buf))
	if info.LogonHours == nil {
		// Null hours means no restriction (/times:all).
		return policy.AllAllowedHours(), nil
	}
	gmt := make([]byte, policy.LogonHoursBytes)
	copy(gmt, unsafe.Slice(info.LogonHours, policy.LogonHoursBytes))
	// NetUser bits are GMT; product masks are local wall-clock (same as the
	// old `net user /times:` write path, which accepted local hour strings).
	local, err := policy.GMTHoursToLocal(gmt, time.Local, time.Now())
	if err != nil {
		return nil, fmt.Errorf("GetLogonHours(%s): GMT→local: %w", name, err)
	}
	return local, nil
}

func (osHost) SetLogonHours(sid string, hours []byte) error {
	if len(hours) != policy.LogonHoursBytes {
		return fmt.Errorf("logon hours must be %d bytes", policy.LogonHoursBytes)
	}
	name, err := sidToAccountName(sid)
	if err != nil {
		return err
	}
	u16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fmt.Errorf("SetLogonHours(%s): %w", name, err)
	}
	gmt, err := policy.LocalHoursToGMT(hours, time.Local, time.Now())
	if err != nil {
		return fmt.Errorf("SetLogonHours(%s): local→GMT: %w", name, err)
	}
	// Pin the mask for the duration of NetUserSetInfo.
	mask := append([]byte(nil), gmt...)
	info := userInfo1020{
		UnitsPerWeek: unitsPerWeek,
		LogonHours:   &mask[0],
	}
	status, _, _ := procNetUserSetInfo.Call(
		0, // local computer
		uintptr(unsafe.Pointer(u16)),
		uintptr(netUserSetInfoLevel1020),
		uintptr(unsafe.Pointer(&info)),
		0, // parm_err unused
	)
	if status != 0 {
		return fmt.Errorf("SetLogonHours(%s): NetUserSetInfo: status=%d", name, status)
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
