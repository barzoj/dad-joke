package policy

import (
	"strings"
	"unicode"
)

const (
	sidMaxLen = 184
	sidMinSub = 1
	sidMaxSub = 15
)

var privilegedSIDs = map[string]struct{}{
	"S-1-5-18":     {}, // Local System
	"S-1-5-19":     {}, // Local Service
	"S-1-5-20":     {}, // Network Service
	"S-1-5-32-544": {}, // Administrators
}

// CheckSID parses a Windows SID string and rejects well-known privileged
// identities (SYSTEM, Local/Network Service, Administrators, RID-500).
func CheckSID(sid, field string) error {
	if sid == "" {
		return fail(field, "SID is required")
	}
	if len(sid) > sidMaxLen {
		return fail(field, "SID exceeds 184 characters")
	}
	canonical, err := parseSID(sid)
	if err != nil {
		return fail(field, "SID is invalid")
	}
	if _, ok := privilegedSIDs[canonical]; ok {
		return fail(field, "privileged SID is not allowed")
	}
	if strings.HasSuffix(canonical, "-500") {
		return fail(field, "RID-500 SID is not allowed")
	}
	return nil
}

func parseSID(sid string) (string, error) {
	parts := strings.Split(sid, "-")
	if len(parts) < 4 || len(parts) > 3+sidMaxSub {
		return "", errSID
	}
	if !strings.EqualFold(parts[0], "S") {
		return "", errSID
	}
	if parts[1] != "1" {
		return "", errSID
	}
	for _, p := range parts[2:] {
		if p == "" || !isDigits(p) {
			return "", errSID
		}
	}
	nSub := len(parts) - 3
	if nSub < sidMinSub || nSub > sidMaxSub {
		return "", errSID
	}
	out := make([]string, len(parts))
	out[0] = "S"
	copy(out[1:], parts[1:])
	return strings.Join(out, "-"), nil
}

func isDigits(s string) bool {
	for _, r := range s {
		if !unicode.IsDigit(r) {
			return false
		}
	}
	return len(s) > 0
}

type sidError struct{}

func (sidError) Error() string { return "invalid SID" }

var errSID = sidError{}
