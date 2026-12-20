package policy

import "strings"

// IsUserWritablePath reports AppLocker Exe paths a standard user can replace
// (T-27 / catalog emit). Matching is case-insensitive; forward slashes are
// normalized to backslashes before the check.
func IsUserWritablePath(path string) bool {
	p := strings.TrimSpace(path)
	p = strings.ReplaceAll(p, "/", `\`)
	upper := strings.ToUpper(p)

	writable := []string{
		`%LOCALAPPDATA%`,
		`%APPDATA%`,
		`%USERPROFILE%`,
		`%TEMP%`,
		`%TMP%`,
		`%HOMEPATH%`,
		`%HOMEDRIVE%%HOMEPATH%`,
		`\USERS\`,
		`\APPDATA\LOCAL\`,
		`\APPDATA\ROAMING\`,
		`\TEMP\`,
		`\TMP\`,
	}
	for _, w := range writable {
		if strings.Contains(upper, w) {
			return true
		}
	}
	return strings.HasPrefix(upper, `C:\USERS\`)
}

// PathMatches implements AppLocker FilePathCondition semantics for `*` wildcards:
// case-insensitive, `/` normalized to `\`, and `*` matches across path separators
// (recursive subdirectory match). Exact equal-fold also matches.
//
// This is intentionally not filepath.Match: Go's filepath.Match does not let `*`
// cross `\`, whereas AppLocker path rules like `C:\dir\*` match
// `C:\dir\sub\app.exe`. Server usage accounting and agent process termination
// both use this helper so they stay aligned with AppLocker.
func PathMatches(got, pattern string) bool {
	got = normalizeWinPath(got)
	pattern = normalizeWinPath(pattern)
	if got == "" || pattern == "" {
		return false
	}
	if strings.EqualFold(got, pattern) {
		return true
	}
	return matchPathWildcard(strings.ToLower(got), strings.ToLower(pattern))
}

func normalizeWinPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "/", `\`)
	return p
}

func matchPathWildcard(s, pattern string) bool {
	// Simple `*` glob: split on *, require sequential containment.
	// Unlike filepath.Match, `*` may span `\`.
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return s == pattern
	}
	if !strings.HasPrefix(pattern, "*") && !strings.HasPrefix(s, parts[0]) {
		return false
	}
	if parts[0] != "" {
		s = s[len(parts[0]):]
	}
	for i := 1; i < len(parts)-1; i++ {
		p := parts[i]
		if p == "" {
			continue
		}
		idx := strings.Index(s, p)
		if idx < 0 {
			return false
		}
		s = s[idx+len(p):]
	}
	last := parts[len(parts)-1]
	if last == "" {
		return true
	}
	return strings.HasSuffix(s, last)
}
