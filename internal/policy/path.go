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
