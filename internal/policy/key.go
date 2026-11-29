package policy

import "strings"

const (
	prefixPolicies       = `Software\Policies`
	prefixCurrentVersion = `Software\Microsoft\Windows\CurrentVersion\Policies`
)

var hivePrefixes = []string{
	`HKLM\`,
	`HKCU\`,
	`HKCR\`,
	`HKU\`,
	`HKCC\`,
	`HKEY_LOCAL_MACHINE\`,
	`HKEY_CURRENT_USER\`,
	`HKEY_CLASSES_ROOT\`,
	`HKEY_USERS\`,
	`HKEY_CURRENT_CONFIG\`,
}

// CheckKey enforces the syntactic allowlist: backslash separators, no hive
// prefix, no `..`, and a Policies-tree prefix (case-insensitive).
func CheckKey(key, field string) error {
	if key == "" {
		return fail(field, "key is required")
	}
	if strings.Contains(key, "/") {
		return fail(field, "key must use backslash separators")
	}
	lower := strings.ToLower(key)
	for _, hp := range hivePrefixes {
		if strings.HasPrefix(lower, strings.ToLower(hp)) {
			return fail(field, "key must not include a hive prefix")
		}
	}
	parts := strings.Split(key, `\`)
	for _, p := range parts {
		if p == "" {
			return fail(field, "key has an empty path component")
		}
		if p == ".." {
			return fail(field, "key must not contain ..")
		}
	}
	if allowedKey(lower) {
		return nil
	}
	return fail(field, "key is outside the allowlist")
}

func allowedKey(lower string) bool {
	for _, prefix := range []string{strings.ToLower(prefixPolicies), strings.ToLower(prefixCurrentVersion)} {
		if lower == prefix || strings.HasPrefix(lower, prefix+`\`) {
			return true
		}
	}
	return false
}
