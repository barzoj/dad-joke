package fileident

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// AppLocker FileHash Data is 0x + 64 hex (content SHA-256 of the file is not used).
var appLockerHashRE = regexp.MustCompile(`(?i)^(?:0x)?[0-9a-f]{64}$`)

// ParseAppLockerHash extracts AppLocker FileHash Data from PowerShell stdout.
// It scans lines so a trailing blank or stray output cannot become the hash.
func ParseAppLockerHash(out string) (string, error) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || !appLockerHashRE.MatchString(line) {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(line), "0x") {
			line = "0x" + line
		} else {
			line = "0x" + line[2:]
		}
		return line, nil
	}
	return "", fmt.Errorf("fileident: no AppLocker FileHash Data in output")
}

// ParsePublisherSubject returns the Authenticode subject from PowerShell stdout.
// Empty / unsigned binaries yield "".
func ParsePublisherSubject(out string) string {
	var last string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" {
			continue
		}
		if !utf8.ValidString(line) {
			continue
		}
		last = line
	}
	return last
}

// ValidAppLockerHash reports whether s is AppLocker FileHash Data.
func ValidAppLockerHash(s string) bool {
	return appLockerHashRE.MatchString(strings.TrimSpace(s))
}
