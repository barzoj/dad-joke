package policy

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/barzoj/dad-joke/internal/schedule"
)

// sha256FileHashRE matches AppLocker FileHash Data: optional 0x + 64 hex.
var sha256FileHashRE = regexp.MustCompile(`^(?i)(0x)?[0-9a-f]{64}$`)

// binaryNameRE allows "*" or a clean executable filename (no path/whitespace).
var binaryNameRE = regexp.MustCompile(`^(\*|[A-Za-z0-9][A-Za-z0-9._-]{0,259})$`)

// AppLockerRule is one Exe condition set (hash and/or publisher and/or path).
type AppLockerRule struct {
	SHA256         string
	Publisher      string
	BinaryName     string // AppLocker BinaryName; "" or "*" = any binary from publisher
	Path           string
	SourceFileName string
}

// BlockedWindow is one weekly local-wall-clock window (minute precision).
type BlockedWindow struct {
	Days  []time.Weekday
	Start int // minutes from midnight
	End   int
}

// ScheduledAppBlock is extras.scheduled_app_blocks[] desired state.
type ScheduledAppBlock struct {
	SID         string
	Rules       []AppLockerRule
	Blocked     []BlockedWindow
	WarnMinutes int
}

// Schedule returns the pure schedule.Schedule for evaluation.
func (b ScheduledAppBlock) Schedule() schedule.Schedule {
	wins := make([]schedule.Window, len(b.Blocked))
	for i, w := range b.Blocked {
		wins[i] = schedule.Window{Days: append([]time.Weekday(nil), w.Days...), Start: w.Start, End: w.End}
	}
	return schedule.Schedule{Windows: wins}
}

// CheckAppLockerRule validates one rule (at least one condition; path-only
// user-writable refused). field is the JSON path prefix for errors.
func CheckAppLockerRule(r AppLockerRule, field string) error {
	hasHash := strings.TrimSpace(r.SHA256) != ""
	hasPub := strings.TrimSpace(r.Publisher) != ""
	hasPath := strings.TrimSpace(r.Path) != ""
	if !hasHash && !hasPub && !hasPath {
		return fail(field, "at least one of sha256, publisher, or path is required")
	}
	if hasHash && !sha256FileHashRE.MatchString(strings.TrimSpace(r.SHA256)) {
		return fail(field+".sha256", "invalid hash")
	}
	if hasPath && IsUserWritablePath(r.Path) && !hasHash && !hasPub {
		return fail(field+".path", "user-writable path as the only AppLocker condition is rejected")
	}
	if err := CheckBinaryName(r.BinaryName, hasPub, field+".binary_name"); err != nil {
		return err
	}
	return nil
}

// CheckBinaryName validates optional AppLocker BinaryName.
// Empty (omitted) is allowed and treated as "*". A provided-but-blank value is rejected.
// Non-empty requires publisher.
func CheckBinaryName(binaryName string, hasPublisher bool, field string) error {
	if binaryName == "" {
		return nil
	}
	if strings.TrimSpace(binaryName) == "" {
		return fail(field, "binary_name must not be empty")
	}
	if !hasPublisher {
		return fail(field, "binary_name requires publisher")
	}
	if strings.ContainsAny(binaryName, `/\`) || strings.Contains(binaryName, "..") {
		return fail(field, "binary_name must not contain path separators or ..")
	}
	if strings.ContainsAny(binaryName, " \t\r\n") {
		return fail(field, "binary_name must not contain whitespace")
	}
	if strings.ContainsAny(binaryName, `<>&"'`) {
		return fail(field, "binary_name contains invalid XML characters")
	}
	if !binaryNameRE.MatchString(binaryName) {
		return fail(field, "binary_name must be \"*\" or a clean executable filename")
	}
	return nil
}

// NormalizeBinaryName returns "*" when binaryName is empty/whitespace.
func NormalizeBinaryName(binaryName string) string {
	bn := strings.TrimSpace(binaryName)
	if bn == "" {
		return "*"
	}
	return bn
}

// CheckScheduledAppBlock validates one extras entry.
func CheckScheduledAppBlock(b ScheduledAppBlock, field string) error {
	if err := CheckSID(b.SID, field+".sid"); err != nil {
		return err
	}
	if len(b.Rules) == 0 {
		return fail(field+".rules", "rules must contain at least one AppLocker condition set")
	}
	for i, r := range b.Rules {
		if err := CheckAppLockerRule(r, fmt.Sprintf("%s.rules[%d]", field, i)); err != nil {
			return err
		}
	}
	if b.WarnMinutes < 0 {
		return fail(field+".warn_minutes", "warn_minutes must be >= 0")
	}
	sched := b.Schedule()
	if err := schedule.Validate(sched); err != nil {
		return fail(field+".blocked", err.Error())
	}
	return nil
}
