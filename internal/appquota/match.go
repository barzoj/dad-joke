// Package appquota holds pure daily-app-quota matching and stamp evaluation.
// No I/O — unit-testable without Mongo.
package appquota

import (
	"path/filepath"
	"strings"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/usage"
)

// Observation is one fg usage identity used for quota matching.
type Observation struct {
	Exe       string
	Path      string
	Publisher string
	SHA256    string
	FgSeconds int64
}

// ObservationsFromUsage folds usage_daily rows into fg observations for matching.
// Only fg: buckets contribute (proc.sample / app: never consume quota).
func ObservationsFromUsage(rows []struct {
	Bucket  string
	Seconds int64
}) []Observation {
	var out []Observation
	for _, r := range rows {
		exe, path, publisher, sha256, ok := usage.ParseFgBucket(r.Bucket)
		if !ok || r.Seconds <= 0 {
			continue
		}
		out = append(out, Observation{
			Exe: exe, Path: path, Publisher: publisher, SHA256: sha256, FgSeconds: r.Seconds,
		})
	}
	return out
}

// UsedSeconds sums fg_seconds of observations that match any rule in rules.
func UsedSeconds(obs []Observation, rules []policy.AppLockerRule) int64 {
	var total int64
	for _, o := range obs {
		if MatchesAny(o, rules) {
			total += o.FgSeconds
		}
	}
	return total
}

// MatchesAny reports whether observation matches at least one rule.
func MatchesAny(o Observation, rules []policy.AppLockerRule) bool {
	for _, r := range rules {
		if MatchRule(o, r) {
			return true
		}
	}
	return false
}

// MatchRule reports whether a foreground observation matches one AppLocker rule.
// Matching is OR across present conditions within a rule (hash OR publisher OR path),
// consistent with AppLocker FileHash / FilePublisher / FilePath conditions.
func MatchRule(o Observation, r policy.AppLockerRule) bool {
	hasHash := strings.TrimSpace(r.SHA256) != ""
	hasPub := strings.TrimSpace(r.Publisher) != ""
	hasPath := strings.TrimSpace(r.Path) != ""
	if !hasHash && !hasPub && !hasPath {
		return false
	}
	if hasHash && hashesEqual(o.SHA256, r.SHA256) {
		return true
	}
	if hasPub && publishersEqual(o.Publisher, r.Publisher) {
		bn := policy.NormalizeBinaryName(r.BinaryName)
		if bn == "*" || strings.EqualFold(basename(o.Exe), bn) || strings.EqualFold(basename(o.Path), bn) {
			return true
		}
	}
	if hasPath && pathMatches(o.Path, r.Path) {
		return true
	}
	// Basename-only legacy fg buckets: match publisher+binary when path/hash absent.
	if hasPub && o.Path == "" && o.SHA256 == "" && o.Publisher == "" {
		bn := policy.NormalizeBinaryName(r.BinaryName)
		if bn != "*" && strings.EqualFold(basename(o.Exe), bn) {
			// Publisher unknown on legacy bucket — do not match on basename alone
			// unless the rule is publisher+binary and we cannot verify publisher.
			// Require publisher/hash/path evidence for quota attribution.
			return false
		}
	}
	return false
}

func hashesEqual(a, b string) bool {
	return normalizeHash(a) != "" && normalizeHash(a) == normalizeHash(b)
}

func normalizeHash(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimPrefix(h, "0x")
	return h
}

func publishersEqual(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)) && strings.TrimSpace(a) != ""
}

func basename(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "/", `\`)
	return filepath.Base(p)
}

// pathMatches implements AppLocker-style path matching with `*` wildcards
// (case-insensitive). Exact equal-fold also matches.
func pathMatches(got, pattern string) bool {
	got = normalizeWinPath(got)
	pattern = normalizeWinPath(pattern)
	if got == "" || pattern == "" {
		return false
	}
	if strings.EqualFold(got, pattern) {
		return true
	}
	return matchWildcard(strings.ToLower(got), strings.ToLower(pattern))
}

func normalizeWinPath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.ReplaceAll(p, "/", `\`)
	return p
}

func matchWildcard(s, pattern string) bool {
	// Simple `*` glob: split on *, require sequential containment.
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
