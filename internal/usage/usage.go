// Package usage holds pure day-bucketing, zone checks, and app aggregate helpers.
// It has no I/O so DST/zone logic is unit-testable without Mongo.
package usage

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// AppBucketPrefix is the usage_daily bucket prefix for proc.sample seconds.
	AppBucketPrefix = "app:"
	// FgBucketPrefix is the usage_daily bucket prefix for fg.sample seconds.
	FgBucketPrefix = "fg:"
	// fgMetaSep separates exe / path / publisher / sha256 in enriched fg buckets.
	// ASCII unit separator — invalid in Windows paths and typical publisher subjects.
	fgMetaSep = "\x1f"
)

// LocalDate returns the calendar date (YYYY-MM-DD) of instant in the named IANA zone.
func LocalDate(instant time.Time, timeZone string) (string, error) {
	loc, err := time.LoadLocation(timeZone)
	if err != nil {
		return "", fmt.Errorf("invalid time_zone %q: %w", timeZone, err)
	}
	return instant.In(loc).Format("2006-01-02"), nil
}

// OffsetMinutesAt returns the zone's UTC offset in minutes at instant.
func OffsetMinutesAt(instant time.Time, timeZone string) (int32, error) {
	loc, err := time.LoadLocation(timeZone)
	if err != nil {
		return 0, fmt.Errorf("invalid time_zone %q: %w", timeZone, err)
	}
	_, offset := instant.In(loc).Zone()
	mins := offset / 60
	if mins > math.MaxInt32 {
		mins = math.MaxInt32
	}
	if mins < math.MinInt32 {
		mins = math.MinInt32
	}
	return int32(mins), nil // #nosec G115 -- clamped to int32 range above
}

// CheckZoneOffset loads timeZone and verifies utcOffsetMinutes matches the
// zone's offset at instant (typically sent_at).
func CheckZoneOffset(instant time.Time, timeZone string, utcOffsetMinutes int32) error {
	got, err := OffsetMinutesAt(instant, timeZone)
	if err != nil {
		return err
	}
	if got != utcOffsetMinutes {
		return fmt.Errorf("utc_offset_minutes %d does not match time_zone %q at %s (want %d)",
			utcOffsetMinutes, timeZone, instant.UTC().Format(time.RFC3339), got)
	}
	return nil
}

// LoadZone returns an error when timeZone is not a loadable IANA id.
func LoadZone(timeZone string) error {
	if strings.TrimSpace(timeZone) == "" {
		return fmt.Errorf("time_zone is required")
	}
	if _, err := time.LoadLocation(timeZone); err != nil {
		return fmt.Errorf("invalid time_zone %q", timeZone)
	}
	return nil
}

// TSServer corrects a client fact timestamp for clock skew:
// ts_server = ts + (serverNow − sentAt).
func TSServer(ts, sentAt, serverNow time.Time) time.Time {
	skew := serverNow.Sub(sentAt)
	return ts.Add(skew)
}

// TruncateRunes truncates s to at most maxRunes without splitting a code point.
// Invalid UTF-8 returns an error.
func TruncateRunes(s string, maxRunes int) (string, error) {
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("invalid UTF-8")
	}
	if maxRunes < 0 {
		maxRunes = 0
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s, nil
	}
	i := 0
	for n := 0; n < maxRunes; n++ {
		_, size := utf8.DecodeRuneInString(s[i:])
		i += size
	}
	return s[:i], nil
}

// Delta is one in-memory usage increment before persistence.
type Delta struct {
	Date     string
	TimeZone string
	Bucket   string
	Seconds  int64
}

// SampleInput is the subset of a fact needed to build usage deltas.
type SampleInput struct {
	Kind      string
	DurS      int32
	TSServer  time.Time
	TimeZone  string
	Exes      []string // proc.sample
	Exe       string   // fg.sample
	Path      string   // fg.sample optional
	Publisher string   // fg.sample optional
	SHA256    string   // fg.sample optional (AppLocker FileHash Data)
}

// FgBucket builds a foreground usage_daily bucket id.
// Legacy basename-only (no path/publisher/sha256): "fg:<exe>".
// Enriched: "fg:<exe>\x1f<path>\x1f<publisher>\x1f<sha256>" so mid-day hash
// changes get distinct documents while MergeApps still folds by exe.
func FgBucket(exe, path, publisher, sha256 string) string {
	if path == "" && publisher == "" && sha256 == "" {
		return FgBucketPrefix + exe
	}
	return FgBucketPrefix + exe + fgMetaSep + path + fgMetaSep + publisher + fgMetaSep + sha256
}

// ParseFgBucket splits a fg: bucket into exe and optional identity fields.
// Legacy "fg:<exe>" returns empty path/publisher/sha256. Non-fg buckets return ok=false.
func ParseFgBucket(bucket string) (exe, path, publisher, sha256 string, ok bool) {
	if !strings.HasPrefix(bucket, FgBucketPrefix) {
		return "", "", "", "", false
	}
	rest := strings.TrimPrefix(bucket, FgBucketPrefix)
	parts := strings.Split(rest, fgMetaSep)
	exe = parts[0]
	if len(parts) == 1 {
		return exe, "", "", "", true
	}
	if len(parts) >= 4 {
		return exe, parts[1], parts[2], parts[3], true
	}
	// Malformed enriched form: treat whole rest as exe for safe merge.
	return rest, "", "", "", true
}

// BuildDeltas converts sample facts into summed-per-_id usage deltas.
// Zero-second and non-contributing kinds are dropped. Exe names are stored
// as given (case-sensitive). Duplicate exes within one fact are deduped.
func BuildDeltas(samples []SampleInput) ([]Delta, error) {
	sum := make(map[string]*Delta) // key = date|bucket
	for _, s := range samples {
		date, err := LocalDate(s.TSServer, s.TimeZone)
		if err != nil {
			return nil, err
		}
		switch s.Kind {
		case "proc.sample":
			if s.DurS <= 0 {
				continue
			}
			seen := make(map[string]struct{}, len(s.Exes))
			for _, exe := range s.Exes {
				if exe == "" {
					continue
				}
				if _, ok := seen[exe]; ok {
					continue
				}
				seen[exe] = struct{}{}
				addDelta(sum, date, s.TimeZone, AppBucketPrefix+exe, int64(s.DurS))
			}
		case "fg.sample":
			if s.DurS <= 0 || s.Exe == "" {
				continue
			}
			addDelta(sum, date, s.TimeZone, FgBucket(s.Exe, s.Path, s.Publisher, s.SHA256), int64(s.DurS))
		default:
			// session.state, queue.dropped, session.restarted,
			// policy.result, policy.drift: no usage.
		}
	}
	out := make([]Delta, 0, len(sum))
	for _, d := range sum {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Date != out[j].Date {
			return out[i].Date < out[j].Date
		}
		return out[i].Bucket < out[j].Bucket
	})
	return out, nil
}

func addDelta(sum map[string]*Delta, date, tz, bucket string, seconds int64) {
	if seconds == 0 {
		return
	}
	key := date + "|" + bucket
	if cur, ok := sum[key]; ok {
		cur.Seconds += seconds
		cur.TimeZone = tz // latest batch zone for that day/bucket in this call
		return
	}
	sum[key] = &Delta{Date: date, TimeZone: tz, Bucket: bucket, Seconds: seconds}
}

// Observation is one distinct foreground binary identity for an app day.
type Observation struct {
	Path      string
	Publisher string
	SHA256    string
	FgSeconds int64
}

// AppRow is the ControlAPI/MCP per-app usage shape.
type AppRow struct {
	Exe          string
	Seconds      int64
	FgSeconds    int64
	Observations []Observation
}

// MergeApps folds app:/fg: bucket rows into AppRow list sorted by exe ascending.
// Enriched fg buckets contribute observations; legacy basename-only fg buckets
// only add to FgSeconds (no observation row). Empty input yields a non-nil empty slice.
func MergeApps(buckets []struct {
	Bucket  string
	Seconds int64
}) []AppRow {
	byExe := make(map[string]*AppRow)
	for _, b := range buckets {
		switch {
		case strings.HasPrefix(b.Bucket, AppBucketPrefix):
			exe := strings.TrimPrefix(b.Bucket, AppBucketPrefix)
			row := byExe[exe]
			if row == nil {
				row = &AppRow{Exe: exe}
				byExe[exe] = row
			}
			row.Seconds += b.Seconds
		case strings.HasPrefix(b.Bucket, FgBucketPrefix):
			exe, path, publisher, sha256, ok := ParseFgBucket(b.Bucket)
			if !ok {
				continue
			}
			row := byExe[exe]
			if row == nil {
				row = &AppRow{Exe: exe}
				byExe[exe] = row
			}
			row.FgSeconds += b.Seconds
			if path != "" || publisher != "" || sha256 != "" {
				row.Observations = appendObservation(row.Observations, Observation{
					Path: path, Publisher: publisher, SHA256: sha256, FgSeconds: b.Seconds,
				})
			}
		}
	}
	out := make([]AppRow, 0, len(byExe))
	for _, row := range byExe {
		sort.Slice(row.Observations, func(i, j int) bool {
			a, b := row.Observations[i], row.Observations[j]
			if a.Path != b.Path {
				return a.Path < b.Path
			}
			if a.Publisher != b.Publisher {
				return a.Publisher < b.Publisher
			}
			return a.SHA256 < b.SHA256
		})
		out = append(out, *row)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Exe < out[j].Exe })
	return out
}

func appendObservation(obs []Observation, add Observation) []Observation {
	for i := range obs {
		if obs[i].Path == add.Path && obs[i].Publisher == add.Publisher && obs[i].SHA256 == add.SHA256 {
			obs[i].FgSeconds += add.FgSeconds
			return obs
		}
	}
	return append(obs, add)
}

// DailyID builds usage_daily _id: "<tenant>|<machine>|<YYYY-MM-DD>|<bucket>".
func DailyID(tenantID, machineID, date, bucket string) string {
	return tenantID + "|" + machineID + "|" + date + "|" + bucket
}
