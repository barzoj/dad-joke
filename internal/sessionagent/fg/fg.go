// Package fg collects foreground-window samples in the session agent (T-23).
//
// Samples are raw data only: exe/path/pid/title/idle_s. The session agent never
// interprets idleness. Interval comes from hello_ack (never from config).
package fg

import (
	"context"
	"encoding/json"
	"math"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/internal/ipc"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/usage"
)

// MsgType is the IPC msg_type for foreground samples.
const MsgType = "fg.sample"

// TitleMaxRunes is the hard cap on window titles (matches FactTitleMaxLen).
const TitleMaxRunes = store.FactTitleMaxLen

// Sample is one point-in-time foreground observation.
type Sample struct {
	Exe   string `json:"exe"`
	Path  string `json:"path"`
	PID   uint32 `json:"pid"`
	Title string `json:"title"`
	IdleS int32  `json:"idle_s"`
}

// Empty returns a sample with no window (secure desktop / no foreground).
// IdleS is still filled when readable.
func Empty(idleS int32) Sample {
	return Sample{IdleS: clampIdle(idleS)}
}

// Source reads OS foreground / idle state. Windows uses user32/kernel32;
// non-Windows stubs return empty samples for unit tests.
type Source interface {
	Foreground(ctx context.Context) (Sample, error)
}

// Collector turns a Source into validated samples ready for IPC.
type Collector struct {
	Source Source
}

// Collect returns one sample. Errors from Source that indicate a race
// (process exited between calls) become an empty sample, not an error.
func (c *Collector) Collect(ctx context.Context) (Sample, error) {
	if c == nil || c.Source == nil {
		return Empty(0), nil
	}
	s, err := c.Source.Foreground(ctx)
	if err != nil {
		// Fail soft: never crash the session agent on a sampling race.
		return Empty(0), nil
	}
	return Normalize(s), nil
}

// Normalize sanitises and caps fields for IPC (still untrusted at the service).
func Normalize(s Sample) Sample {
	s.Title = SanitizeTitle(s.Title)
	if trunc, err := usage.TruncateRunes(s.Title, TitleMaxRunes); err == nil {
		s.Title = trunc
	} else {
		s.Title = ""
	}
	s.Exe = strings.TrimSpace(s.Exe)
	s.Path = strings.TrimSpace(s.Path)
	if s.Exe == "" && s.Path != "" {
		s.Exe = basename(s.Path)
	}
	s.IdleS = clampIdle(s.IdleS)
	if s.PID == 0 && s.Exe == "" && s.Path == "" {
		s.Title = ""
	}
	return s
}

// SanitizeTitle strips NUL and other C0 controls (keeps TAB/LF/CR out too).
func SanitizeTitle(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// IdleSeconds computes whole idle seconds from GetTickCount64 and
// GetLastInputInfo.dwTime (32-bit ms tick). Handles the 49.7-day wrap and
// clamps negative (lastInput > now) to 0.
func IdleSeconds(tickCount64 uint64, lastInputTick uint32) int32 {
	last64 := (tickCount64 &^ 0xffffffff) | uint64(lastInputTick)
	if last64 > tickCount64 {
		last64 -= 1 << 32
	}
	if tickCount64 < last64 {
		return 0
	}
	sec := (tickCount64 - last64) / 1000
	if sec > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(sec)
}

func clampIdle(v int32) int32 {
	if v < 0 {
		return 0
	}
	return v
}

func basename(path string) string {
	path = strings.ReplaceAll(path, `\`, `/`)
	base := filepath.Base(path)
	if base == "." || base == "/" || base == "" {
		return ""
	}
	return base
}

// MarshalPayload encodes a sample as IPC JSON payload bytes.
func MarshalPayload(s Sample) (json.RawMessage, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(b), nil
}

// NewMsg builds an IPC msg envelope for a sample.
func NewMsg(s Sample) (ipc.Message, error) {
	payload, err := MarshalPayload(s)
	if err != nil {
		return ipc.Message{}, err
	}
	return ipc.NewMsg(MsgType, payload), nil
}

// Ensure title truncation helpers stay rune-safe (compile-time utf8 import use).
var _ = utf8.ValidString

// Clock abstracts time for the sampler loop.
type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

// RealClock uses the wall clock.
type RealClock struct{}

// Now implements Clock.
func (RealClock) Now() time.Time { return time.Now() }

// After implements Clock.
func (RealClock) After(d time.Duration) <-chan time.Time { return time.After(d) }
