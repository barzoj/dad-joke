package fg_test

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/internal/sessionagent/fg"
	"github.com/barzoj/dad-joke/internal/store"
)

type fakeSource struct {
	sample fg.Sample
	err    error
}

func (f fakeSource) Foreground(context.Context) (fg.Sample, error) {
	return f.sample, f.err
}

func TestCollect_NormalWindow(t *testing.T) {
	t.Parallel()
	c := &fg.Collector{Source: fakeSource{sample: fg.Sample{
		Exe: "notepad.exe", Path: `C:\Windows\System32\notepad.exe`, PID: 42,
		Title: "hello", IdleS: 3,
	}}}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Exe != "notepad.exe" || got.PID != 42 || got.Title != "hello" || got.IdleS != 3 {
		t.Fatalf("%+v", got)
	}
}

func TestCollect_NoWindowAndZeroHWND(t *testing.T) {
	t.Parallel()
	c := &fg.Collector{Source: fakeSource{sample: fg.Empty(7)}}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Exe != "" || got.Path != "" || got.PID != 0 || got.Title != "" || got.IdleS != 7 {
		t.Fatalf("%+v", got)
	}
}

func TestCollect_PIDZero(t *testing.T) {
	t.Parallel()
	c := &fg.Collector{Source: fakeSource{sample: fg.Sample{Title: "x", IdleS: 1}}}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "" || got.Exe != "" {
		t.Fatalf("pid 0 with no exe should clear: %+v", got)
	}
}

func TestCollect_ProcessExitedRace(t *testing.T) {
	t.Parallel()
	c := &fg.Collector{Source: fakeSource{err: errors.New("process exited")}}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Exe != "" || got.PID != 0 {
		t.Fatalf("race must yield empty sample: %+v", got)
	}
}

func TestCollect_AccessDeniedPath(t *testing.T) {
	t.Parallel()
	c := &fg.Collector{Source: fakeSource{sample: fg.Sample{
		Exe: "elevated.exe", Path: "", PID: 9, Title: "Admin", IdleS: 0,
	}}}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != "" || got.Exe != "elevated.exe" || got.PID != 9 {
		t.Fatalf("%+v", got)
	}
}

func TestCollect_TitleSanitiseAndCap(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		title string
		want  int // rune count; -1 = exact string match via wantStr
		str   string
	}{
		{"empty", "", -1, ""},
		{"nul", "a\x00b", -1, "ab"},
		{"controls", "a\x01\x1fb", -1, "ab"},
		{"255", strings.Repeat("あ", 255), 255, ""},
		{"256", strings.Repeat("あ", 256), 256, ""},
		{"257", strings.Repeat("あ", 257), store.FactTitleMaxLen, ""},
		{"emoji_over", strings.Repeat("😀", 300), store.FactTitleMaxLen, ""},
		{"combining", strings.Repeat("e\u0301", 200), 256, ""}, // e + combining acute = 2 runes each
		{"rtl", "שלום\u200fעולם", -1, "שלום\u200fעולם"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := &fg.Collector{Source: fakeSource{sample: fg.Sample{
				Exe: "x.exe", PID: 1, Title: tc.title, IdleS: 0,
			}}}
			got, err := c.Collect(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if tc.want >= 0 {
				n := utf8.RuneCountInString(got.Title)
				if n != tc.want {
					t.Fatalf("runes=%d want %d", n, tc.want)
				}
				if !utf8.ValidString(got.Title) {
					t.Fatal("invalid utf-8 after truncate")
				}
			} else if got.Title != tc.str {
				t.Fatalf("title=%q want %q", got.Title, tc.str)
			}
		})
	}
}

func TestCollect_SurrogatePairAtCutBoundary(t *testing.T) {
	t.Parallel()
	// 255 ASCII + one emoji (one rune) = 256; cutting must keep the emoji intact.
	title := strings.Repeat("a", 255) + "😀" + "b"
	c := &fg.Collector{Source: fakeSource{sample: fg.Sample{
		Exe: "x.exe", PID: 1, Title: title, IdleS: 0,
	}}}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if utf8.RuneCountInString(got.Title) != 256 {
		t.Fatalf("runes=%d", utf8.RuneCountInString(got.Title))
	}
	if !strings.HasSuffix(got.Title, "😀") {
		t.Fatalf("truncated split emoji: %q", got.Title)
	}
}

func TestIdleSeconds_WrapAndClamp(t *testing.T) {
	t.Parallel()
	// Normal: 5 seconds idle.
	if got := fg.IdleSeconds(10_000, 5_000); got != 5 {
		t.Fatalf("got %d", got)
	}
	// lastInput > now (clock skew) → 0
	if got := fg.IdleSeconds(1000, 2000); got != 0 {
		t.Fatalf("clamp got %d", got)
	}
	// 49.7-day wrap: tickCount64 crossed a 32-bit boundary; lastInput still in previous epoch.
	const epoch = uint64(1) << 32
	now := epoch + 1000
	last := uint32(epoch - 2000) // low 32 bits of (epoch-2000)
	// epoch-2000 low bits = ^uint32(1999) effectively: (1<<32)-2000
	last = uint32(math.MaxUint32 - 1999) // = epoch-2000 truncated
	got := fg.IdleSeconds(now, last)
	// now - (epoch-2000) = 1000+2000 = 3000 ms → 3s
	if got != 3 {
		t.Fatalf("wrap idle=%d want 3 (now=%d last32=%d)", got, now, last)
	}
	// Max span within one 32-bit tick epoch (~49.7d) fits in int32; the
	// MaxInt32 clamp in IdleSeconds is defensive for reconstructed diffs.
	const almostEpochMs = uint64(4_000_000_000) // 4e9 ms ≈ 4e6 s
	if got := fg.IdleSeconds(almostEpochMs, 0); got != 4_000_000 {
		t.Fatalf("large idle=%d", got)
	}
}

func TestNewMsg_RoundTrip(t *testing.T) {
	t.Parallel()
	s := fg.Sample{Exe: "a.exe", Path: `C:\a.exe`, PID: 1, Title: "t", IdleS: 2}
	msg, err := fg.NewMsg(s)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Type != "msg" || msg.MsgType != fg.MsgType {
		t.Fatalf("%+v", msg)
	}
	var back fg.Sample
	if err := json.Unmarshal(msg.Payload, &back); err != nil {
		t.Fatal(err)
	}
	if back != s {
		t.Fatalf("%+v", back)
	}
}

func TestExeFromPath(t *testing.T) {
	t.Parallel()
	c := &fg.Collector{Source: fakeSource{sample: fg.Sample{
		Path: `C:\Windows\notepad.exe`, PID: 1, IdleS: 0,
	}}}
	got, err := c.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Exe != "notepad.exe" {
		t.Fatalf("%+v", got)
	}
}
