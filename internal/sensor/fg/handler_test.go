package fg_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/factsq"
	"github.com/barzoj/dad-joke/internal/fileident"
	"github.com/barzoj/dad-joke/internal/ipc"
	sensorfg "github.com/barzoj/dad-joke/internal/sensor/fg"
	sessionfg "github.com/barzoj/dad-joke/internal/sessionagent/fg"
	"github.com/barzoj/dad-joke/internal/store"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func openQueue(t *testing.T) *factsq.Queue {
	t.Helper()
	q := &factsq.Queue{Dir: t.TempDir()}
	if err := q.Open(); err != nil {
		t.Fatal(err)
	}
	return q
}

func testCfg() *config.Config {
	cfg := config.WithTestIdentity(config.Default())
	cfg.SampleIntervalSeconds = 15
	return &cfg
}

func newHandler(t *testing.T, q *factsq.Queue, clock *fakeClock, identity sensorfg.IdentityFunc) *sensorfg.Handler {
	t.Helper()
	h := sensorfg.New(q, identity, 15)
	h.Config = testCfg()
	h.Clock = clock
	h.Zone = func(time.Time) (string, int32) { return "UTC", 0 }
	h.Interval = 15 * time.Second
	h.Ident = nil // enrichment covered separately; keep baseline samples path-only
	return h
}

func fgMsg(payload any) ipc.Message {
	b, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return ipc.NewMsg(sessionfg.MsgType, b)
}

func identityOK(sid string) sensorfg.IdentityFunc {
	return func(uint32) (string, bool) { return sid, true }
}

func peekFact(t *testing.T, q *factsq.Queue) agentapi.FactItem {
	t.Helper()
	_, data, ok, err := q.Peek()
	if err != nil || !ok {
		t.Fatalf("peek ok=%v err=%v", ok, err)
	}
	var body agentapi.PostFactsRequest
	if err := json.Unmarshal(data, &body); err != nil {
		t.Fatal(err)
	}
	for _, f := range body.Facts {
		if f.Kind == agentapi.FgSample {
			return f
		}
	}
	t.Fatalf("no fg.sample in %s", data)
	return agentapi.FactItem{}
}

func TestHandler_HappyPath(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1-5-21-1"))
	err := h.OnMessage(context.Background(), 3, fgMsg(map[string]any{
		"exe": "notepad.exe", "path": `C:\Windows\notepad.exe`, "pid": 42,
		"title": "hi", "idle_s": 3,
		"session_id": "999", "user_sid": "S-1-5-99", // must be ignored
	}))
	if err != nil {
		t.Fatal(err)
	}
	f := peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "notepad.exe" {
		t.Fatalf("%+v", f.Data)
	}
	if f.Data.SessionId == nil || *f.Data.SessionId != "3" {
		t.Fatalf("session_id from payload leaked: %+v", f.Data)
	}
	if f.UserSid == nil || *f.UserSid != "S-1-5-21-1" {
		t.Fatalf("user_sid=%v", f.UserSid)
	}
	if f.Data.IdleS == nil || *f.Data.IdleS != 3 {
		t.Fatalf("idle=%v", f.Data.IdleS)
	}
	if f.DurS < 1 {
		t.Fatalf("dur_s=%d", f.DurS)
	}
}

func TestHandler_ValidationMatrix(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		payload any
		wantOK  bool
	}{
		{"exe_empty", map[string]any{"exe": "", "pid": 0, "title": "", "idle_s": 0}, true},
		{"exe_255", map[string]any{"exe": strings.Repeat("a", 255), "pid": 1, "title": "", "idle_s": 0}, true},
		{"exe_256", map[string]any{"exe": strings.Repeat("a", 256), "pid": 1, "title": "", "idle_s": 0}, true},
		{"exe_261", map[string]any{"exe": strings.Repeat("a", 261), "pid": 1, "title": "", "idle_s": 0}, false},
		{"exe_sep_slash", map[string]any{"exe": "a/b.exe", "pid": 1, "title": "", "idle_s": 0}, false},
		{"exe_sep_backslash", map[string]any{"exe": `a\b.exe`, "pid": 1, "title": "", "idle_s": 0}, false},
		{"path_over", map[string]any{"exe": "a.exe", "path": strings.Repeat("p", 1025), "pid": 1, "title": "", "idle_s": 0}, false},
		{"pid_neg", map[string]any{"exe": "a.exe", "pid": -1, "title": "", "idle_s": 0}, false},
		{"pid_0", map[string]any{"exe": "", "pid": 0, "title": "", "idle_s": 0}, true},
		{"pid_max", map[string]any{"exe": "a.exe", "pid": math.MaxInt32, "title": "", "idle_s": 0}, true},
		{"idle_neg", map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": -1}, false},
		{"idle_0", map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": 0}, true},
		{"idle_max", map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": math.MaxInt32}, true},
		{"idle_over_clamp", map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": float64(math.MaxInt32) + 10}, true},
		{"invalid_utf8_exe", json.RawMessage(`{"exe":"\xff","pid":1,"title":"","idle_s":0}`), false},
		{"wrong_type_pid", map[string]any{"exe": "a.exe", "pid": true, "title": "", "idle_s": 0}, false},
		{"wrong_type_idle", map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": "x"}, false},
		{"extra_ignored", map[string]any{"exe": "a.exe", "pid": 1, "title": "t", "idle_s": 0, "extra": 1}, true},
		{"title_300_trunc", map[string]any{"exe": "a.exe", "pid": 1, "title": strings.Repeat("あ", 300), "idle_s": 0}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q := openQueue(t)
			clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
			h := newHandler(t, q, clock, identityOK("S-1-5-21-1"))
			var msg ipc.Message
			switch p := tc.payload.(type) {
			case json.RawMessage:
				msg = ipc.NewMsg(sessionfg.MsgType, p)
			default:
				msg = fgMsg(p)
			}
			if err := h.OnMessage(context.Background(), 1, msg); err != nil {
				t.Fatal(err)
			}
			_, _, ok, err := q.Peek()
			if err != nil {
				t.Fatal(err)
			}
			if ok != tc.wantOK {
				t.Fatalf("enqueued=%v want %v", ok, tc.wantOK)
			}
			if ok && tc.name == "title_300_trunc" {
				f := peekFact(t, q)
				if f.Data.Title == nil || utf8.RuneCountInString(*f.Data.Title) != store.FactTitleMaxLen {
					t.Fatalf("title runes=%v", f.Data.Title)
				}
			}
			if ok && tc.name == "idle_over_clamp" {
				f := peekFact(t, q)
				if f.Data.IdleS == nil || *f.Data.IdleS != math.MaxInt32 {
					t.Fatalf("idle=%v", f.Data.IdleS)
				}
			}
		})
	}
}

func TestHandler_RateLimit(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1-5-21-1"))
	payload := map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": 0}
	for i := 0; i < 1000; i++ {
		if err := h.OnMessage(context.Background(), 1, fgMsg(payload)); err != nil {
			t.Fatal(err)
		}
	}
	// Drain queue — exactly one batch.
	n := 0
	for {
		seq, _, ok, err := q.Peek()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		n++
		if err := q.Ack(seq); err != nil {
			t.Fatal(err)
		}
	}
	if n != 1 {
		t.Fatalf("batches=%d want 1", n)
	}
	clock.advance(15 * time.Second)
	if err := h.OnMessage(context.Background(), 1, fgMsg(payload)); err != nil {
		t.Fatal(err)
	}
	_, _, ok, err := q.Peek()
	if err != nil || !ok {
		t.Fatalf("second interval sample missing ok=%v err=%v", ok, err)
	}
}

func TestHandler_RateLimit_PerSessionIndependent(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	ids := map[uint32]string{1: "S-1", 2: "S-2"}
	h := newHandler(t, q, clock, func(id uint32) (string, bool) {
		s, ok := ids[id]
		return s, ok
	})
	payload := map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": 0}
	_ = h.OnMessage(context.Background(), 1, fgMsg(payload))
	_ = h.OnMessage(context.Background(), 2, fgMsg(payload))
	n := 0
	for {
		seq, data, ok, err := q.Peek()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		n++
		var body agentapi.PostFactsRequest
		_ = json.Unmarshal(data, &body)
		_ = q.Ack(seq)
	}
	if n != 2 {
		t.Fatalf("batches=%d want 2", n)
	}
}

func TestHandler_AttributionAndUnverified(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	connected := map[uint32]string{1: "S-1", 2: "S-2"}
	h := newHandler(t, q, clock, func(id uint32) (string, bool) {
		s, ok := connected[id]
		return s, ok
	})
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{"exe": "one.exe", "pid": 1, "title": "", "idle_s": 0}))
	clock.advance(time.Second) // still within rate limit for sess1; sess2 fresh
	_ = h.OnMessage(context.Background(), 2, fgMsg(map[string]any{"exe": "two.exe", "pid": 2, "title": "", "idle_s": 0}))
	_ = h.OnMessage(context.Background(), 99, fgMsg(map[string]any{"exe": "evil.exe", "pid": 3, "title": "", "idle_s": 0}))

	seen := map[string]string{}
	for {
		seq, data, ok, err := q.Peek()
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			break
		}
		var body agentapi.PostFactsRequest
		_ = json.Unmarshal(data, &body)
		for _, f := range body.Facts {
			if f.Kind != agentapi.FgSample {
				continue
			}
			seen[*f.Data.SessionId] = *f.Data.Exe
			if f.UserSid == nil {
				t.Fatal("missing user_sid")
			}
		}
		_ = q.Ack(seq)
	}
	if seen["1"] != "one.exe" || seen["2"] != "two.exe" {
		t.Fatalf("%v", seen)
	}
	if _, ok := seen["99"]; ok {
		t.Fatal("unverified session accepted")
	}
}

func TestHandler_NoAgentConnected(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, func(uint32) (string, bool) { return "", false })
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": 0}))
	_, _, ok, err := q.Peek()
	if err != nil || ok {
		t.Fatalf("queue changed ok=%v err=%v", ok, err)
	}
}

func TestHandler_DurSAfterGap(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1"))
	payload := map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": 0}
	_ = h.OnMessage(context.Background(), 1, fgMsg(payload))
	seq, _, ok, _ := q.Peek()
	if !ok {
		t.Fatal("missing first")
	}
	_ = q.Ack(seq)

	// Gap > 2×interval → dur_s resets to interval (15).
	clock.advance(10 * time.Minute)
	_ = h.OnMessage(context.Background(), 1, fgMsg(payload))
	f := peekFact(t, q)
	if f.DurS != 15 {
		t.Fatalf("dur_s=%d want 15 after gap", f.DurS)
	}
}

func TestHandler_LockUnlockNoStale(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1"))
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "notepad.exe", "pid": 1, "title": "n", "idle_s": 0,
	}))
	seq, _, _, _ := q.Peek()
	_ = q.Ack(seq)

	clock.advance(15 * time.Second)
	// Lock: empty sample.
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "", "pid": 0, "title": "", "idle_s": 60,
	}))
	f := peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "" {
		t.Fatalf("locked sample must be empty: %+v", f.Data)
	}
	seq, _, _, _ = q.Peek()
	_ = q.Ack(seq)

	clock.advance(15 * time.Second)
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "calc.exe", "pid": 2, "title": "c", "idle_s": 0,
	}))
	f = peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "calc.exe" {
		t.Fatalf("after unlock got %+v", f.Data)
	}
}

func TestHandler_IdleSRawStored(t *testing.T) {
	t.Parallel()
	for _, idle := range []int32{0, 3, 3600, math.MaxInt32} {
		q := openQueue(t)
		clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
		h := newHandler(t, q, clock, identityOK("S-1"))
		_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
			"exe": "a.exe", "pid": 1, "title": "", "idle_s": idle,
		}))
		f := peekFact(t, q)
		if f.Data.IdleS == nil || *f.Data.IdleS != idle {
			t.Fatalf("idle=%v want %d", f.Data.IdleS, idle)
		}
		_ = filepath.Separator // silence unused on some platforms
	}
}

func TestHandler_ResetClearsState(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1"))
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{"exe": "a.exe", "pid": 1, "title": "", "idle_s": 0}))
	seq, _, _, _ := q.Peek()
	_ = q.Ack(seq)
	h.Reset()
	// Immediately after reset, rate limit is clear.
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{"exe": "b.exe", "pid": 2, "title": "", "idle_s": 0}))
	f := peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "b.exe" {
		t.Fatalf("%+v", f.Data)
	}
}

type stubLookup struct {
	hashCalls int
	pubCalls  int
	hash      string
	pub       string
	hashErr   error
	pubErr    error
}

func (s *stubLookup) FileIdent(path string) (fileident.Ident, error) {
	st, err := os.Stat(path)
	if err != nil {
		return fileident.Ident{}, err
	}
	return fileident.Ident{Size: st.Size(), ModTime: st.ModTime()}, nil
}

func (s *stubLookup) FileSHA256(context.Context, string) (string, error) {
	s.hashCalls++
	return s.hash, s.hashErr
}

func (s *stubLookup) FilePublisher(context.Context, string) (string, error) {
	s.pubCalls++
	return s.pub, s.pubErr
}

func TestHandler_EnrichmentCacheAndSoftFail(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "game.exe")
	if err := os.WriteFile(path, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	hash := "0x" + strings.Repeat("ab", 32)
	lk := &stubLookup{hash: hash, pub: "CN=Vendor"}
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1-5-21-1"))
	h.Ident = &fileident.Cache{Lookup: lk}

	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "game.exe", "path": path, "pid": 9, "title": "g", "idle_s": 0,
	}))
	f := peekFact(t, q)
	if f.Data.Publisher == nil || *f.Data.Publisher != "CN=Vendor" {
		t.Fatalf("publisher=%v", f.Data.Publisher)
	}
	if f.Data.Sha256 == nil || *f.Data.Sha256 != hash {
		t.Fatalf("sha256=%v", f.Data.Sha256)
	}
	seq, _, _, _ := q.Peek()
	_ = q.Ack(seq)

	// Cache hit on second sample (same size/mtime).
	clock.advance(15 * time.Second)
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "game.exe", "path": path, "pid": 9, "title": "g", "idle_s": 0,
	}))
	if lk.hashCalls != 1 || lk.pubCalls != 1 {
		t.Fatalf("cache miss: hashCalls=%d pubCalls=%d", lk.hashCalls, lk.pubCalls)
	}
	seq, _, _, _ = q.Peek()
	_ = q.Ack(seq)

	// Unsigned: empty publisher, still has AppLocker hash; sample not dropped.
	lk.pub = ""
	lk.hash = "0x" + strings.Repeat("cd", 32)
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte("v2-longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, time.Now(), time.Now())
	clock.advance(15 * time.Second)
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "game.exe", "path": path, "pid": 9, "title": "g", "idle_s": 0,
	}))
	f = peekFact(t, q)
	if f.Data.Publisher == nil || *f.Data.Publisher != "" {
		t.Fatalf("unsigned publisher=%v", f.Data.Publisher)
	}
	if f.Data.Sha256 == nil || *f.Data.Sha256 != lk.hash {
		t.Fatalf("unsigned sha256=%v", f.Data.Sha256)
	}
	seq, _, _, _ = q.Peek()
	_ = q.Ack(seq)

	// Vanished file: still enqueue exe sample with empty enrichment.
	gone := filepath.Join(dir, "gone.exe")
	clock.advance(15 * time.Second)
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "gone.exe", "path": gone, "pid": 10, "title": "x", "idle_s": 0,
	}))
	f = peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "gone.exe" {
		t.Fatalf("vanished must not drop sample: %+v", f.Data)
	}
	if f.Data.Publisher == nil || *f.Data.Publisher != "" || f.Data.Sha256 == nil || *f.Data.Sha256 != "" {
		t.Fatalf("vanished enrichment=%+v", f.Data)
	}
	seq, _, _, _ = q.Peek()
	_ = q.Ack(seq)

	// Lookup error (e.g. non-PE / AppLocker unavailable): soft-fail empty sha256.
	// Bump identity so the cache cannot return the previous successful hash.
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte("v3-even-longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, time.Now(), time.Now())
	lk.hashErr = fmt.Errorf("not a pe")
	lk.hash = ""
	lk.pub = ""
	clock.advance(15 * time.Second)
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "game.exe", "path": path, "pid": 11, "title": "g", "idle_s": 0,
	}))
	f = peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "game.exe" {
		t.Fatalf("lookup error must not drop sample: %+v", f.Data)
	}
	if f.Data.Sha256 == nil || *f.Data.Sha256 != "" {
		t.Fatalf("lookup error sha256=%q", *f.Data.Sha256)
	}
}

func TestHandler_EnrichSanitizesAndTimeout(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "app.exe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1-5-21-1"))

	longPub := strings.Repeat("A", 600)
	lk := &stubLookup{hash: "not-a-valid-applocker-hash", pub: longPub}
	h.Ident = &fileident.Cache{Lookup: lk}
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "app.exe", "path": path, "pid": 1, "title": "a", "idle_s": 0,
	}))
	f := peekFact(t, q)
	if f.Data.Publisher == nil || utf8.RuneCountInString(*f.Data.Publisher) != 512 {
		t.Fatalf("publisher runes=%v", f.Data.Publisher)
	}
	if f.Data.Sha256 == nil || *f.Data.Sha256 != "" {
		t.Fatalf("invalid hash must be emptied, got %v", f.Data.Sha256)
	}
	seq, _, _, _ := q.Peek()
	_ = q.Ack(seq)

	slow := &slowLookup{hash: "0x" + strings.Repeat("ef", 32), pub: "CN=Slow"}
	h = newHandler(t, q, clock, identityOK("S-1-5-21-1"))
	h.Ident = &fileident.Cache{Lookup: slow}
	h.EnrichTimeout = 40 * time.Millisecond
	clock.advance(15 * time.Second)
	start := time.Now()
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "app.exe", "path": path, "pid": 1, "title": "a", "idle_s": 0,
	}))
	if time.Since(start) > 2*time.Second {
		t.Fatalf("enrich blocked too long: %s", time.Since(start))
	}
	f = peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "app.exe" {
		t.Fatalf("timeout must not drop sample: %+v", f.Data)
	}
	if f.Data.Publisher == nil || *f.Data.Publisher != "" || f.Data.Sha256 == nil || *f.Data.Sha256 != "" {
		t.Fatalf("timeout enrichment=%+v", f.Data)
	}
	seq, _, _, _ = q.Peek()
	_ = q.Ack(seq)

	hang := &hangIdentLookup{block: make(chan struct{})}
	t.Cleanup(func() { close(hang.block) })
	h = newHandler(t, q, clock, identityOK("S-1-5-21-1"))
	h.Ident = &fileident.Cache{Lookup: hang}
	h.EnrichTimeout = 40 * time.Millisecond
	clock.advance(15 * time.Second)
	start = time.Now()
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "app.exe", "path": path, "pid": 1, "title": "a", "idle_s": 0,
	}))
	if time.Since(start) > 2*time.Second {
		t.Fatalf("hung FileIdent blocked enrich: %s", time.Since(start))
	}
	f = peekFact(t, q)
	if f.Data.Exe == nil || *f.Data.Exe != "app.exe" {
		t.Fatalf("hung ident must not drop sample: %+v", f.Data)
	}
	if f.Data.Publisher == nil || *f.Data.Publisher != "" || f.Data.Sha256 == nil || *f.Data.Sha256 != "" {
		t.Fatalf("hung ident enrichment=%+v", f.Data)
	}
	seq, _, _, _ = q.Peek()
	_ = q.Ack(seq)

	partial := &partialLookup{hash: "0x" + strings.Repeat("aa", 32), pub: "CN=Ready"}
	h = newHandler(t, q, clock, identityOK("S-1-5-21-1"))
	h.Ident = &fileident.Cache{Lookup: partial}
	h.EnrichTimeout = 40 * time.Millisecond
	clock.advance(15 * time.Second)
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "app.exe", "path": path, "pid": 1, "title": "a", "idle_s": 0,
	}))
	f = peekFact(t, q)
	if f.Data.Publisher == nil || *f.Data.Publisher != "CN=Ready" {
		t.Fatalf("completed publisher must be kept on hash timeout: %+v", f.Data)
	}
	if f.Data.Sha256 == nil || *f.Data.Sha256 != "" {
		t.Fatalf("timed-out hash must be empty: %+v", f.Data)
	}
}

type slowLookup struct {
	hash string
	pub  string
}

func (s *slowLookup) FileIdent(path string) (fileident.Ident, error) {
	st, err := os.Stat(path)
	if err != nil {
		return fileident.Ident{}, err
	}
	return fileident.Ident{Size: st.Size(), ModTime: st.ModTime()}, nil
}

func (s *slowLookup) FileSHA256(ctx context.Context, _ string) (string, error) {
	<-ctx.Done()
	return s.hash, ctx.Err()
}

func (s *slowLookup) FilePublisher(ctx context.Context, _ string) (string, error) {
	<-ctx.Done()
	return s.pub, ctx.Err()
}

type hangIdentLookup struct {
	block chan struct{}
}

func (h *hangIdentLookup) FileIdent(string) (fileident.Ident, error) {
	<-h.block
	return fileident.Ident{}, os.ErrNotExist
}

func (h *hangIdentLookup) FileSHA256(context.Context, string) (string, error) {
	return "", os.ErrNotExist
}

func (h *hangIdentLookup) FilePublisher(context.Context, string) (string, error) {
	return "", os.ErrNotExist
}

type partialLookup struct {
	hash string
	pub  string
}

func (p *partialLookup) FileIdent(path string) (fileident.Ident, error) {
	st, err := os.Stat(path)
	if err != nil {
		return fileident.Ident{}, err
	}
	return fileident.Ident{Size: st.Size(), ModTime: st.ModTime()}, nil
}

func (p *partialLookup) FileSHA256(ctx context.Context, _ string) (string, error) {
	<-ctx.Done()
	return p.hash, ctx.Err()
}

func (p *partialLookup) FilePublisher(context.Context, string) (string, error) {
	return p.pub, nil
}
