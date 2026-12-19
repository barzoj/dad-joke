// Package fg validates untrusted session-agent foreground samples and enqueues
// fg.sample facts into the durable queue (T-23). Identity fields come only from
// the verified IPC connection — never from the payload.
package fg

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/factsq"
	"github.com/barzoj/dad-joke/internal/fileident"
	"github.com/barzoj/dad-joke/internal/installer"
	"github.com/barzoj/dad-joke/internal/ipc"
	sessionfg "github.com/barzoj/dad-joke/internal/sessionagent/fg"
	"github.com/barzoj/dad-joke/internal/store"
	"github.com/barzoj/dad-joke/internal/tzmap"
	"github.com/barzoj/dad-joke/internal/usage"
	openapi_types "github.com/oapi-codegen/runtime/types"
)

const (
	pluginID          = "fg"
	maxExeRunes       = 260
	maxPathRunes      = 1024
	maxPublisherRunes = 512
	defaultDurSec     = 60
	factDurMaxSec     = store.FactDurMaxSeconds
	// defaultEnrichTimeout bounds hash+publisher lookups so OnMessage cannot
	// stall the IPC loop past the minimum sample interval (15s).
	defaultEnrichTimeout = 8 * time.Second
)

// BuildEnqueuer stores immutable batch bytes with seq assigned at enqueue.
type BuildEnqueuer interface {
	StreamID() string
	EnqueueBuild(build func(streamID string, seq int64, dropped factsq.Dropped) ([]byte, error)) (seq int64, dropped factsq.Dropped, err error)
}

// Clock abstracts time for tests.
type Clock interface {
	Now() time.Time
}

// RealClock uses the wall clock.
type RealClock struct{}

// Now implements Clock.
func (RealClock) Now() time.Time { return time.Now() }

// Logger is a minimal log sink.
type Logger interface {
	Log(format string, args ...any)
}

// NopLogger discards logs.
type NopLogger struct{}

// Log implements Logger.
func (NopLogger) Log(string, ...any) {}

// IdentityFunc returns the verified user SID for a connected session.
// ok is false when the session has no verified IPC connection.
type IdentityFunc func(sessionID uint32) (userSID string, ok bool)

// rawPayload is the untrusted JSON shape from the session agent.
type rawPayload struct {
	Exe       string          `json:"exe"`
	Path      string          `json:"path"`
	PID       json.Number     `json:"pid"`
	Title     string          `json:"title"`
	IdleS     json.Number     `json:"idle_s"`
	SessionID json.RawMessage `json:"session_id"` // ignored
	UserSID   json.RawMessage `json:"user_sid"`   // ignored
}

type sessionState struct {
	lastAccept time.Time
	prevSample time.Time
}

// Handler implements ipc.Handler for msg_type=fg.sample.
type Handler struct {
	Queue      BuildEnqueuer
	Config     *config.Config
	ConfigPath string
	Identity   IdentityFunc
	Interval   time.Duration // sample interval for rate limit + dur_s
	Clock      Clock
	Zone       func(now time.Time) (iana string, offsetMinutes int32)
	Log        Logger
	// Ident enriches path → AppLocker sha256 + Authenticode publisher.
	// Nil skips enrichment (tests); production wires fileident.Cache.
	Ident *fileident.Cache
	// EnrichTimeout bounds Ident lookups. Zero uses defaultEnrichTimeout.
	EnrichTimeout time.Duration

	mu       sync.Mutex
	sessions map[uint32]*sessionState
}

// New returns a production handler writing under ProgramData\DadJoke\facts.
func New(q BuildEnqueuer, identity IdentityFunc, intervalSec int) *Handler {
	if intervalSec <= 0 {
		intervalSec = config.DefaultSampleIntervalSeconds
	}
	paths := installer.DefaultPaths()
	if q == nil {
		q = &factsq.Queue{Dir: filepath.Join(paths.DataDir, "facts")}
	}
	return &Handler{
		Queue:      q,
		ConfigPath: paths.ConfigPath,
		Identity:   identity,
		Interval:   time.Duration(intervalSec) * time.Second,
		Clock:      RealClock{},
		Zone:       tzmap.Resolve,
		Log:        NopLogger{},
		Ident:      &fileident.Cache{Lookup: fileident.Default()},
		sessions:   make(map[uint32]*sessionState),
	}
}

// Reset clears per-session dur_s / rate-limit state (power resume).
func (h *Handler) Reset() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sessions = make(map[uint32]*sessionState)
	if h.Ident != nil {
		h.Ident.Reset()
	}
}

// OnMessage implements ipc.Handler.
func (h *Handler) OnMessage(ctx context.Context, sessionID uint32, msg ipc.Message) error {
	if msg.Type != ipc.TypeMsg || msg.MsgType != sessionfg.MsgType {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.Identity == nil {
		return nil
	}
	// OnMessage is only invoked from a post-handshake ServeConn, so the
	// connection is already verified. Identity looks up the SID; Connected()
	// must not be required here (avoids dropping under status-lock races).
	userSID, ok := h.Identity(sessionID)
	if !ok {
		// Unknown session / no SID — drop (never fabricate).
		return nil
	}
	parsed, ok := parsePayload(msg.Payload)
	if !ok {
		return nil
	}
	now := h.now()
	dur, accept := h.tryAccept(sessionID, now)
	if !accept {
		return nil
	}
	return h.enqueue(ctx, sessionID, userSID, parsed, dur, now)
}

func (h *Handler) now() time.Time {
	if h.Clock == nil {
		return time.Now()
	}
	return h.Clock.Now()
}

func (h *Handler) tryAccept(sessionID uint32, now time.Time) (dur int32, ok bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.sessions == nil {
		h.sessions = make(map[uint32]*sessionState)
	}
	st := h.sessions[sessionID]
	if st == nil {
		st = &sessionState{}
		h.sessions[sessionID] = st
	}
	interval := h.Interval
	if interval < time.Second {
		interval = time.Duration(defaultDurSec) * time.Second
	}
	// Rate limit: at most one sample per interval per session.
	if !st.lastAccept.IsZero() && now.Sub(st.lastAccept) < interval {
		return 0, false
	}
	dur = nextDur(st, now, interval)
	st.lastAccept = now
	return dur, true
}

func nextDur(st *sessionState, now time.Time, interval time.Duration) int32 {
	intervalSec64 := int64(interval / time.Second)
	if intervalSec64 < 1 {
		intervalSec64 = 1
	}
	if intervalSec64 > int64(factDurMaxSec) {
		intervalSec64 = int64(factDurMaxSec)
	}
	intervalSec := int32(intervalSec64)
	maxDur64 := intervalSec64 * 2
	if maxDur64 > int64(factDurMaxSec) {
		maxDur64 = int64(factDurMaxSec)
	}
	if st.prevSample.IsZero() {
		st.prevSample = now
		return intervalSec
	}
	delta := now.Sub(st.prevSample)
	if delta > 2*interval || delta < 0 {
		st.prevSample = now
		return intervalSec
	}
	st.prevSample = now
	sec64 := int64(delta / time.Second)
	if sec64 < 1 {
		sec64 = 1
	}
	if sec64 > maxDur64 {
		sec64 = maxDur64
	}
	return int32(sec64)
}

type accepted struct {
	Exe   string
	Path  string
	PID   int32
	Title string
	IdleS int32
}

func parsePayload(raw json.RawMessage) (accepted, bool) {
	if len(raw) == 0 {
		return accepted{}, false
	}
	// Decode with UseNumber so wrong types (bool/object) fail cleanly.
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var m map[string]json.RawMessage
	if err := dec.Decode(&m); err != nil {
		return accepted{}, false
	}
	var p rawPayload
	if v, ok := m["exe"]; ok {
		if err := json.Unmarshal(v, &p.Exe); err != nil {
			return accepted{}, false
		}
	}
	if v, ok := m["path"]; ok {
		if err := json.Unmarshal(v, &p.Path); err != nil {
			return accepted{}, false
		}
	}
	if v, ok := m["title"]; ok {
		if err := json.Unmarshal(v, &p.Title); err != nil {
			return accepted{}, false
		}
	}
	if v, ok := m["pid"]; ok {
		var num json.Number
		if err := json.Unmarshal(v, &num); err != nil {
			return accepted{}, false
		}
		p.PID = num
	}
	if v, ok := m["idle_s"]; ok {
		var num json.Number
		if err := json.Unmarshal(v, &num); err != nil {
			return accepted{}, false
		}
		p.IdleS = num
	}
	// session_id / user_sid deliberately ignored even if present.

	if !utf8.ValidString(p.Exe) || !utf8.ValidString(p.Path) || !utf8.ValidString(p.Title) {
		return accepted{}, false
	}
	exe := strings.TrimSpace(p.Exe)
	if strings.ContainsAny(exe, `/\`) {
		return accepted{}, false
	}
	if utf8.RuneCountInString(exe) > maxExeRunes {
		return accepted{}, false
	}
	path := strings.TrimSpace(p.Path)
	if utf8.RuneCountInString(path) > maxPathRunes {
		return accepted{}, false
	}
	title := sessionfg.SanitizeTitle(p.Title)
	trunc, err := usage.TruncateRunes(title, store.FactTitleMaxLen)
	if err != nil {
		return accepted{}, false
	}
	title = trunc

	pid, ok := parseNonNegInt32(p.PID, true)
	if !ok {
		return accepted{}, false
	}
	idle, ok := parseIdle(p.IdleS)
	if !ok {
		return accepted{}, false
	}
	return accepted{Exe: exe, Path: path, PID: pid, Title: title, IdleS: idle}, true
}

func parseNonNegInt32(n json.Number, required bool) (int32, bool) {
	if n == "" {
		if required {
			return 0, false
		}
		return 0, true
	}
	i, err := n.Int64()
	if err != nil {
		// Allow float-looking numbers only if whole; else reject.
		f, ferr := n.Float64()
		if ferr != nil || f != math.Trunc(f) || f < 0 || f > math.MaxInt32 {
			return 0, false
		}
		i = int64(f)
	}
	if i < 0 || i > math.MaxInt32 {
		return 0, false
	}
	return int32(i), true
}

func parseIdle(n json.Number) (int32, bool) {
	if n == "" {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil {
		f, ferr := n.Float64()
		if ferr != nil {
			return 0, false
		}
		if f < 0 {
			return 0, false // negative → drop sample
		}
		if f > math.MaxInt32 {
			return math.MaxInt32, true
		}
		i = int64(f)
	}
	if i < 0 {
		return 0, false
	}
	if i > math.MaxInt32 {
		return math.MaxInt32, true
	}
	return int32(i), true
}

func (h *Handler) enqueue(ctx context.Context, sessionID uint32, userSID string, a accepted, dur int32, now time.Time) error {
	if h.Queue == nil {
		return fmt.Errorf("fg: nil queue")
	}
	if h.Zone == nil {
		h.Zone = tzmap.Resolve
	}
	cfg, err := h.loadConfig()
	if err != nil {
		if h.Log != nil {
			h.Log.Log("fg: load config: %v", err)
		}
		return nil
	}
	zone, offset := h.Zone(now)
	var machineID openapi_types.UUID
	if err := machineID.UnmarshalText([]byte(cfg.MachineID)); err != nil {
		return fmt.Errorf("machine_id: %w", err)
	}
	sidStr := strconv.FormatUint(uint64(sessionID), 10)
	exe, path, title := a.Exe, a.Path, a.Title
	pid, idle := a.PID, a.IdleS
	publisher, sha256 := h.enrich(ctx, path)
	_, _, err = h.Queue.EnqueueBuild(func(streamID string, seq int64, dropped factsq.Dropped) ([]byte, error) {
		var stream openapi_types.UUID
		if err := stream.UnmarshalText([]byte(streamID)); err != nil {
			return nil, err
		}
		fact := agentapi.FactItem{
			Ts:     now.UTC(),
			Kind:   agentapi.FgSample,
			Plugin: pluginID,
			DurS:   dur,
			Data: agentapi.FactData{
				Exe:       &exe,
				Pid:       &pid,
				Title:     &title,
				IdleS:     &idle,
				SessionId: &sidStr,
			},
		}
		if path != "" {
			fact.Data.Path = &path
		}
		// Always set when enrichment ran for a path (may be empty for unsigned /
		// unavailable). Omitted when path was empty so legacy basename-only shape stays.
		if path != "" {
			pub, hash := publisher, sha256
			fact.Data.Publisher = &pub
			fact.Data.Sha256 = &hash
		}
		if userSID != "" {
			fact.UserSid = &userSID
		}
		facts := []agentapi.FactItem{fact}
		if dropped.Batches > 0 {
			batches := clampToInt32(dropped.Batches)
			b := dropped.Bytes
			facts = append([]agentapi.FactItem{{
				Ts:     now.UTC(),
				Kind:   agentapi.QueueDropped,
				Plugin: "factsq",
				DurS:   0,
				Data: agentapi.FactData{
					DroppedBatches: &batches,
					DroppedBytes:   &b,
				},
			}}, facts...)
		}
		body := agentapi.PostFactsRequest{
			MachineId:        machineID,
			StreamId:         stream,
			Seq:              seq,
			SentAt:           now.UTC(),
			TimeZone:         zone,
			UtcOffsetMinutes: &offset,
			Facts:            facts,
		}
		return json.Marshal(body)
	})
	return err
}

func clampToInt32(n int) int32 {
	if n < 0 {
		return 0
	}
	if n > math.MaxInt32 {
		return math.MaxInt32
	}
	return int32(n)
}

func (h *Handler) loadConfig() (config.Config, error) {
	if h.Config != nil {
		if err := h.Config.Validate(); err != nil {
			return config.Config{}, err
		}
		return *h.Config, nil
	}
	path := h.ConfigPath
	if path == "" {
		path = installer.DefaultPaths().ConfigPath
	}
	return config.LoadFile(path)
}

// enrich looks up AppLocker FileHash Data and Authenticode publisher for path.
// Missing/vanished files, lookup errors, timeouts, or contract-invalid values
// yield empty strings — never drop the sample.
func (h *Handler) enrich(ctx context.Context, path string) (publisher, sha256 string) {
	path = strings.TrimSpace(path)
	ident := h.Ident
	if path == "" || ident == nil {
		return "", ""
	}
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := h.EnrichTimeout
	if timeout <= 0 {
		timeout = defaultEnrichTimeout
	}
	enrichCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var mu sync.Mutex
	var gotPub, gotHash string
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if pub, err := ident.Publisher(enrichCtx, path); err == nil {
				mu.Lock()
				gotPub = sanitizePublisher(pub)
				mu.Unlock()
			}
		}()
		go func() {
			defer wg.Done()
			if hash, err := ident.SHA256(enrichCtx, path); err == nil {
				mu.Lock()
				gotHash = sanitizeSHA256(hash)
				mu.Unlock()
			}
		}()
		wg.Wait()
	}()
	select {
	case <-done:
	case <-enrichCtx.Done():
	}
	mu.Lock()
	defer mu.Unlock()
	return gotPub, gotHash
}

func sanitizeSHA256(hash string) string {
	hash = strings.TrimSpace(hash)
	if hash == "" || !fileident.ValidAppLockerHash(hash) {
		return ""
	}
	if parsed, err := fileident.ParseAppLockerHash(hash); err == nil {
		return parsed
	}
	return ""
}

func sanitizePublisher(pub string) string {
	pub = strings.TrimSpace(pub)
	if pub == "" || !utf8.ValidString(pub) {
		return ""
	}
	trunc, err := usage.TruncateRunes(pub, maxPublisherRunes)
	if err != nil {
		return ""
	}
	return trunc
}
