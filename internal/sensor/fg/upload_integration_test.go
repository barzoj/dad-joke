package fg_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/config"
	"github.com/barzoj/dad-joke/internal/factsup"
)

// TestUploader_FgSampleBatchRoundTrip builds a queue via the fg handler and
// uploads through the real factsup loop to a mock AgentAPI (integration #8).
func TestUploader_FgSampleBatchRoundTrip(t *testing.T) {
	t.Parallel()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := newHandler(t, q, clock, identityOK("S-1-5-21-1"))

	// Non-empty exe + idle 3600, empty exe, and ensure both enqueue.
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "notepad.exe", "pid": 1, "title": "n", "idle_s": 3600,
	}))
	clock.advance(15 * time.Second)
	_ = h.OnMessage(context.Background(), 1, fgMsg(map[string]any{
		"exe": "", "pid": 0, "title": "", "idle_s": 10,
	}))

	var mu sync.Mutex
	var bodies [][]byte
	var accepts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/facts" {
			http.NotFound(w, r)
			return
		}
		if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
			http.Error(w, "auth", http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		mu.Lock()
		bodies = append(bodies, append([]byte(nil), raw...))
		mu.Unlock()
		accepts.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted_seq":1,"duplicate":false}`))
	}))
	t.Cleanup(srv.Close)

	cfg := config.WithTestIdentity(config.Default())
	cfg.BackendURL = srv.URL
	cfg.Token = "test-token"
	cfg.SampleIntervalSeconds = 15

	up := &factsup.Loop{
		Config: &cfg,
		Queue:  q,
		Log:    factsup.NopLogger{},
		Clock:  factsup.RealClock{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		_ = up.Run(ctx)
		close(done)
	}()

	deadline := time.Now().Add(4 * time.Second)
	for accepts.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	if accepts.Load() < 2 {
		t.Fatalf("accepts=%d want ≥2", accepts.Load())
	}

	mu.Lock()
	defer mu.Unlock()
	var sawNonEmpty, sawEmpty bool
	for _, b := range bodies {
		var body agentapi.PostFactsRequest
		if err := json.Unmarshal(b, &body); err != nil {
			t.Fatal(err)
		}
		for _, f := range body.Facts {
			if f.Kind != agentapi.FgSample {
				continue
			}
			if f.Data.Exe != nil && *f.Data.Exe == "notepad.exe" {
				sawNonEmpty = true
				if f.Data.IdleS == nil || *f.Data.IdleS != 3600 {
					t.Fatalf("idle=%v", f.Data.IdleS)
				}
			}
			if f.Data.Exe != nil && *f.Data.Exe == "" {
				sawEmpty = true
			}
		}
	}
	if !sawNonEmpty || !sawEmpty {
		t.Fatalf("nonEmpty=%v empty=%v", sawNonEmpty, sawEmpty)
	}
}
