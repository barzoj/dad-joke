package fg_test

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/barzoj/dad-joke/gen/go/agentapi"
	"github.com/barzoj/dad-joke/internal/ipc"
	sensorfg "github.com/barzoj/dad-joke/internal/sensor/fg"
	sessionfg "github.com/barzoj/dad-joke/internal/sessionagent/fg"
	"github.com/barzoj/dad-joke/internal/store"
)

type staticFGSource struct {
	sample sessionfg.Sample
}

func (s staticFGSource) Foreground(context.Context) (sessionfg.Sample, error) {
	return s.sample, nil
}

type wallClock struct{}

func (wallClock) Now() time.Time                         { return time.Now() }
func (wallClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

func TestIPC_RoundTripFgSample(t *testing.T) {
	t.Parallel()
	hub := ipc.NewMemHub()
	q := openQueue(t)
	clock := &fakeClock{now: time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)}
	h := sensorfg.New(q, identityOK("S-1-5-21-1"), 15)
	h.Config = testCfg()
	h.Clock = clock
	h.Zone = func(time.Time) (string, int32) { return "UTC", 0 }
	h.Interval = 15 * time.Second
	h.Ident = nil // IPC contract only; Windows enrichment uses real PowerShell lookups

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := &ipc.SessionServer{
		SessionID:       7,
		UserSID:         "S-1-5-21-1",
		ExpectedPID:     1001,
		IntervalSeconds: 15,
		Handler:         h,
		Listen:          hub.Listen,
		Log:             func(string, ...any) {},
	}
	srv.SetExpectedPID(1001)
	go func() { _ = srv.Run(ctx) }()

	src := staticFGSource{sample: sessionfg.Sample{
		Exe: "notepad.exe", Path: `C:\Windows\notepad.exe`, PID: 42,
		Title: strings.Repeat("あ", 300), IdleS: 3600,
	}}
	loop := &sessionfg.Loop{
		Collector: &sessionfg.Collector{Source: src},
		Clock:     wallClock{},
	}
	client := ipc.NewClient(ipc.ClientConfig{
		SessionID:    7,
		PID:          1001,
		AgentVersion: "test",
		Dial: func(ctx context.Context, sid uint32) (io.ReadWriteCloser, error) {
			return hub.DialAs(ctx, sid, ipc.ExpectedClient{PID: 1001, SessionID: 7})
		},
		AfterAck: loop.AfterAck,
		Log:      func(string, ...any) {},
	})
	go func() { _ = client.Run(ctx) }()

	deadline := time.Now().Add(3 * time.Second)
	var fact agentapi.FactItem
	for time.Now().Before(deadline) {
		_, data, ok, err := q.Peek()
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			var body agentapi.PostFactsRequest
			if err := json.Unmarshal(data, &body); err != nil {
				t.Fatal(err)
			}
			for _, f := range body.Facts {
				if f.Kind == agentapi.FgSample {
					fact = f
					goto found
				}
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timeout waiting for fg.sample")
found:
	cancel()
	if fact.Data.Exe == nil || *fact.Data.Exe != "notepad.exe" {
		t.Fatalf("%+v", fact.Data)
	}
	if fact.Data.IdleS == nil || *fact.Data.IdleS != 3600 {
		t.Fatalf("idle=%v", fact.Data.IdleS)
	}
	if fact.Data.Title == nil || utf8.RuneCountInString(*fact.Data.Title) != store.FactTitleMaxLen {
		t.Fatalf("title runes=%v", fact.Data.Title)
	}
	if fact.Data.SessionId == nil || *fact.Data.SessionId != "7" {
		t.Fatalf("session=%v", fact.Data.SessionId)
	}
	if fact.UserSid == nil || *fact.UserSid != "S-1-5-21-1" {
		t.Fatalf("sid=%v", fact.UserSid)
	}
}
