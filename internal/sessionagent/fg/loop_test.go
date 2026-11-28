package fg_test

import (
	"context"
	"encoding/json"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/ipc"
	"github.com/barzoj/dad-joke/internal/sessionagent/fg"
)

type stepClock struct {
	mu     sync.Mutex
	now    time.Time
	afters []chan time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *stepClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.afters = append(c.afters, ch)
	_ = d
	return ch
}

func (c *stepClock) tick() {
	c.mu.Lock()
	c.now = c.now.Add(time.Second)
	var ch chan time.Time
	if len(c.afters) > 0 {
		ch = c.afters[0]
		c.afters = c.afters[1:]
	}
	now := c.now
	c.mu.Unlock()
	if ch != nil {
		ch <- now
	}
}

func TestLoop_SendsSamplesAndStops(t *testing.T) {
	t.Parallel()
	clock := &stepClock{now: time.Now()}
	var n atomic.Int32
	src := fakeSource{sample: fg.Sample{Exe: "a.exe", PID: 1, IdleS: 0}}
	loop := &fg.Loop{
		Collector: &fg.Collector{Source: src},
		Clock:     clock,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- loop.Run(ctx, 1, func(msg ipc.Message) error {
			n.Add(1)
			if msg.MsgType != fg.MsgType {
				t.Errorf("msg_type=%s", msg.MsgType)
			}
			var s fg.Sample
			_ = json.Unmarshal(msg.Payload, &s)
			if s.Exe != "a.exe" {
				t.Errorf("%+v", s)
			}
			return nil
		})
	}()
	deadline := time.Now().Add(2 * time.Second)
	for n.Load() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n.Load() < 1 {
		t.Fatal("no initial sample")
	}
	clock.tick()
	deadline = time.Now().Add(2 * time.Second)
	for n.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if n.Load() < 2 {
		t.Fatalf("samples=%d", n.Load())
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("loop did not stop")
	}
}

func TestLoop_NoGoroutineLeakOnRestart(t *testing.T) {
	runtime.GC()
	base := runtime.NumGoroutine()
	for i := 0; i < 5; i++ {
		clock := &stepClock{now: time.Now()}
		loop := &fg.Loop{
			Collector: &fg.Collector{Source: fakeSource{sample: fg.Empty(0)}},
			Clock:     clock,
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() {
			_ = loop.Run(ctx, 1, func(ipc.Message) error { return nil })
			close(done)
		}()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			clock.mu.Lock()
			ready := len(clock.afters) > 0
			clock.mu.Unlock()
			if ready {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("loop hang")
		}
	}
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	got := runtime.NumGoroutine()
	if got > base+5 {
		t.Fatalf("goroutines before=%d after=%d", base, got)
	}
}
