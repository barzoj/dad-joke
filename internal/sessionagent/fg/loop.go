package fg

import (
	"context"
	"time"

	"github.com/barzoj/dad-joke/internal/ipc"
)

// Sender writes an IPC message (typically Conn.WriteMessage).
type Sender func(msg ipc.Message) error

// Loop samples the foreground on an interval and sends fg.sample over IPC.
// Interval comes from hello_ack; the loop never reads config.
type Loop struct {
	Collector *Collector
	Clock     Clock
	Log       func(string, ...any)
}

// Run blocks until ctx is cancelled. First sample is taken immediately.
func (l *Loop) Run(ctx context.Context, intervalSec int, send Sender) error {
	if send == nil {
		<-ctx.Done()
		return ctx.Err()
	}
	if l.Clock == nil {
		l.Clock = RealClock{}
	}
	if l.Log == nil {
		l.Log = func(string, ...any) {}
	}
	if l.Collector == nil {
		l.Collector = &Collector{Source: DefaultSource()}
	}
	if intervalSec <= 0 {
		intervalSec = 60
	}
	interval := time.Duration(intervalSec) * time.Second

	sampleOnce := func() {
		s, err := l.Collector.Collect(ctx)
		if err != nil {
			l.Log("fg: collect: %v", err)
			return
		}
		msg, err := NewMsg(s)
		if err != nil {
			l.Log("fg: marshal: %v", err)
			return
		}
		if err := send(msg); err != nil {
			l.Log("fg: send: %v", err)
		}
	}

	sampleOnce()
	for {
		timer := l.Clock.After(interval)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer:
			if err := ctx.Err(); err != nil {
				return err
			}
			sampleOnce()
		}
	}
}

// AfterAck adapts Loop for ipc.ClientConfig.AfterAck. send must only enqueue
// for the client's serialized I/O loop (never write the pipe directly).
func (l *Loop) AfterAck(ctx context.Context, send func(ipc.Message) error, ack ipc.Message) error {
	return l.Run(ctx, ack.IntervalSeconds, send)
}
