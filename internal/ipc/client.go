package ipc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

// errDropAfterHandshake marks a clean post-handshake disconnect so backoff resets.
var errDropAfterHandshake = errors.New("ipc: drop after handshake")

// Client is the session-agent IPC client: dial, hello, reconnect with backoff.
type Client struct {
	cfg ClientConfig
}

// NewClient returns a session-agent client.
func NewClient(cfg ClientConfig) *Client {
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}
	if cfg.Protocol == 0 {
		cfg.Protocol = ProtocolVersion
	}
	if cfg.Dial == nil {
		cfg.Dial = DefaultDial
	}
	if cfg.AgentVersion == "" {
		cfg.AgentVersion = "unknown"
	}
	if cfg.PID == 0 {
		cfg.PID = pidU32(os.Getpid())
	}
	return &Client{cfg: cfg}
}

// pidU32 converts an OS pid to uint32 with an explicit bounds check.
func pidU32(pid int) uint32 {
	if pid < 0 {
		return 0
	}
	const maxUint32 = 1<<32 - 1
	if pid > maxUint32 {
		return maxUint32
	}
	return uint32(pid)
}

// Run dials and maintains a connection until ctx is cancelled.
func (c *Client) Run(ctx context.Context) error {
	var bo ReconnectBackoff
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := c.session(ctx)
		if err == nil || errors.Is(err, context.Canceled) {
			return ctx.Err()
		}
		if errors.Is(err, errDropAfterHandshake) {
			bo.Reset()
		}
		c.cfg.Log("ipc: client session ended: %v", err)
		delay := bo.Next()
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) session(ctx context.Context) error {
	stream, err := c.cfg.Dial(ctx, c.cfg.SessionID)
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()

	conn := NewConn(stream)
	hello := NewHello(c.cfg.Protocol, c.cfg.AgentVersion, c.cfg.SessionID, c.cfg.PID)
	if err := conn.WriteMessage(hello); err != nil {
		return err
	}
	if c.cfg.AfterHello != nil {
		if err := c.cfg.AfterHello(conn); err != nil {
			return err
		}
	}
	ack, err := conn.ReadMessage()
	if err != nil {
		return err
	}
	switch ack.Type {
	case TypeReject:
		return fmt.Errorf("ipc: rejected: %s (%s)", ack.Code, ack.Message)
	case TypeHelloAck:
		if c.cfg.OnAck != nil {
			c.cfg.OnAck(ack)
		}
	default:
		return fmt.Errorf("ipc: expected hello_ack, got %q", ack.Type)
	}

	// Windows synchronous named pipes deadlock on concurrent Read+Write on the
	// same handle. Serialize all I/O there. net.Pipe (tests) is fine concurrent.
	if runtime.GOOS == "windows" {
		return c.postHandshakeSerialized(ctx, conn, stream, ack)
	}
	return c.postHandshakeConcurrent(ctx, conn, ack)
}

func (c *Client) postHandshakeConcurrent(ctx context.Context, conn *Conn, ack Message) error {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	if c.cfg.AfterAck != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := c.cfg.AfterAck(sessionCtx, conn.WriteMessage, ack)
			if err != nil && !errors.Is(err, context.Canceled) {
				select {
				case errCh <- err:
				default:
				}
			}
			cancel()
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		err := c.readLoop(sessionCtx, conn)
		if err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
		cancel()
	}()

	wg.Wait()
	select {
	case err := <-errCh:
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return context.Canceled
		}
		return err
	default:
		return sessionCtx.Err()
	}
}

func (c *Client) postHandshakeSerialized(ctx context.Context, conn *Conn, stream io.ReadWriteCloser, ack Message) error {
	sessionCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	writeCh := make(chan Message, 8)
	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	send := func(m Message) error {
		select {
		case <-sessionCtx.Done():
			return sessionCtx.Err()
		case writeCh <- m:
			return nil
		}
	}

	if c.cfg.AfterAck != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := c.cfg.AfterAck(sessionCtx, send, ack)
			if err != nil && !errors.Is(err, context.Canceled) {
				select {
				case errCh <- err:
				default:
				}
			}
			cancel()
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		err := c.ioLoopSerialized(sessionCtx, conn, stream, writeCh)
		if err != nil {
			select {
			case errCh <- err:
			default:
			}
		}
		cancel()
	}()

	wg.Wait()
	select {
	case err := <-errCh:
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return context.Canceled
		}
		return err
	default:
		return sessionCtx.Err()
	}
}

func (c *Client) ioLoopSerialized(ctx context.Context, conn *Conn, stream io.ReadWriteCloser, writeCh <-chan Message) error {
	poll := 50 * time.Millisecond
	for {
		if err := ctx.Err(); err != nil {
			return context.Canceled
		}

		select {
		case m := <-writeCh:
			if err := conn.WriteMessage(m); err != nil {
				return fmt.Errorf("%w: %v", errDropAfterHandshake, err)
			}
			continue
		default:
		}

		n, err := bytesAvailable(stream)
		if err != nil {
			return fmt.Errorf("%w: %v", errDropAfterHandshake, err)
		}
		if n > 0 {
			msg, err := conn.ReadMessage()
			if err != nil {
				if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
					return context.Canceled
				}
				return fmt.Errorf("%w: %v", errDropAfterHandshake, err)
			}
			if msg.Type == TypePing {
				if err := conn.WriteMessage(NewPong()); err != nil {
					return fmt.Errorf("%w: %v", errDropAfterHandshake, err)
				}
			}
			continue
		}

		select {
		case <-ctx.Done():
			return context.Canceled
		case m := <-writeCh:
			if err := conn.WriteMessage(m); err != nil {
				return fmt.Errorf("%w: %v", errDropAfterHandshake, err)
			}
		case <-time.After(poll):
		}
	}
}

func (c *Client) readLoop(ctx context.Context, conn *Conn) error {
	for {
		msg, err := readMessageContext(ctx, conn)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return context.Canceled
			}
			return fmt.Errorf("%w: %v", errDropAfterHandshake, err)
		}
		switch msg.Type {
		case TypePing:
			if err := conn.WriteMessage(NewPong()); err != nil {
				return fmt.Errorf("%w: %v", errDropAfterHandshake, err)
			}
		default:
			// Session agent ignores unknown server messages.
		}
	}
}

// DefaultDial is set by platform files.
var DefaultDial DialFunc = dialUnsupported

func dialUnsupported(context.Context, uint32) (io.ReadWriteCloser, error) {
	return nil, fmt.Errorf("ipc: dial not available on this platform")
}
