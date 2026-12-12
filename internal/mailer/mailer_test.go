package mailer_test

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/mailer"
)

func TestConfigEnabledAndNormalizeTLS(t *testing.T) {
	t.Parallel()
	if (mailer.Config{}).Enabled() {
		t.Fatal("empty config enabled")
	}
	if !(mailer.Config{Host: "smtp.example", From: "a@example.com"}).Enabled() {
		t.Fatal("expected enabled")
	}
	m, err := mailer.NormalizeTLSMode("")
	if err != nil || m != mailer.TLSStartTLS {
		t.Fatalf("default: %q %v", m, err)
	}
	for _, want := range []string{mailer.TLSNone, mailer.TLSStartTLS, mailer.TLSImplicit} {
		got, err := mailer.NormalizeTLSMode(want)
		if err != nil || got != want {
			t.Fatalf("%s: %q %v", want, got, err)
		}
	}
	if _, err := mailer.NormalizeTLSMode("weird"); err == nil {
		t.Fatal("expected error")
	}
}

func TestNewSMTPValidation(t *testing.T) {
	t.Parallel()
	if _, err := mailer.NewSMTP(mailer.Config{}); err == nil {
		t.Fatal("expected error")
	}
	if _, err := mailer.NewSMTP(mailer.Config{Host: "h", From: "a@b.c", TLSMode: "bad"}); err == nil {
		t.Fatal("expected tls error")
	}
	s, err := mailer.NewSMTP(mailer.Config{Host: "h", From: "a@b.c"})
	if err != nil || s == nil {
		t.Fatalf("new: %v", err)
	}
}

func TestLogAndRecordingMailer(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	lm := mailer.LogMailer{Log: log.New(&buf, "", 0)}
	if err := lm.Send(context.Background(), "to@example.com", "subj", "body-line"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "to@example.com") || !strings.Contains(buf.String(), "body-line") {
		t.Fatalf("log=%q", buf.String())
	}

	rec := &mailer.RecordingMailer{}
	if err := rec.Send(context.Background(), "a@b.c", "S", "B"); err != nil {
		t.Fatal(err)
	}
	msg, ok := rec.Last()
	if !ok || msg.To != "a@b.c" || msg.Subject != "S" || msg.Body != "B" {
		t.Fatalf("%+v", msg)
	}
	if snap := rec.Snapshot(); len(snap) != 1 || snap[0].Body != "B" {
		t.Fatalf("snapshot=%+v", snap)
	}
	rec.Reset()
	if _, ok := rec.Last(); ok {
		t.Fatal("expected empty after Reset")
	}
	rec.Err = io.EOF
	if err := rec.Send(context.Background(), "a@b.c", "S", "B"); err != io.EOF {
		t.Fatalf("err=%v", err)
	}
}

func TestSMTPSendPlain(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		w := bufio.NewWriter(conn)
		r := bufio.NewReader(conn)
		if err := writeLine(w, "220 localhost ESMTP"); err != nil {
			errCh <- err
			return
		}
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				errCh <- err
				return
			}
			upper := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				_ = writeLine(w, "250-localhost")
				_ = writeLine(w, "250 OK")
			case strings.HasPrefix(upper, "MAIL FROM:"):
				_ = writeLine(w, "250 OK")
			case strings.HasPrefix(upper, "RCPT TO:"):
				_ = writeLine(w, "250 OK")
			case upper == "DATA":
				_ = writeLine(w, "354 End data with <CR><LF>.<CR><LF>")
				for {
					l, err := r.ReadString('\n')
					if err != nil {
						errCh <- err
						return
					}
					if strings.TrimRight(l, "\r\n") == "." {
						break
					}
				}
				_ = writeLine(w, "250 OK")
			case upper == "QUIT":
				_ = writeLine(w, "221 Bye")
				errCh <- nil
				return
			default:
				_ = writeLine(w, "250 OK")
			}
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	s, err := mailer.NewSMTP(mailer.Config{
		Host: host, Port: port, From: "from@example.com", TLSMode: mailer.TLSNone,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.Send(ctx, "to@example.com", "Hello\nWorld", "reset link here"); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server: %v", err)
	}
}

func TestSMTPSendRejectsEmptyRecipient(t *testing.T) {
	t.Parallel()
	s, err := mailer.NewSMTP(mailer.Config{Host: "127.0.0.1", Port: 9, From: "a@b.c", TLSMode: mailer.TLSNone})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(context.Background(), "  ", "s", "b"); err == nil {
		t.Fatal("expected recipient error")
	}
}

func TestSMTPStartTLSAndImplicitDialFail(t *testing.T) {
	t.Parallel()
	// Closed port → dial errors exercise starttls / implicit TLS entry paths.
	s1, err := mailer.NewSMTP(mailer.Config{
		Host: "127.0.0.1", Port: 1, From: "a@b.c", TLSMode: mailer.TLSStartTLS,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if err := s1.Send(ctx, "to@example.com", "s", "b"); err == nil {
		t.Fatal("expected starttls dial error")
	}

	s2, err := mailer.NewSMTP(mailer.Config{
		Host: "127.0.0.1", Port: 1, From: "a@b.c", TLSMode: mailer.TLSImplicit,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel2()
	if err := s2.Send(ctx2, "to@example.com", "s", "b"); err == nil {
		t.Fatal("expected implicit tls dial error")
	}
}

func writeLine(w *bufio.Writer, line string) error {
	if _, err := w.WriteString(line + "\r\n"); err != nil {
		return err
	}
	return w.Flush()
}
