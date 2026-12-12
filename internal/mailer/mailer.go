// Package mailer defines pluggable email delivery for password-reset messages.
package mailer

import (
	"context"
	"crypto/tls"
	"fmt"
	"log"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mailer sends a plain-text email.
type Mailer interface {
	Send(ctx context.Context, to, subject, body string) error
}

// Config configures SMTP delivery. Empty Host disables SMTP.
type Config struct {
	Host     string
	Port     int    // default 587
	Username string
	Password string
	From     string
	// TLSMode: "none", "starttls" (default), or "tls" (implicit TLS).
	TLSMode string
}

// TLS modes.
const (
	TLSNone     = "none"
	TLSStartTLS = "starttls"
	TLSImplicit = "tls"
)

// Enabled reports whether SMTP is fully configured enough to send.
func (c Config) Enabled() bool {
	return strings.TrimSpace(c.Host) != "" && strings.TrimSpace(c.From) != ""
}

// NormalizeTLSMode returns a canonical TLS mode (default starttls).
func NormalizeTLSMode(raw string) (string, error) {
	m := strings.ToLower(strings.TrimSpace(raw))
	if m == "" {
		return TLSStartTLS, nil
	}
	switch m {
	case TLSNone, TLSStartTLS, TLSImplicit:
		return m, nil
	default:
		return "", fmt.Errorf("mailer: unknown TLS mode %q (want none|starttls|tls)", raw)
	}
}

// SMTP is a Mailer backed by net/smtp.
type SMTP struct {
	cfg Config
}

// NewSMTP builds an SMTP mailer. cfg.Enabled must be true.
func NewSMTP(cfg Config) (*SMTP, error) {
	if !cfg.Enabled() {
		return nil, fmt.Errorf("mailer: SMTP host and from are required")
	}
	mode, err := NormalizeTLSMode(cfg.TLSMode)
	if err != nil {
		return nil, err
	}
	cfg.TLSMode = mode
	if cfg.Port <= 0 {
		cfg.Port = 587
	}
	cfg.Host = strings.TrimSpace(cfg.Host)
	cfg.From = strings.TrimSpace(cfg.From)
	return &SMTP{cfg: cfg}, nil
}

// Send delivers a plain-text message.
func (s *SMTP) Send(ctx context.Context, to, subject, body string) error {
	to = strings.TrimSpace(to)
	if to == "" {
		return fmt.Errorf("mailer: recipient required")
	}
	msg := []byte(formatMessage(s.cfg.From, to, subject, body))
	addr := net.JoinHostPort(s.cfg.Host, strconv.Itoa(s.cfg.Port))

	dialer := &net.Dialer{}
	if deadline, ok := ctx.Deadline(); ok {
		dialer.Deadline = deadline
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		dialer.Deadline, _ = ctx.Deadline()
	}

	switch s.cfg.TLSMode {
	case TLSImplicit:
		return s.sendImplicitTLS(ctx, dialer, addr, to, msg)
	case TLSNone:
		return s.sendPlain(ctx, dialer, addr, to, msg)
	default: // starttls
		return s.sendStartTLS(ctx, dialer, addr, to, msg)
	}
}

func (s *SMTP) sendPlain(ctx context.Context, dialer *net.Dialer, addr, to string, msg []byte) error {
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("mailer: dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	client, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		return fmt.Errorf("mailer: smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()
	return s.deliver(client, to, msg)
}

func (s *SMTP) sendStartTLS(ctx context.Context, dialer *net.Dialer, addr, to string, msg []byte) error {
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("mailer: dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	client, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		return fmt.Errorf("mailer: smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()
	if ok, _ := client.Extension("STARTTLS"); !ok {
		return fmt.Errorf("mailer: server does not support STARTTLS")
	}
	tlsCfg := &tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12} // #nosec G402 -- ServerName pins hostname
	if err := client.StartTLS(tlsCfg); err != nil {
		return fmt.Errorf("mailer: starttls: %w", err)
	}
	return s.deliver(client, to, msg)
}

func (s *SMTP) sendImplicitTLS(ctx context.Context, dialer *net.Dialer, addr, to string, msg []byte) error {
	tlsCfg := &tls.Config{ServerName: s.cfg.Host, MinVersion: tls.VersionTLS12} // #nosec G402 -- ServerName pins hostname
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	if err != nil {
		return fmt.Errorf("mailer: tls dial: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = ctx
	client, err := smtp.NewClient(conn, s.cfg.Host)
	if err != nil {
		return fmt.Errorf("mailer: smtp client: %w", err)
	}
	defer func() { _ = client.Close() }()
	return s.deliver(client, to, msg)
}

func (s *SMTP) deliver(client *smtp.Client, to string, msg []byte) error {
	if s.cfg.Username != "" {
		auth := smtp.PlainAuth("", s.cfg.Username, s.cfg.Password, s.cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("mailer: auth: %w", err)
		}
	}
	if err := client.Mail(s.cfg.From); err != nil {
		return fmt.Errorf("mailer: MAIL FROM: %w", err)
	}
	if err := client.Rcpt(to); err != nil {
		return fmt.Errorf("mailer: RCPT TO: %w", err)
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("mailer: DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return fmt.Errorf("mailer: write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("mailer: close data: %w", err)
	}
	return client.Quit()
}

func formatMessage(from, to, subject, body string) string {
	var b strings.Builder
	b.WriteString("From: ")
	b.WriteString(from)
	b.WriteString("\r\nTo: ")
	b.WriteString(to)
	b.WriteString("\r\nSubject: ")
	b.WriteString(sanitizeHeader(subject))
	b.WriteString("\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	b.WriteString(body)
	if !strings.HasSuffix(body, "\n") {
		b.WriteString("\r\n")
	}
	return b.String()
}

func sanitizeHeader(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
}

// LogMailer is a dev-only Mailer that logs the message (including reset links).
// Enable only via explicit env; off by default.
type LogMailer struct {
	Log *log.Logger
}

// Send logs the outbound message without delivering it.
func (l LogMailer) Send(_ context.Context, to, subject, body string) error {
	logger := l.Log
	if logger == nil {
		logger = log.Default()
	}
	logger.Printf("mailer(dev-log): to=%s subject=%q body=%q", to, subject, body)
	return nil
}

// RecordingMailer is a test double that records Send calls.
// Send and snapshot helpers are safe for concurrent use.
type RecordingMailer struct {
	mu       sync.Mutex
	Messages []Message
	Err      error
}

// Message is one recorded Send.
type Message struct {
	To      string
	Subject string
	Body    string
}

// Send records the message (or returns Err).
func (r *RecordingMailer) Send(_ context.Context, to, subject, body string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Err != nil {
		return r.Err
	}
	r.Messages = append(r.Messages, Message{To: to, Subject: subject, Body: body})
	return nil
}

// Last returns the most recent message, or ok=false.
func (r *RecordingMailer) Last() (Message, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.Messages) == 0 {
		return Message{}, false
	}
	return r.Messages[len(r.Messages)-1], true
}

// Snapshot returns a copy of recorded messages.
func (r *RecordingMailer) Snapshot() []Message {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Message, len(r.Messages))
	copy(out, r.Messages)
	return out
}

// Reset clears recorded messages (keeps Err).
func (r *RecordingMailer) Reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Messages = nil
}
