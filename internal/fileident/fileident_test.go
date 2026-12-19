package fileident_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/fileident"
)

type countingLookup struct {
	hashCalls atomic.Int32
	pubCalls  atomic.Int32
	hash      string
	pub       string
	hashErr   error
	pubErr    error
}

func (c *countingLookup) FileIdent(path string) (fileident.Ident, error) {
	st, err := os.Stat(path)
	if err != nil {
		return fileident.Ident{}, err
	}
	return fileident.Ident{Size: st.Size(), ModTime: st.ModTime()}, nil
}

func (c *countingLookup) FileSHA256(context.Context, string) (string, error) {
	c.hashCalls.Add(1)
	return c.hash, c.hashErr
}

func (c *countingLookup) FilePublisher(context.Context, string) (string, error) {
	c.pubCalls.Add(1)
	return c.pub, c.pubErr
}

func TestCache_HitAvoidsRedundantCalls(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "a.exe")
	if err := os.WriteFile(path, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	lk := &countingLookup{
		hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		pub:  "CN=Test",
	}
	c := &fileident.Cache{Lookup: lk}

	ctx := context.Background()
	h1, err := c.SHA256(ctx, path)
	if err != nil || h1 != lk.hash {
		t.Fatalf("hash1=%q err=%v", h1, err)
	}
	p1, err := c.Publisher(ctx, path)
	if err != nil || p1 != "CN=Test" {
		t.Fatalf("pub1=%q err=%v", p1, err)
	}
	h2, err := c.SHA256(ctx, path)
	if err != nil || h2 != lk.hash {
		t.Fatalf("hash2=%q err=%v", h2, err)
	}
	p2, err := c.Publisher(ctx, path)
	if err != nil || p2 != "CN=Test" {
		t.Fatalf("pub2=%q err=%v", p2, err)
	}
	if lk.hashCalls.Load() != 1 {
		t.Fatalf("hashCalls=%d want 1", lk.hashCalls.Load())
	}
	if lk.pubCalls.Load() != 1 {
		t.Fatalf("pubCalls=%d want 1", lk.pubCalls.Load())
	}
}

func TestCache_InvalidateOnSizeOrMtime(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "b.exe")
	if err := os.WriteFile(path, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	lk := &countingLookup{
		hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		pub:  "CN=Old",
	}
	c := &fileident.Cache{Lookup: lk}
	ctx := context.Background()
	if _, err := c.SHA256(ctx, path); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Publisher(ctx, path); err != nil {
		t.Fatal(err)
	}

	// Change content (size) and bump mtime.
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(path, []byte("v2-longer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	lk.hash = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	lk.pub = "CN=New"

	h, err := c.SHA256(ctx, path)
	if err != nil || h != lk.hash {
		t.Fatalf("hash after change=%q err=%v", h, err)
	}
	p, err := c.Publisher(ctx, path)
	if err != nil || p != "CN=New" {
		t.Fatalf("pub after change=%q err=%v", p, err)
	}
	if lk.hashCalls.Load() != 2 {
		t.Fatalf("hashCalls=%d want 2", lk.hashCalls.Load())
	}
	if lk.pubCalls.Load() != 2 {
		t.Fatalf("pubCalls=%d want 2", lk.pubCalls.Load())
	}
}

func TestCache_MissingFile(t *testing.T) {
	t.Parallel()
	lk := &countingLookup{hash: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}
	c := &fileident.Cache{Lookup: lk}
	_, err := c.SHA256(context.Background(), filepath.Join(t.TempDir(), "gone.exe"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
	if lk.hashCalls.Load() != 0 {
		t.Fatalf("must not call FileSHA256 when Stat fails; calls=%d", lk.hashCalls.Load())
	}
}

func TestCache_FileIdentHonorsContext(t *testing.T) {
	t.Parallel()
	block := make(chan struct{})
	t.Cleanup(func() { close(block) })
	lk := &hangIdentLookup{block: block}
	c := &fileident.Cache{Lookup: lk}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := c.SHA256(ctx, `C:\hang.exe`)
	if err == nil {
		t.Fatal("expected timeout")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("FileIdent ignored context: %s", time.Since(start))
	}
}

type hangIdentLookup struct {
	block chan struct{}
}

func (h *hangIdentLookup) FileIdent(string) (fileident.Ident, error) {
	<-h.block
	return fileident.Ident{}, fmt.Errorf("unblocked")
}

func (h *hangIdentLookup) FileSHA256(context.Context, string) (string, error) {
	return "", fmt.Errorf("unused")
}

func (h *hangIdentLookup) FilePublisher(context.Context, string) (string, error) {
	return "", fmt.Errorf("unused")
}

func TestCache_LookupErrorPropagates(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "c.exe")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	lk := &countingLookup{hashErr: fmt.Errorf("boom")}
	c := &fileident.Cache{Lookup: lk}
	if _, err := c.SHA256(context.Background(), path); err == nil {
		t.Fatal("expected hash error")
	}
}

func TestParseAppLockerHash(t *testing.T) {
	t.Parallel()
	want := "0xab" + strings.Repeat("cd", 31)
	got, err := fileident.ParseAppLockerHash("WARNING: ignore\n" + want + "\r\n")
	if err != nil || got != want {
		t.Fatalf("got=%q err=%v", got, err)
	}
	got, err = fileident.ParseAppLockerHash(strings.TrimPrefix(want, "0x"))
	if err != nil || got != want {
		t.Fatalf("bare hex got=%q err=%v", got, err)
	}
	// HashDataString / BitConverter forms used by the Windows lookup script.
	upper := strings.ToUpper(want)
	got, err = fileident.ParseAppLockerHash(upper)
	if err != nil || !strings.EqualFold(got, want) {
		t.Fatalf("upper HashDataString got=%q err=%v", got, err)
	}
	if _, err := fileident.ParseAppLockerHash("not-a-hash"); err == nil {
		t.Fatal("expected error for invalid hash")
	}
	if _, err := fileident.ParseAppLockerHash("0x" + strings.Repeat("zz", 32)); err == nil {
		t.Fatal("expected error for non-hex")
	}
	// Regression (#145): [string]$HashData on a byte[] is not AppLocker hex.
	// Typical cast garbage is short / non-hex and must not be accepted.
	for _, bad := range []string{
		"System.Byte[]",
		"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f",
		strings.Repeat("A", 32), // 32 chars, not 64 hex
	} {
		if _, err := fileident.ParseAppLockerHash(bad); err == nil {
			t.Fatalf("expected reject for HashData cast garbage %q", bad)
		}
	}
}

func TestParsePublisherSubject(t *testing.T) {
	t.Parallel()
	if got := fileident.ParsePublisherSubject(""); got != "" {
		t.Fatalf("unsigned=%q", got)
	}
	if got := fileident.ParsePublisherSubject("  CN=Vendor, O=Example  \r\n"); got != "CN=Vendor, O=Example" {
		t.Fatalf("got=%q", got)
	}
	if got := fileident.ParsePublisherSubject("WARNING: x\nCN=Last\n"); got != "CN=Last" {
		t.Fatalf("last line=%q", got)
	}
}
