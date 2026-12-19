package fileident_test

import (
	"fmt"
	"os"
	"path/filepath"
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

func (c *countingLookup) FileSHA256(string) (string, error) {
	c.hashCalls.Add(1)
	return c.hash, c.hashErr
}

func (c *countingLookup) FilePublisher(string) (string, error) {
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

	h1, err := c.SHA256(path)
	if err != nil || h1 != lk.hash {
		t.Fatalf("hash1=%q err=%v", h1, err)
	}
	p1, err := c.Publisher(path)
	if err != nil || p1 != "CN=Test" {
		t.Fatalf("pub1=%q err=%v", p1, err)
	}
	h2, err := c.SHA256(path)
	if err != nil || h2 != lk.hash {
		t.Fatalf("hash2=%q err=%v", h2, err)
	}
	p2, err := c.Publisher(path)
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
	if _, err := c.SHA256(path); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Publisher(path); err != nil {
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

	h, err := c.SHA256(path)
	if err != nil || h != lk.hash {
		t.Fatalf("hash after change=%q err=%v", h, err)
	}
	p, err := c.Publisher(path)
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
	_, err := c.SHA256(filepath.Join(t.TempDir(), "gone.exe"))
	if err == nil {
		t.Fatal("expected error for missing file")
	}
	if lk.hashCalls.Load() != 0 {
		t.Fatalf("must not call FileSHA256 when Stat fails; calls=%d", lk.hashCalls.Load())
	}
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
	if _, err := c.SHA256(path); err == nil {
		t.Fatal("expected hash error")
	}
}
