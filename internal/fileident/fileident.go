// Package fileident caches AppLocker FileHash Data and Authenticode publisher
// lookups keyed by (path, size, mtime). Used by the Windows service for
// scheduled-block matching and fg.sample enrichment. The reported SHA-256 is
// AppLocker FileHash Data (0x + 64 hex from Get-AppLockerFileInformation),
// not raw file-content SHA-256.
package fileident

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Ident is a cheap on-disk identity for cache keys.
type Ident struct {
	Size    int64
	ModTime time.Time
}

// Lookup obtains AppLocker hash / Authenticode publisher for a path.
// Implementations must never panic on missing files; return an error instead.
type Lookup interface {
	FileIdent(path string) (Ident, error)
	// FileSHA256 returns AppLocker FileHash Data (0x + 64 hex).
	FileSHA256(ctx context.Context, path string) (string, error)
	// FilePublisher returns Authenticode SignerCertificate.Subject, or "".
	FilePublisher(ctx context.Context, path string) (string, error)
}

type entry struct {
	size    int64
	modNano int64
	hash    string
	hasHash bool
	pub     string
	hasPub  bool
}

// Cache memoizes Lookup results while (size, mtime) stay unchanged.
type Cache struct {
	Lookup Lookup

	mu sync.Mutex
	m  map[string]entry
}

// SHA256 returns a cached or freshly looked-up AppLocker FileHash Data.
func (c *Cache) SHA256(ctx context.Context, path string) (string, error) {
	if c == nil || c.Lookup == nil {
		return "", errNoLookup
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	id, err := fileIdentCtx(ctx, c.Lookup, path)
	if err != nil {
		return "", err
	}
	key := cacheKey(path)
	mod := id.ModTime.UnixNano()
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]entry{}
	}
	if ent, ok := c.m[key]; ok && ent.hasHash && ent.size == id.Size && ent.modNano == mod {
		hash := ent.hash
		c.mu.Unlock()
		return hash, nil
	}
	c.mu.Unlock()

	hash, err := c.Lookup.FileSHA256(ctx, path)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.mu.Lock()
	ent := c.m[key]
	if ent.size != id.Size || ent.modNano != mod {
		// Identity changed: drop stale publisher/hash sibling fields.
		ent = entry{}
	}
	ent.size = id.Size
	ent.modNano = mod
	ent.hash = hash
	ent.hasHash = true
	c.m[key] = ent
	c.mu.Unlock()
	return hash, nil
}

// Publisher returns a cached or freshly looked-up Authenticode subject.
func (c *Cache) Publisher(ctx context.Context, path string) (string, error) {
	if c == nil || c.Lookup == nil {
		return "", errNoLookup
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	id, err := fileIdentCtx(ctx, c.Lookup, path)
	if err != nil {
		return "", err
	}
	key := cacheKey(path)
	mod := id.ModTime.UnixNano()
	c.mu.Lock()
	if c.m == nil {
		c.m = map[string]entry{}
	}
	if ent, ok := c.m[key]; ok && ent.hasPub && ent.size == id.Size && ent.modNano == mod {
		pub := ent.pub
		c.mu.Unlock()
		return pub, nil
	}
	c.mu.Unlock()

	pub, err := c.Lookup.FilePublisher(ctx, path)
	if err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	c.mu.Lock()
	ent := c.m[key]
	if ent.size != id.Size || ent.modNano != mod {
		// Identity changed: drop stale publisher/hash sibling fields.
		ent = entry{}
	}
	ent.size = id.Size
	ent.modNano = mod
	ent.pub = pub
	ent.hasPub = true
	c.m[key] = ent
	c.mu.Unlock()
	return pub, nil
}

// Reset clears the cache (e.g. power resume).
func (c *Cache) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.m = map[string]entry{}
	c.mu.Unlock()
}

// fileIdentCtx runs FileIdent and returns as soon as ctx is cancelled, even if
// os.Stat is still blocked (network/UNC paths).
func fileIdentCtx(ctx context.Context, lookup Lookup, path string) (Ident, error) {
	type result struct {
		id  Ident
		err error
	}
	ch := make(chan result, 1)
	go func() {
		id, err := lookup.FileIdent(path)
		ch <- result{id, err}
	}()
	select {
	case r := <-ch:
		return r.id, r.err
	case <-ctx.Done():
		return Ident{}, ctx.Err()
	}
}

func cacheKey(path string) string {
	return strings.ToLower(winCleanPath(path))
}

func winCleanPath(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	return filepath.Clean(p)
}

type staticError string

func (e staticError) Error() string { return string(e) }

const errNoLookup = staticError("fileident: nil lookup")
