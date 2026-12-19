//go:build !windows

package fileident

import (
	"context"
	"fmt"
	"os"
)

// Platform stubs AppLocker / Authenticode lookups off Windows.
type Platform struct{}

// FileIdent implements Lookup via os.Stat.
func (Platform) FileIdent(path string) (Ident, error) {
	st, err := os.Stat(path)
	if err != nil {
		return Ident{}, err
	}
	return Ident{Size: st.Size(), ModTime: st.ModTime()}, nil
}

// FileSHA256 is unavailable off Windows.
func (Platform) FileSHA256(context.Context, string) (string, error) {
	return "", fmt.Errorf("fileident: AppLocker SHA256 is not available on this OS")
}

// FilePublisher is unavailable off Windows.
func (Platform) FilePublisher(context.Context, string) (string, error) {
	return "", fmt.Errorf("fileident: Authenticode publisher is not available on this OS")
}

// Default returns the platform Lookup.
func Default() Lookup { return Platform{} }
