//go:build !windows

package ipc

import "io"

// bytesAvailable: non-Windows fakes (net.Pipe) have no PeekNamedPipe. Return 0
// so the client I/O loop waits on the write queue / short timer; concurrent
// Read+Write is safe on net.Pipe, but we still serialize for one code path.
// A 0 result means "do not block on Read yet" — the loop uses a short sleep
// and drains pending writes first. For tests that need prompt read handling,
// data sitting in the pipe is picked up on the next poll after a write cycle.
func bytesAvailable(io.ReadWriteCloser) (int, error) { return 0, nil }
