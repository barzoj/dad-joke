//go:build windows

package ipc

import (
	"io"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procPeekNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("PeekNamedPipe")

// bytesAvailable reports how many bytes can be read without blocking.
// Synchronous Windows named pipes deadlock if one goroutine blocks in Read
// while another Writes on the same handle — callers must serialize I/O and
// only Read when this returns > 0 (or use a short poll sleep otherwise).
func bytesAvailable(rwc io.ReadWriteCloser) (int, error) {
	var f *os.File
	switch c := rwc.(type) {
	case *os.File:
		f = c
	case *winPipeConn:
		f = c.File
	default:
		return 0, nil
	}
	if f == nil {
		return 0, nil
	}
	var avail uint32
	r1, _, e1 := procPeekNamedPipe.Call(
		f.Fd(),
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&avail)),
		0,
	)
	if r1 == 0 {
		if errno, ok := e1.(syscall.Errno); ok && errno != 0 {
			if errno == windows.ERROR_BROKEN_PIPE || errno == windows.ERROR_NO_DATA {
				return 0, io.EOF
			}
			return 0, errno
		}
		return 0, syscall.EINVAL
	}
	// avail fits int on all supported platforms (pipe buffer ≪ 2GiB).
	const maxAvail = uint32(1<<31 - 1)
	if avail > maxAvail {
		return int(maxAvail), nil
	}
	return int(avail), nil
}
