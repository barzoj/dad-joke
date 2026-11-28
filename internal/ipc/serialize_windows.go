//go:build windows

package ipc

import (
	"io"
	"os"
)

// mustSerializePipeIO is true for synchronous Windows named-pipe handles.
// MemHub net.Pipe fakes return false so unit tests keep concurrent I/O.
func mustSerializePipeIO(rwc io.ReadWriteCloser) bool {
	switch rwc.(type) {
	case *os.File, *winPipeConn:
		return true
	default:
		return false
	}
}
