//go:build !windows

package ipc

import "io"

func mustSerializePipeIO(io.ReadWriteCloser) bool { return false }
