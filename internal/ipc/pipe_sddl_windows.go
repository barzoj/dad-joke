//go:build windows && !e2ediag

package ipc

import "golang.org/x/sys/windows"

func capturePipeSDDL(windows.Handle) string { return "" }
