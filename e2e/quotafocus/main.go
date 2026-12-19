//go:build windows

// Command quotafocus is a test-only windowless helper that keeps a target PID
// in the foreground from inside an interactive session. Args: <pid> <quit-file>.
// Built with -H=windowsgui so it never creates a console or steals focus.
package main

import (
	"os"
	"runtime"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	swRestore       = 9
	vkEscape        = 0x1B
	vkMenu          = 0x12
	keyeventfKeyup  = 0x0002
	processQueryLim = 0x1000
)

var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")

	procEnumWindows              = modUser32.NewProc("EnumWindows")
	procGetWindowThreadProcessId = modUser32.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible          = modUser32.NewProc("IsWindowVisible")
	procGetForegroundWindow      = modUser32.NewProc("GetForegroundWindow")
	procSetForegroundWindow      = modUser32.NewProc("SetForegroundWindow")
	procShowWindow               = modUser32.NewProc("ShowWindow")
	procBringWindowToTop         = modUser32.NewProc("BringWindowToTop")
	procAttachThreadInput        = modUser32.NewProc("AttachThreadInput")
	procKeybdEvent               = modUser32.NewProc("keybd_event")
	procGetCurrentThreadId       = modKernel32.NewProc("GetCurrentThreadId")
	procOpenProcess              = modKernel32.NewProc("OpenProcess")
	procCloseHandle              = modKernel32.NewProc("CloseHandle")

	// EnumWindows callbacks are never released and the runtime caps them.
	// Reuse one callback for the helper's lifetime so a long quota wait
	// that repeatedly loses foreground cannot exhaust the table.
	enumPID   uint32
	enumFound uintptr
	enumCB    = windows.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		if vis == 0 {
			return 1
		}
		var wpid uint32
		procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&wpid)))
		if wpid == enumPID {
			enumFound = hwnd
			return 0
		}
		return 1
	})
)

func main() {
	runtime.LockOSThread()
	if len(os.Args) < 3 {
		os.Exit(2)
	}
	pid64, err := strconv.ParseUint(os.Args[1], 10, 32)
	if err != nil || pid64 == 0 {
		os.Exit(2)
	}
	target := uint32(pid64)
	quit := os.Args[2]

	for {
		if _, err := os.Stat(quit); err == nil {
			os.Exit(0)
		}
		if !processAlive(target) {
			os.Exit(0)
		}
		if !alreadyForeground(target) {
			if hwnd := findVisibleWindow(target); hwnd != 0 {
				focus(hwnd)
			}
		}
		time.Sleep(400 * time.Millisecond)
	}
}

func processAlive(pid uint32) bool {
	h, _, _ := procOpenProcess.Call(processQueryLim, 0, uintptr(pid))
	if h == 0 {
		return false
	}
	procCloseHandle.Call(h)
	return true
}

func alreadyForeground(pid uint32) bool {
	fg, _, _ := procGetForegroundWindow.Call()
	if fg == 0 {
		return false
	}
	var fgPid uint32
	procGetWindowThreadProcessId.Call(fg, uintptr(unsafe.Pointer(&fgPid)))
	return fgPid == pid
}

func findVisibleWindow(pid uint32) uintptr {
	enumPID = pid
	enumFound = 0
	procEnumWindows.Call(enumCB, 0)
	return enumFound
}

func focus(hwnd uintptr) {
	// Dismiss SearchHost / flyouts, then attach to the current foreground
	// thread so SetForegroundWindow is allowed in this interactive session.
	procKeybdEvent.Call(vkEscape, 0, 0, 0)
	procKeybdEvent.Call(vkEscape, 0, keyeventfKeyup, 0)
	procShowWindow.Call(hwnd, swRestore)
	procKeybdEvent.Call(vkMenu, 0, 0, 0)
	procKeybdEvent.Call(vkMenu, 0, keyeventfKeyup, 0)

	fg, _, _ := procGetForegroundWindow.Call()
	var fgPid uint32
	fgTid, _, _ := procGetWindowThreadProcessId.Call(fg, uintptr(unsafe.Pointer(&fgPid)))
	cur, _, _ := procGetCurrentThreadId.Call()
	if fgTid != 0 && fgTid != cur {
		procAttachThreadInput.Call(cur, fgTid, 1)
	}
	procBringWindowToTop.Call(hwnd)
	procSetForegroundWindow.Call(hwnd)
	if fgTid != 0 && fgTid != cur {
		procAttachThreadInput.Call(cur, fgTid, 0)
	}
}
