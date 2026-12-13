//go:build windows

// Command fgwin is a test-only top-level window whose title the T-23 E2E
// harness controls. It exists because packaged Windows 11 Notepad rejects
// SetWindowText. Args: <title-file> <quit-file>. Title file is UTF-8; the
// process exits when quit-file exists.
package main

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	cwUseDefault       = 0x80000000
	swShow             = 5
	wmDestroy          = 0x0002
	wmClose            = 0x0010
	wmTimer            = 0x0113
	colorWindow        = 5
	idcArrow           = 32512
	timerID            = 1
	timerMs            = 50
)

var (
	modUser32               = windows.NewLazySystemDLL("user32.dll")
	modKernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procShowWindow          = modUser32.NewProc("ShowWindow")
	procUpdateWindow        = modUser32.NewProc("UpdateWindow")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procDestroyWindow       = modUser32.NewProc("DestroyWindow")
	procSetWindowTextW      = modUser32.NewProc("SetWindowTextW")
	procSetTimer            = modUser32.NewProc("SetTimer")
	procLoadCursorW         = modUser32.NewProc("LoadCursorW")
	procGetModuleHandleW    = modKernel32.NewProc("GetModuleHandleW")
)

type wndClassEx struct {
	size, style                        uint32
	wndProc                            uintptr
	clsExtra, wndExtra                 int32
	instance, icon, cursor, background windows.Handle
	menuName, className                *uint16
	iconSm                             windows.Handle
}

type point struct{ x, y int32 }

type msg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

var (
	titlePath string
	quitPath  string
	lastTitle string
	wndProcCB = windows.NewCallback(wndProc)
)

func main() {
	runtime.LockOSThread()
	if len(os.Args) < 3 {
		os.Exit(2)
	}
	titlePath = os.Args[1]
	quitPath = os.Args[2]
	errPath := titlePath + ".err"
	readyPath := titlePath + ".ready"

	fail := func(msg string) {
		_ = os.WriteFile(errPath, []byte(msg), 0o600)
		os.Exit(1)
	}

	instance, _, _ := procGetModuleHandleW.Call(0)
	className, err := windows.UTF16PtrFromString("E2EFgWin")
	if err != nil {
		fail(err.Error())
	}
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)

	wc := wndClassEx{
		wndProc:    wndProcCB,
		instance:   windows.Handle(instance),
		cursor:     windows.Handle(cursor),
		background: windows.Handle(colorWindow + 1),
		className:  className,
	}
	wc.size = uint32(unsafe.Sizeof(wc))
	atom, _, _ := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		fail("RegisterClassExW failed")
	}

	title := readTitle()
	if title == "" {
		title = "e2efgwin"
	}
	titleUTF16, err := windows.UTF16PtrFromString(title)
	if err != nil {
		fail(err.Error())
	}
	lastTitle = title

	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(titleUTF16)),
		wsOverlappedWindow|wsVisible,
		cwUseDefault,
		cwUseDefault,
		320,
		200,
		0, 0, instance, 0,
	)
	if hwnd == 0 {
		fail("CreateWindowExW failed")
	}
	procShowWindow.Call(hwnd, swShow)
	procUpdateWindow.Call(hwnd)
	procSetForegroundWindow.Call(hwnd)
	if r, _, _ := procSetTimer.Call(hwnd, timerID, timerMs, 0); r == 0 {
		fail("SetTimer failed")
	}
	if err := os.WriteFile(readyPath, []byte("1"), 0o600); err != nil {
		fail(err.Error())
	}

	var m msg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(r) {
		case 0, -1:
			return
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func wndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case wmTimer:
		if fileExists(quitPath) {
			procDestroyWindow.Call(hwnd)
			return 0
		}
		applyTitle(hwnd)
		return 0
	case wmClose:
		procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, message, wParam, lParam)
	return r
}

func applyTitle(hwnd uintptr) {
	title := readTitle()
	if title == "" || title == lastTitle {
		return
	}
	p, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(p)))
	lastTitle = title
}

func readTitle() string {
	b, err := os.ReadFile(titlePath)
	if err != nil {
		return ""
	}
	// Trim a single trailing newline from WriteFile helpers; keep other content.
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
	}
	if n := len(b); n > 0 && b[n-1] == '\r' {
		b = b[:n-1]
	}
	return string(b)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
