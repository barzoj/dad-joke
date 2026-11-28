//go:build windows

package fg

import (
	"context"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32                       = windows.NewLazySystemDLL("user32.dll")
	modKernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procGetForegroundWindow         = modUser32.NewProc("GetForegroundWindow")
	procGetWindowThreadProcessId    = modUser32.NewProc("GetWindowThreadProcessId")
	procGetWindowTextW              = modUser32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW        = modUser32.NewProc("GetWindowTextLengthW")
	procGetLastInputInfo            = modUser32.NewProc("GetLastInputInfo")
	procGetTickCount64              = modKernel32.NewProc("GetTickCount64")
)

type lastInputInfo struct {
	Size uint32
	Time uint32
}

type windowsSource struct{}

// DefaultSource returns the real Windows foreground/idle source.
func DefaultSource() Source { return windowsSource{} }

func (windowsSource) Foreground(ctx context.Context) (Sample, error) {
	if err := ctx.Err(); err != nil {
		return Sample{}, err
	}
	idle := readIdleSeconds()

	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return Empty(idle), nil
	}

	var pid uint32
	r1, _, _ := procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if r1 == 0 || pid == 0 {
		return Empty(idle), nil
	}

	title := readWindowTitle(hwnd)
	path, exe, err := processImage(pid)
	if err != nil {
		// Access denied (elevated) or process exited: keep pid/title when
		// possible; path empty; exe from toolhelp fallback or empty sample.
		exe = processExeFallback(pid)
		if exe == "" && title == "" {
			return Empty(idle), nil
		}
		return Normalize(Sample{Exe: exe, Path: "", PID: pid, Title: title, IdleS: idle}), nil
	}
	if exe == "" {
		exe = filepath.Base(path)
	}
	return Normalize(Sample{Exe: exe, Path: path, PID: pid, Title: title, IdleS: idle}), nil
}

func readIdleSeconds() int32 {
	tick, _, _ := procGetTickCount64.Call()
	var info lastInputInfo
	info.Size = uint32(unsafe.Sizeof(info))
	r1, _, _ := procGetLastInputInfo.Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return 0
	}
	return IdleSeconds(uint64(tick), info.Time)
}

func readWindowTitle(hwnd uintptr) string {
	n, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if n == 0 {
		return ""
	}
	// Cap buffer so a hostile window cannot force a huge alloc (title still
	// truncated to TitleMaxRunes after UTF-16 → string conversion).
	const maxUTF16 = 4096
	size := int(n) + 1
	if size > maxUTF16 {
		size = maxUTF16
	}
	buf := make([]uint16, size)
	got, _, _ := procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(size))
	if got == 0 {
		return ""
	}
	if int(got) > len(buf) {
		got = uintptr(len(buf))
	}
	return windows.UTF16ToString(buf[:got])
}

func processImage(pid uint32) (path, exe string, err error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", "", err
	}
	defer windows.CloseHandle(h)

	var buf [windows.MAX_PATH + 1]uint16
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return "", "", err
	}
	if size > uint32(len(buf)) {
		size = uint32(len(buf))
	}
	path = windows.UTF16ToString(buf[:size])
	exe = filepath.Base(path)
	return path, exe, nil
}

func processExeFallback(pid uint32) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)
	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return ""
	}
	for {
		if pe.ProcessID == pid {
			return windows.UTF16ToString(pe.ExeFile[:])
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			return ""
		}
	}
}
