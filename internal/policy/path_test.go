package policy_test

import (
	"testing"

	"github.com/barzoj/dad-joke/internal/policy"
)

func TestIsUserWritablePath(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path string
		want bool
	}{
		{`%LOCALAPPDATA%\Games\cheat.exe`, true},
		{`%APPDATA%\Games\cheat.exe`, true},
		{`%LocalAppData%\Games\cheat.exe`, true},
		{`%LOCALAPPDATA%/Games/cheat.exe`, true},
		{`%USERPROFILE%\Downloads\a.exe`, true},
		{`%TEMP%\x.exe`, true},
		{`C:\Users\child\AppData\Local\a.exe`, true},
		{`%WINDIR%\System32\notepad.exe`, false},
		{`%PROGRAMFILES%\DadJokeE2E\probe.exe`, false},
		{`C:\Program Files\DadJokeE2E\probe.exe`, false},
	}
	for _, tc := range cases {
		if got := policy.IsUserWritablePath(tc.path); got != tc.want {
			t.Fatalf("IsUserWritablePath(%q)=%v want %v", tc.path, got, tc.want)
		}
	}
}
