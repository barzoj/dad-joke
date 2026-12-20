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

func TestPathMatches_AppLockerRecursiveWildcard(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		got     string
		pattern string
		want    bool
	}{
		{"exact", `C:\dir\app.exe`, `C:\dir\app.exe`, true},
		{"exact_case", `c:\DIR\App.EXE`, `C:\dir\app.exe`, true},
		{"slash_norm", `C:/dir/app.exe`, `C:\dir\app.exe`, true},
		{"nested_one", `C:\dir\sub\app.exe`, `C:\dir\*`, true},
		{"nested_deep", `C:\dir\a\b\c\app.exe`, `C:\dir\*`, true},
		{"direct_child", `C:\dir\app.exe`, `C:\dir\*`, true},
		{"sibling_prefix", `C:\dir2\app.exe`, `C:\dir\*`, false},
		{"prefix_no_sep", `C:\directory\app.exe`, `C:\dir\*`, false},
		{"unrelated_tree", `C:\elsewhere\dir\app.exe`, `C:\dir\*`, false},
		{"empty_got", ``, `C:\dir\*`, false},
		{"empty_pattern", `C:\dir\app.exe`, ``, false},
		{"steam_style", `C:\Program Files (x86)\Steam\steamapps\common\GarrysMod\gmod_win64.exe`,
			`C:\Program Files (x86)\Steam\steamapps\common\*`, true},
		{"steam_case", `c:\program files (x86)\steam\steamapps\common\GarrysMod\gmod_win64.exe`,
			`C:\Program Files (x86)\Steam\steamapps\common\*`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := policy.PathMatches(tc.got, tc.pattern); got != tc.want {
				t.Fatalf("PathMatches(%q, %q)=%v want %v", tc.got, tc.pattern, got, tc.want)
			}
		})
	}
}

