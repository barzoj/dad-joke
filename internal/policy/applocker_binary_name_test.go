package policy_test

import (
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/policy"
)

func TestCheckAppLockerRule_BinaryName(t *testing.T) {
	t.Parallel()
	pub := "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US"
	cases := []struct {
		name    string
		rule    policy.AppLockerRule
		wantErr string
	}{
		{
			name: "publisher_only_ok",
			rule: policy.AppLockerRule{Publisher: pub},
		},
		{
			name: "publisher_star_ok",
			rule: policy.AppLockerRule{Publisher: pub, BinaryName: "*"},
		},
		{
			name: "publisher_binary_ok",
			rule: policy.AppLockerRule{Publisher: pub, BinaryName: "game.exe"},
		},
		{
			name:    "binary_without_publisher",
			rule:    policy.AppLockerRule{SHA256: "0x" + strings.Repeat("ab", 32), BinaryName: "game.exe"},
			wantErr: "binary_name",
		},
		{
			name:    "binary_path_sep_backslash",
			rule:    policy.AppLockerRule{Publisher: pub, BinaryName: `foo\bar.exe`},
			wantErr: "binary_name",
		},
		{
			name:    "binary_path_sep_slash",
			rule:    policy.AppLockerRule{Publisher: pub, BinaryName: "foo/bar.exe"},
			wantErr: "binary_name",
		},
		{
			name:    "binary_dotdot",
			rule:    policy.AppLockerRule{Publisher: pub, BinaryName: "..\\game.exe"},
			wantErr: "binary_name",
		},
		{
			name:    "binary_whitespace",
			rule:    policy.AppLockerRule{Publisher: pub, BinaryName: "game exe"},
			wantErr: "binary_name",
		},
		{
			name:    "binary_xml_chars",
			rule:    policy.AppLockerRule{Publisher: pub, BinaryName: `game<.exe`},
			wantErr: "binary_name",
		},
		{
			name:    "binary_empty_when_provided",
			rule:    policy.AppLockerRule{Publisher: pub, BinaryName: "   "},
			wantErr: "binary_name",
		},
		{
			name:    "binary_leading_whitespace",
			rule:    policy.AppLockerRule{Publisher: pub, BinaryName: " game.exe"},
			wantErr: "binary_name",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := policy.CheckAppLockerRule(tc.rule, "rule")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err=%v want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestNormalizeBinaryName(t *testing.T) {
	t.Parallel()
	if got := policy.NormalizeBinaryName(""); got != "*" {
		t.Fatalf("empty → %q", got)
	}
	if got := policy.NormalizeBinaryName("  "); got != "*" {
		t.Fatalf("blank → %q", got)
	}
	if got := policy.NormalizeBinaryName("cs2.exe"); got != "cs2.exe" {
		t.Fatalf("name → %q", got)
	}
}
