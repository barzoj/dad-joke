package appquota

import (
	"testing"

	"github.com/barzoj/dad-joke/internal/policy"
	"github.com/barzoj/dad-joke/internal/usage"
)

func TestMatchRule_HashPublisherPath(t *testing.T) {
	t.Parallel()
	hash := "abababababababababababababababababababababababababababababababab"
	obs := Observation{
		Exe:       "game.exe",
		Path:      `C:\Games\game.exe`,
		Publisher: "O=Contoso, C=US",
		SHA256:    hash,
		FgSeconds: 10,
	}

	if !MatchRule(obs, policy.AppLockerRule{SHA256: "0x" + hash}) {
		t.Fatal("hash match")
	}
	if MatchRule(obs, policy.AppLockerRule{SHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}) {
		t.Fatal("hash mismatch")
	}
	if !MatchRule(obs, policy.AppLockerRule{Publisher: "O=Contoso, C=US", BinaryName: "game.exe"}) {
		t.Fatal("publisher+binary")
	}
	if !MatchRule(obs, policy.AppLockerRule{Publisher: "o=contoso, c=us"}) {
		t.Fatal("publisher any binary")
	}
	if MatchRule(obs, policy.AppLockerRule{Publisher: "O=Other, C=US", BinaryName: "game.exe"}) {
		t.Fatal("wrong publisher")
	}
	if !MatchRule(obs, policy.AppLockerRule{Path: `C:\Games\*`}) {
		t.Fatal("path wildcard")
	}
	if !MatchRule(Observation{Path: `C:\Games\Steam\common\GarrysMod\gmod.exe`, FgSeconds: 1},
		policy.AppLockerRule{Path: `C:\Games\*`}) {
		t.Fatal("path wildcard must match nested subdirectory (AppLocker recursive *)")
	}
	if MatchRule(Observation{Path: `C:\Games2\game.exe`, FgSeconds: 1},
		policy.AppLockerRule{Path: `C:\Games\*`}) {
		t.Fatal("sibling prefix path must not match")
	}
	if MatchRule(obs, policy.AppLockerRule{Path: `C:\Other\*`}) {
		t.Fatal("path miss")
	}
	if MatchRule(obs, policy.AppLockerRule{}) {
		t.Fatal("empty rule")
	}
	if MatchRule(obs, policy.AppLockerRule{Publisher: "O=Contoso, C=US", SourceFileName: "other.exe"}) {
		t.Fatal("source_file_name must gate publisher match")
	}
	if !MatchRule(obs, policy.AppLockerRule{Publisher: "O=Contoso, C=US", SourceFileName: "game.exe"}) {
		t.Fatal("source_file_name + publisher")
	}
	if MatchRule(obs, policy.AppLockerRule{SHA256: hash, SourceFileName: "other.exe"}) {
		t.Fatal("source_file_name must gate hash match")
	}
}

func TestMatchRule_LegacyBasenameRequiresEvidence(t *testing.T) {
	t.Parallel()
	legacy := Observation{Exe: "game.exe", FgSeconds: 5}
	if MatchRule(legacy, policy.AppLockerRule{Publisher: "O=Contoso, C=US", BinaryName: "game.exe"}) {
		t.Fatal("legacy fg bucket must not match publisher+binary without identity")
	}
}

func TestUsedSeconds_SumsMatchingFgOnly(t *testing.T) {
	t.Parallel()
	hash := "abababababababababababababababababababababababababababababababab"
	rows := []struct {
		Bucket  string
		Seconds int64
	}{
		{Bucket: usage.FgBucket("game.exe", `C:\Games\game.exe`, "O=Contoso, C=US", hash), Seconds: 40},
		{Bucket: usage.FgBucket("other.exe", `C:\Other\other.exe`, "O=Other, C=US", hash), Seconds: 90},
		{Bucket: "app:game.exe", Seconds: 500},
		{Bucket: usage.FgBucket("game.exe", `C:\Games\game.exe`, "O=Contoso, C=US", hash), Seconds: 0},
	}
	obs := ObservationsFromUsage(rows)
	if len(obs) != 2 {
		t.Fatalf("obs=%d want 2 fg rows", len(obs))
	}
	used := UsedSeconds(obs, []policy.AppLockerRule{
		{Publisher: "O=Contoso, C=US", BinaryName: "game.exe"},
	})
	if used != 40 {
		t.Fatalf("used=%d want 40", used)
	}
}

func TestUsedSeconds_MultipleRulesSharePool(t *testing.T) {
	t.Parallel()
	obs := []Observation{
		{Exe: "a.exe", Path: `C:\Games\a.exe`, Publisher: "O=A", SHA256: "aa", FgSeconds: 10},
		{Exe: "b.exe", Path: `C:\Games\b.exe`, Publisher: "O=B", SHA256: "bb", FgSeconds: 15},
	}
	used := UsedSeconds(obs, []policy.AppLockerRule{
		{Path: `C:\Games\a.exe`},
		{Path: `C:\Games\b.exe`},
	})
	if used != 25 {
		t.Fatalf("used=%d want 25", used)
	}
}
