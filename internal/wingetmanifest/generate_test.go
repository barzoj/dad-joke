package wingetmanifest_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/wingetmanifest"
)

func TestGenerate_HappyPath(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	f, err := wingetmanifest.Generate(wingetmanifest.Input{
		Tag:    "v0.0.3",
		SHA256: sum,
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.PackageVersion != "0.0.3" {
		t.Fatalf("PackageVersion=%q", f.PackageVersion)
	}
	wantURL := "https://github.com/barzoj/dad-joke/releases/download/v0.0.3/dad-joke-windows-amd64.exe"
	if f.InstallerURL != wantURL {
		t.Fatalf("InstallerURL=%q want %q", f.InstallerURL, wantURL)
	}
	if f.SHA256 != strings.ToUpper(sum) {
		t.Fatalf("SHA256=%q", f.SHA256)
	}
	for name, body := range map[string]string{
		"version":   f.Version,
		"installer": f.Installer,
		"locale":    f.DefaultLocale,
	} {
		if !strings.Contains(body, "PackageIdentifier: Barzoj.DadJoke") {
			t.Fatalf("%s missing PackageIdentifier", name)
		}
		if !strings.Contains(body, "PackageVersion: 0.0.3") {
			t.Fatalf("%s missing PackageVersion", name)
		}
		if !strings.Contains(body, "ManifestVersion: "+wingetmanifest.ManifestVersion) {
			t.Fatalf("%s missing ManifestVersion", name)
		}
		if wingetmanifest.ContainsTokenLike(body) {
			t.Fatalf("%s contains token-like string:\n%s", name, body)
		}
		if !wingetmanifest.IsPrintableYAML(body) {
			t.Fatalf("%s has non-printable content", name)
		}
	}
	if !strings.Contains(f.Installer, "InstallerType: portable") {
		t.Fatal("installer missing portable type")
	}
	if !strings.Contains(f.Installer, "Commands:\n- dad-joke") {
		t.Fatal("installer missing Commands alias")
	}
	if !strings.Contains(f.Installer, "InstallerSha256: "+strings.ToUpper(sum)) {
		t.Fatal("installer missing sha256")
	}
	if !strings.Contains(f.DefaultLocale, "Publisher: Barzoj") {
		t.Fatal("locale missing Publisher")
	}
	if strings.Contains(strings.ToLower(f.DefaultLocale), "dj_agt_") {
		t.Fatal("locale must not embed token literals")
	}
}

func TestGenerate_InstallerURLOverride(t *testing.T) {
	f, err := wingetmanifest.Generate(wingetmanifest.Input{
		Tag:          "v1.2.3",
		SHA256:       strings.Repeat("cd", 32),
		InstallerURL: "http://127.0.0.1:9/dad-joke-windows-amd64.exe",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(f.Installer, "InstallerUrl: http://127.0.0.1:9/dad-joke-windows-amd64.exe") {
		t.Fatalf("override URL missing:\n%s", f.Installer)
	}
}

func TestGenerate_RejectsMissingAndNonSemVer(t *testing.T) {
	sum := strings.Repeat("11", 32)
	cases := []struct {
		name string
		tag  string
	}{
		{name: "empty", tag: ""},
		{name: "whitespace", tag: "   "},
		{name: "two-part", tag: "v1.2"},
		{name: "garbage", tag: "latest"},
		{name: "leading-zeros", tag: "v01.0.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := wingetmanifest.Generate(wingetmanifest.Input{Tag: tc.tag, SHA256: sum})
			if err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestGenerate_RejectsBadSHA256(t *testing.T) {
	_, err := wingetmanifest.Generate(wingetmanifest.Input{Tag: "v0.0.1", SHA256: "deadbeef"})
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestGenerate_PrereleaseTag(t *testing.T) {
	f, err := wingetmanifest.Generate(wingetmanifest.Input{
		Tag:    "v0.0.1-dev",
		SHA256: strings.Repeat("ef", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	if f.PackageVersion != "0.0.1-dev" {
		t.Fatalf("PackageVersion=%q", f.PackageVersion)
	}
	if !strings.Contains(f.InstallerURL, "/download/v0.0.1-dev/") {
		t.Fatalf("InstallerURL=%q", f.InstallerURL)
	}
}

func TestWriteDir(t *testing.T) {
	f, err := wingetmanifest.Generate(wingetmanifest.Input{
		Tag:    "v0.0.2",
		SHA256: strings.Repeat("aa", 32),
	})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := wingetmanifest.WriteDir(dir, f); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"Barzoj.DadJoke.yaml",
		"Barzoj.DadJoke.installer.yaml",
		"Barzoj.DadJoke.locale.en-US.yaml",
	} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if len(raw) == 0 {
			t.Fatalf("%s empty", name)
		}
	}
}
