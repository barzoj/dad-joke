// Package wingetmanifest generates multi-file winget manifests for Barzoj.DadJoke.
package wingetmanifest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/barzoj/dad-joke/internal/updater"
)

const (
	// PackageID is the winget PackageIdentifier.
	PackageID = "Barzoj.DadJoke"
	// Publisher is the winget Publisher display name.
	Publisher = "Barzoj"
	// PackageName is the winget PackageName.
	PackageName = "Dad Joke"
	// AssetEXE is the GitHub Release asset name for the Windows amd64 agent.
	AssetEXE = "dad-joke-windows-amd64.exe"
	// PortableCommand is the winget Commands alias for the portable installer.
	PortableCommand = "dad-joke"
	// ManifestVersion is the winget multi-file schema version used for generated manifests.
	ManifestVersion = "1.10.0"
	// DefaultRepo is the GitHub owner/name used in release download URLs.
	DefaultRepo = "barzoj/dad-joke"
)

var (
	sha256Hex = regexp.MustCompile(`(?i)^[0-9a-f]{64}$`)
	// tokenLike matches credential-shaped literals that must never appear in a manifest.
	tokenLike = regexp.MustCompile(`(?i)(dj_(agt|pat|ses|oat|ort)_|ghp_|github_pat_|xox[baprs]-|Bearer\s+[A-Za-z0-9._\-]+|AKIA[0-9A-Z]{16})`)
)

// Input is the release identity used to generate manifests.
type Input struct {
	// Tag is the GitHub release tag (e.g. v0.0.1). Required; must parse as SemVer-like.
	Tag string
	// SHA256 is the lowercase or uppercase hex digest of AssetEXE. Required.
	SHA256 string
	// InstallerURL overrides the default GitHub release download URL (E2E local serve).
	InstallerURL string
	// Repo is "owner/name" for the default InstallerURL; empty uses DefaultRepo.
	Repo string
}

// Files holds the three multi-file winget YAML documents.
type Files struct {
	Version        string
	Installer      string
	DefaultLocale  string
	PackageVersion string
	Tag            string
	InstallerURL   string
	SHA256         string
}

// Generate builds winget YAML for PackageID from a release tag and asset digest.
func Generate(in Input) (Files, error) {
	tag := strings.TrimSpace(in.Tag)
	if tag == "" {
		return Files{}, fmt.Errorf("tag is required")
	}
	ver, err := updater.ParseVersion(tag)
	if err != nil {
		return Files{}, fmt.Errorf("non-SemVer tag %q: %w", tag, err)
	}
	// winget PackageVersion is the SemVer without a leading v.
	packageVersion := ver.Raw

	sum := strings.TrimSpace(in.SHA256)
	if !sha256Hex.MatchString(sum) {
		return Files{}, fmt.Errorf("sha256 must be 64 hex characters")
	}
	sum = strings.ToUpper(sum)

	repo := strings.TrimSpace(in.Repo)
	if repo == "" {
		repo = DefaultRepo
	}
	// Release download URLs always use a leading v + ParseVersion Raw (e.g. v0.0.1).
	normalizedTag := "v" + packageVersion

	installerURL := strings.TrimSpace(in.InstallerURL)
	if installerURL == "" {
		installerURL = fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", repo, normalizedTag, AssetEXE)
	}

	out := Files{
		PackageVersion: packageVersion,
		Tag:            normalizedTag,
		InstallerURL:   installerURL,
		SHA256:         sum,
	}
	out.Version = renderVersion(packageVersion)
	out.Installer = renderInstaller(packageVersion, installerURL, sum)
	out.DefaultLocale = renderDefaultLocale(packageVersion)

	for _, body := range []string{out.Version, out.Installer, out.DefaultLocale} {
		if err := assertNoSecrets(body); err != nil {
			return Files{}, err
		}
	}
	return out, nil
}

// WriteDir writes the three YAML files into dir (created if needed).
func WriteDir(dir string, f Files) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string]string{
		PackageID + ".yaml":                 f.Version,
		PackageID + ".installer.yaml":       f.Installer,
		PackageID + ".locale.en-US.yaml":    f.DefaultLocale,
	}
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func assertNoSecrets(body string) error {
	// SHA-256 hex is expected in InstallerSha256; tokenLike does not match bare hex.
	if tokenLike.MatchString(body) {
		return fmt.Errorf("generated manifest contains token-like string")
	}
	return nil
}

func renderVersion(packageVersion string) string {
	return fmt.Sprintf(`# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.%s.schema.json
PackageIdentifier: %s
PackageVersion: %s
DefaultLocale: en-US
ManifestType: version
ManifestVersion: %s
`, ManifestVersion, PackageID, packageVersion, ManifestVersion)
}

func renderInstaller(packageVersion, installerURL, sha256 string) string {
	return fmt.Sprintf(`# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.%s.schema.json
PackageIdentifier: %s
PackageVersion: %s
InstallerLocale: en-US
InstallerType: portable
Commands:
- %s
Installers:
- Architecture: x64
  InstallerUrl: %s
  InstallerSha256: %s
ManifestType: installer
ManifestVersion: %s
`, ManifestVersion, PackageID, packageVersion, PortableCommand, installerURL, sha256, ManifestVersion)
}

func renderDefaultLocale(packageVersion string) string {
	return fmt.Sprintf(`# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.%s.schema.json
PackageIdentifier: %s
PackageVersion: %s
PackageLocale: en-US
Publisher: %s
PublisherUrl: https://github.com/barzoj
PublisherSupportUrl: https://github.com/barzoj/dad-joke/issues
PackageName: %s
PackageUrl: https://github.com/barzoj/dad-joke
License: AGPL-3.0
LicenseUrl: https://github.com/barzoj/dad-joke/blob/main/LICENSE
ShortDescription: Windows agent for Dad Joke parental control (portable binary only).
Description: Portable Windows agent binary for Dad Joke. winget installs the executable only; enrollment still requires an elevated shell running install with an agent token and backend URL.
Moniker: dad-joke
Tags:
- parental-control
- windows
- agent
ManifestType: defaultLocale
ManifestVersion: %s
`, ManifestVersion, PackageID, packageVersion, Publisher, PackageName, ManifestVersion)
}

// ContainsTokenLike reports whether s contains credential-shaped text (for tests).
func ContainsTokenLike(s string) bool {
	return tokenLike.MatchString(s)
}

// IsPrintableYAML is a tiny sanity check used by tests.
func IsPrintableYAML(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
