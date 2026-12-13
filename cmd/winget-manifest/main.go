// Command winget-manifest generates multi-file winget manifests for Barzoj.DadJoke
// from a release tag and the SHA-256 of dad-joke-windows-amd64.exe.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/barzoj/dad-joke/internal/wingetmanifest"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("winget-manifest", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	tag := fs.String("tag", "", "release tag (e.g. v0.0.1); required; must be SemVer-like")
	sha256 := fs.String("sha256", "", "SHA-256 hex of dad-joke-windows-amd64.exe")
	sha256File := fs.String("sha256-file", "", "path to GNU-style .sha256 sidecar (alternative to -sha256)")
	installerURL := fs.String("installer-url", "", "override InstallerUrl (default: GitHub Release asset URL)")
	outDir := fs.String("out-dir", "", "directory to write the three YAML files (required)")
	repo := fs.String("repo", wingetmanifest.DefaultRepo, "GitHub owner/name for the default InstallerUrl")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	sum := strings.TrimSpace(*sha256)
	if sum == "" && strings.TrimSpace(*sha256File) != "" {
		raw, err := os.ReadFile(*sha256File)
		if err != nil {
			fmt.Fprintf(os.Stderr, "winget-manifest: read sha256-file: %v\n", err)
			return 1
		}
		fields := strings.Fields(string(raw))
		if len(fields) < 1 {
			fmt.Fprintf(os.Stderr, "winget-manifest: sha256-file empty\n")
			return 1
		}
		sum = fields[0]
	}
	if strings.TrimSpace(*outDir) == "" {
		fmt.Fprintf(os.Stderr, "winget-manifest: -out-dir is required\n")
		return 2
	}

	files, err := wingetmanifest.Generate(wingetmanifest.Input{
		Tag:          *tag,
		SHA256:       sum,
		InstallerURL: *installerURL,
		Repo:         *repo,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "winget-manifest: %v\n", err)
		return 1
	}
	if err := wingetmanifest.WriteDir(*outDir, files); err != nil {
		fmt.Fprintf(os.Stderr, "winget-manifest: write: %v\n", err)
		return 1
	}
	fmt.Printf("wrote winget manifests for %s %s → %s\n", wingetmanifest.PackageID, files.PackageVersion, *outDir)
	return 0
}
