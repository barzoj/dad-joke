package mcpregistry_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func TestServerJSONCommittedShape(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "server.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["$schema"] != "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json" {
		t.Fatalf("$schema=%v", doc["$schema"])
	}
	if doc["name"] != "io.github.barzoj/dad-joke" {
		t.Fatalf("name=%v", doc["name"])
	}
	if doc["version"] != "0.0.0" {
		t.Fatalf("committed template version must be 0.0.0 (release rewrites from tag), got %v", doc["version"])
	}
	if doc["websiteUrl"] != "https://github.com/barzoj/dad-joke" {
		t.Fatalf("websiteUrl=%v", doc["websiteUrl"])
	}
	repo, _ := doc["repository"].(map[string]any)
	if repo["url"] != "https://github.com/barzoj/dad-joke" || repo["source"] != "github" {
		t.Fatalf("repository=%v", repo)
	}
	remotes, ok := doc["remotes"].([]any)
	if !ok || len(remotes) != 1 {
		t.Fatalf("remotes=%v", doc["remotes"])
	}
	r0, _ := remotes[0].(map[string]any)
	if r0["type"] != "streamable-http" {
		t.Fatalf("remote type=%v", r0["type"])
	}
	if r0["url"] != "https://dj.barzoj.co/mcp" {
		t.Fatalf("remote url=%v", r0["url"])
	}
	headers, _ := r0["headers"].([]any)
	var auth map[string]any
	for _, h := range headers {
		m, _ := h.(map[string]any)
		if m["name"] == "Authorization" {
			auth = m
			break
		}
	}
	if auth == nil {
		t.Fatal("Authorization header missing")
	}
	if auth["isSecret"] != true {
		t.Fatalf("Authorization isSecret=%v", auth["isSecret"])
	}
	if auth["isRequired"] != false {
		t.Fatalf("Authorization isRequired=%v (OAuth is primary; PAT is Advanced)", auth["isRequired"])
	}
	desc, _ := doc["description"].(string)
	if len(desc) == 0 || len(desc) > 100 {
		t.Fatalf("description length %d", len(desc))
	}
}

func TestDocsMentionMCPRegistry(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	for _, rel := range []string{
		"README.md",
		"docs/ARCHITECTURE.md",
		"docs/HOSTED_GETTING_STARTED.md",
	} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		body := string(raw)
		if !strings.Contains(body, "io.github.barzoj/dad-joke") {
			t.Fatalf("%s must mention registry name io.github.barzoj/dad-joke", rel)
		}
	}
	for _, rel := range []string{"README.md", "docs/HOSTED_GETTING_STARTED.md"} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "registry.modelcontextprotocol.io") {
			t.Fatalf("%s must link users to registry.modelcontextprotocol.io", rel)
		}
	}
	readme, err := os.ReadFile(filepath.Join(root, "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "/account/tokens") {
		t.Fatal("README must point PAT Advanced path at /account/tokens")
	}
}
