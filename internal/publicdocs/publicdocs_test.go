package publicdocs_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	djmcp "github.com/barzoj/dad-joke/internal/mcp"
	"github.com/barzoj/dad-joke/internal/publicdocs"
	"github.com/barzoj/dad-joke/internal/pwreset"
	"github.com/barzoj/dad-joke/internal/store"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot(t), rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(raw)
}

func TestStablePublicPagesExist(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	for _, rel := range publicdocs.StablePublicPages() {
		path := filepath.Join(root, rel)
		st, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stable public page missing: %s (%v)", rel, err)
		}
		if st.IsDir() || st.Size() == 0 {
			t.Fatalf("stable public page %s must be a non-empty file", rel)
		}
	}
}

func TestPRIVACYRetentionMatchesCode(t *testing.T) {
	t.Parallel()
	body := readRepoFile(t, publicdocs.PrivacyPath)
	claims, err := publicdocs.ParseRetentionClaims(body)
	if err != nil {
		t.Fatal(err)
	}
	if claims.FactsRetentionDaysDefault != store.FactRetentionDaysDefault {
		t.Fatalf("facts default days=%d, want store.FactRetentionDaysDefault=%d",
			claims.FactsRetentionDaysDefault, store.FactRetentionDaysDefault)
	}
	if claims.FactsRetentionDaysMin != store.FactRetentionDaysMin || claims.FactsRetentionDaysMax != store.FactRetentionDaysMax {
		t.Fatalf("facts valid %d..%d, want %d..%d",
			claims.FactsRetentionDaysMin, claims.FactsRetentionDaysMax,
			store.FactRetentionDaysMin, store.FactRetentionDaysMax)
	}
	wantEventsDays := store.EventTTLSeconds / (24 * 60 * 60)
	if claims.EventsTTLDays != wantEventsDays {
		t.Fatalf("events ttl days=%d, want %d (EventTTLSeconds=%d)",
			claims.EventsTTLDays, wantEventsDays, store.EventTTLSeconds)
	}
	if claims.PasswordResetTTLDefault != pwreset.DefaultTokenTTL.String() {
		// DefaultTokenTTL.String() is "45m0s"; docs say "45m".
		want := "45m"
		if pwreset.DefaultTokenTTL != 45*time.Minute {
			t.Fatalf("pwreset.DefaultTokenTTL changed to %v; update PRIVACY + test", pwreset.DefaultTokenTTL)
		}
		if claims.PasswordResetTTLDefault != want {
			t.Fatalf("password-reset TTL default=%q, want %q", claims.PasswordResetTTLDefault, want)
		}
	}
	if !strings.Contains(body, "DAD_JOKE_FACTS_RETENTION_DAYS") {
		t.Fatal("PRIVACY must name DAD_JOKE_FACTS_RETENTION_DAYS")
	}
	if !strings.Contains(body, "DAD_JOKE_PASSWORD_RESET_TOKEN_TTL") {
		t.Fatal("PRIVACY must name DAD_JOKE_PASSWORD_RESET_TOKEN_TTL")
	}
	if !publicdocs.ProseMentionsRetentionDefault(body, store.FactRetentionDaysDefault) {
		t.Fatal("PRIVACY prose must state the facts retention default")
	}
	// Events must be described as fixed (not env-configurable) in current design.
	low := strings.ToLower(body)
	if !strings.Contains(low, "not configurable") && !strings.Contains(low, "not** configurable") {
		t.Fatal("PRIVACY must state events TTL is not configurable by env")
	}
}

func TestSAFETYMCPToolsMatchServer(t *testing.T) {
	t.Parallel()
	body := readRepoFile(t, publicdocs.SafetyPath)
	claims, err := publicdocs.ParseMCPToolClaims(body)
	if err != nil {
		t.Fatal(err)
	}
	specs := djmcp.ToolSpecs()
	if len(claims) != len(specs) {
		t.Fatalf("SAFETY lists %d tools, ToolSpecs has %d", len(claims), len(specs))
	}
	byName := map[string]djmcp.ToolSpec{}
	for _, s := range specs {
		byName[s.Name] = s
	}
	seen := map[string]bool{}
	for _, c := range claims {
		spec, ok := byName[c.Name]
		if !ok {
			t.Fatalf("SAFETY lists unknown tool %q (not in ToolSpecs)", c.Name)
		}
		if seen[c.Name] {
			t.Fatalf("duplicate tool %q in SAFETY", c.Name)
		}
		seen[c.Name] = true
		if c.Title != spec.Title {
			t.Fatalf("tool %q title=%q, want %q", c.Name, c.Title, spec.Title)
		}
		if c.ReadOnlyHint != spec.ReadOnlyHint {
			t.Fatalf("tool %q readOnlyHint=%v, want %v", c.Name, c.ReadOnlyHint, spec.ReadOnlyHint)
		}
		if c.DestructiveHint != spec.DestructiveHint {
			t.Fatalf("tool %q destructiveHint=%v, want %v", c.Name, c.DestructiveHint, spec.DestructiveHint)
		}
		if c.OpenWorldHint != spec.OpenWorldHint {
			t.Fatalf("tool %q openWorldHint=%v, want %v", c.Name, c.OpenWorldHint, spec.OpenWorldHint)
		}
	}
	for _, s := range specs {
		if !seen[s.Name] {
			t.Fatalf("SAFETY missing tool %q", s.Name)
		}
	}
	if len(claims) != 12 {
		t.Fatalf("expected exactly 12 MCP tools, got %d", len(claims))
	}
}

func TestEnvFlagsNamedInDocsExistInConfig(t *testing.T) {
	t.Parallel()
	privacy := readRepoFile(t, publicdocs.PrivacyPath)
	faq := readRepoFile(t, publicdocs.FAQPath)
	flags, err := publicdocs.EnvFlagsFromMarkedSections(privacy, faq)
	if err != nil {
		t.Fatal(err)
	}
	sources := []string{
		readRepoFile(t, "cmd/server/main.go"),
		readRepoFile(t, "deploy/env.example"),
		readRepoFile(t, "docker-compose.yml"),
		readRepoFile(t, "deploy/compose.prod.yml"),
	}
	joined := strings.Join(sources, "\n")
	for _, name := range flags {
		if !strings.Contains(joined, name) {
			t.Fatalf("env flag %q named in PRIVACY/FAQ not found in cmd/server/main.go, deploy/env.example, or compose files", name)
		}
	}
}

func TestREADMELinksPublicPages(t *testing.T) {
	t.Parallel()
	readme := readRepoFile(t, "README.md")
	for _, rel := range publicdocs.StablePublicPages() {
		if !strings.Contains(readme, rel) {
			t.Fatalf("README.md must link %s", rel)
		}
	}
	if !strings.Contains(readme, "permissive") {
		t.Fatal("README License section must note permissive license for separately packaged assistant plugins")
	}
	if !strings.Contains(readme, "AGPL-3.0") {
		t.Fatal("README License section must keep AGPL-3.0")
	}
}

func TestParseRetentionClaims_NegativeStaleDefault(t *testing.T) {
	t.Parallel()
	// Fixture uses a stale facts default that must not match store constants.
	stale := `<!-- docs-drift:retention -->
| **Facts** | Default **99** days (valid **1..365**). | ` + "`DAD_JOKE_FACTS_RETENTION_DAYS`" + ` (default ` + "`99`" + `) |
| **Events** | Fixed **30** days. Not configurable. | EventTTLSeconds |
| **Password-reset tokens** | default lifetime **45m** | ` + "`DAD_JOKE_PASSWORD_RESET_TOKEN_TTL`" + ` |
<!-- /docs-drift:retention -->`
	claims, err := publicdocs.ParseRetentionClaims(stale)
	if err != nil {
		t.Fatal(err)
	}
	if claims.FactsRetentionDaysDefault == store.FactRetentionDaysDefault {
		t.Fatal("negative fixture unexpectedly matched real default")
	}
	if claims.FactsRetentionDaysDefault != 99 {
		t.Fatalf("parsed stale default=%d, want 99", claims.FactsRetentionDaysDefault)
	}
}

func TestParseMCPToolClaims_NegativeMissingTool(t *testing.T) {
	t.Parallel()
	// Only one tool — must fail equality against ToolSpecs in the positive test;
	// here we assert the parser returns a set that cannot cover all 12.
	body := `<!-- docs-drift:mcp-tools -->
| Tool | Title | readOnlyHint | destructiveHint | openWorldHint | What |
| --- | --- | --- | --- | --- | --- |
| ` + "`list_machines`" + ` | List machines | true | false | false | x |
<!-- /docs-drift:mcp-tools -->`
	claims, err := publicdocs.ParseMCPToolClaims(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims) >= len(djmcp.ToolSpecs()) {
		t.Fatalf("negative fixture listed %d tools; want fewer than ToolSpecs (%d)", len(claims), len(djmcp.ToolSpecs()))
	}
}

func TestParseMCPToolClaims_NegativeWrongAnnotation(t *testing.T) {
	t.Parallel()
	// run_script marked read-only — must disagree with ToolSpecs.
	var b strings.Builder
	b.WriteString("<!-- docs-drift:mcp-tools -->\n")
	b.WriteString("| Tool | Title | readOnlyHint | destructiveHint | openWorldHint | What |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, s := range djmcp.ToolSpecs() {
		ro, dest, ow := s.ReadOnlyHint, s.DestructiveHint, s.OpenWorldHint
		if s.Name == "run_script" {
			ro, dest, ow = true, false, false // stale wrong annotations
		}
		b.WriteString("| `" + s.Name + "` | " + s.Title + " | ")
		b.WriteString(boolStr(ro) + " | " + boolStr(dest) + " | " + boolStr(ow) + " | x |\n")
	}
	b.WriteString("<!-- /docs-drift:mcp-tools -->\n")
	claims, err := publicdocs.ParseMCPToolClaims(b.String())
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]djmcp.ToolSpec{}
	for _, s := range djmcp.ToolSpecs() {
		byName[s.Name] = s
	}
	mismatched := false
	for _, c := range claims {
		spec := byName[c.Name]
		if c.ReadOnlyHint != spec.ReadOnlyHint || c.DestructiveHint != spec.DestructiveHint || c.OpenWorldHint != spec.OpenWorldHint {
			mismatched = true
			break
		}
	}
	if !mismatched {
		t.Fatal("negative fixture should disagree with ToolSpecs annotations")
	}
}

func boolStr(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func TestEnvFlags_NegativeUnknownVarWouldFailLookup(t *testing.T) {
	t.Parallel()
	body := `<!-- docs-drift:env-flags -->
- ` + "`DAD_JOKE_NOT_A_REAL_FLAG_XYZ`" + `
<!-- /docs-drift:env-flags -->`
	flags, err := publicdocs.EnvFlagsFromMarkedSections(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(flags) != 1 || flags[0] != "DAD_JOKE_NOT_A_REAL_FLAG_XYZ" {
		t.Fatalf("flags=%v", flags)
	}
	mainGo := readRepoFile(t, "cmd/server/main.go")
	if strings.Contains(mainGo, flags[0]) {
		t.Fatal("sentinel env var unexpectedly present in main.go")
	}
}
