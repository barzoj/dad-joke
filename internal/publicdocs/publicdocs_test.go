package publicdocs_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/createuser"
	djmcp "github.com/barzoj/dad-joke/internal/mcp"
	"github.com/barzoj/dad-joke/internal/oauth"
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

func configSourcesBlob(t *testing.T) string {
	t.Helper()
	return strings.Join([]string{
		readRepoFile(t, "cmd/server/main.go"),
		readRepoFile(t, "deploy/env.example"),
		readRepoFile(t, "docker-compose.yml"),
		readRepoFile(t, "deploy/compose.prod.yml"),
	}, "\n")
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
	wantPWDefault := publicdocs.CompactDuration(pwreset.DefaultTokenTTL)
	if claims.PasswordResetTTLDefault != wantPWDefault {
		t.Fatalf("password-reset TTL default=%q, want %q (pwreset.DefaultTokenTTL)",
			claims.PasswordResetTTLDefault, wantPWDefault)
	}
	wantPWMin := publicdocs.CompactDuration(pwreset.MinTokenTTL)
	wantPWMax := publicdocs.CompactDuration(pwreset.MaxTokenTTL)
	if claims.PasswordResetTTLMin != wantPWMin || claims.PasswordResetTTLMax != wantPWMax {
		t.Fatalf("password-reset valid %s..%s, want %s..%s",
			claims.PasswordResetTTLMin, claims.PasswordResetTTLMax, wantPWMin, wantPWMax)
	}
	wantSessionDays := int(createuser.SessionTTL / (24 * time.Hour))
	if claims.SessionTTLDays != wantSessionDays {
		t.Fatalf("session TTL days=%d, want %d (createuser.SessionTTL=%v)",
			claims.SessionTTLDays, wantSessionDays, createuser.SessionTTL)
	}
	if claims.OAuthAccess != oauth.AccessTokenTTL {
		t.Fatalf("OAuth access TTL=%v, want oauth.AccessTokenTTL=%v", claims.OAuthAccess, oauth.AccessTokenTTL)
	}
	wantRefreshDays := int(oauth.RefreshTokenTTL / (24 * time.Hour))
	if claims.OAuthRefreshDays != wantRefreshDays {
		t.Fatalf("OAuth refresh days=%d, want %d (oauth.RefreshTokenTTL=%v)",
			claims.OAuthRefreshDays, wantRefreshDays, oauth.RefreshTokenTTL)
	}
	if !claims.UsageDailyNoTTL {
		t.Fatal("PRIVACY must state usage_daily is not TTL'd")
	}
	if !claims.CompletedJobsNoTTL {
		t.Fatal("PRIVACY must state completed jobs have no Mongo TTL")
	}

	indexes := readRepoFile(t, "internal/store/mongo/indexes.go")
	jobsTTL, err := publicdocs.IndexBlockHasExpireAfterSeconds(indexes, "collJobs")
	if err != nil {
		t.Fatal(err)
	}
	if jobsTTL {
		t.Fatal("indexes.go collJobs unexpectedly has ExpireAfterSeconds; update PRIVACY + this assertion")
	}
	usageTTL, err := publicdocs.IndexBlockHasExpireAfterSeconds(indexes, "collUsageDaily")
	if err != nil {
		t.Fatal(err)
	}
	if usageTTL {
		t.Fatal("indexes.go collUsageDaily unexpectedly has ExpireAfterSeconds; update PRIVACY + this assertion")
	}
	// Sanity: known TTL collections still declare ExpireAfterSeconds.
	eventsTTL, err := publicdocs.IndexBlockHasExpireAfterSeconds(indexes, "collEvents")
	if err != nil {
		t.Fatal(err)
	}
	if !eventsTTL {
		t.Fatal("indexes.go collEvents missing ExpireAfterSeconds (test harness broken)")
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
	low := strings.ToLower(body)
	if !strings.Contains(low, "not configurable") && !strings.Contains(low, "not** configurable") {
		t.Fatal("PRIVACY must state events TTL is not configurable by env")
	}
	if !strings.Contains(body, "`queue.dropped`") || !strings.Contains(body, "`session.restarted`") {
		t.Fatal("PRIVACY must name exact fact kinds queue.dropped and session.restarted")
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

	// Prose pin: SAFETY claims every tool has idempotentHint=false.
	if !strings.Contains(body, "idempotentHint=false") {
		t.Fatal("SAFETY must state idempotentHint=false for the tool set")
	}
	for _, s := range specs {
		if s.IdempotentHint {
			t.Fatalf("ToolSpecs %q has IdempotentHint=true; SAFETY prose / ToolSpecs disagree", s.Name)
		}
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
	if missing := publicdocs.MissingEnvFlags(flags, configSourcesBlob(t)); len(missing) != 0 {
		t.Fatalf("env flags named in PRIVACY/FAQ missing from config sources: %v", missing)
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

func TestParseRetentionClaims_NegativeStaleValues(t *testing.T) {
	t.Parallel()
	stale := `<!-- docs-drift:retention -->
| **Facts** | Default **99** days (valid **1..365**). | ` + "`DAD_JOKE_FACTS_RETENTION_DAYS`" + ` (default ` + "`99`" + `) |
| **Events** | Fixed **30** days. Not configurable. | EventTTLSeconds |
| **usage_daily** | Not TTL'd by facts retention | — |
| **Password-reset tokens** | default lifetime **45m** (valid ` + "`5m`" + `..` + "`24h`" + `) | ` + "`DAD_JOKE_PASSWORD_RESET_TOKEN_TTL`" + ` |
| **OAuth access tokens** | **1 hour** | code |
| **OAuth refresh tokens** | **30 days** | code |
| **User sessions** | **7 days** | SessionTTL |
| **Completed jobs** | No Mongo TTL auto-delete in current indexes | — |
<!-- /docs-drift:retention -->`
	claims, err := publicdocs.ParseRetentionClaims(stale)
	if err != nil {
		t.Fatal(err)
	}
	if claims.FactsRetentionDaysDefault == store.FactRetentionDaysDefault {
		t.Fatal("negative fixture unexpectedly matched real facts default")
	}
	if claims.FactsRetentionDaysDefault != 99 {
		t.Fatalf("parsed stale facts default=%d, want 99", claims.FactsRetentionDaysDefault)
	}

	staleSessions := strings.Replace(stale, "Default **99** days", "Default **30** days", 1)
	staleSessions = strings.Replace(staleSessions, "**7 days**", "**99 days**", 1)
	claims, err = publicdocs.ParseRetentionClaims(staleSessions)
	if err != nil {
		t.Fatal(err)
	}
	wantSessionDays := int(createuser.SessionTTL / (24 * time.Hour))
	if claims.SessionTTLDays == wantSessionDays {
		t.Fatal("negative fixture unexpectedly matched real session TTL")
	}
	if claims.SessionTTLDays != 99 {
		t.Fatalf("parsed stale session days=%d, want 99", claims.SessionTTLDays)
	}

	staleOAuth := strings.Replace(stale, "Default **99** days", "Default **30** days", 1)
	staleOAuth = strings.Replace(staleOAuth, "**1 hour**", "**9 hours**", 1)
	claims, err = publicdocs.ParseRetentionClaims(staleOAuth)
	if err != nil {
		t.Fatal(err)
	}
	if claims.OAuthAccess == oauth.AccessTokenTTL {
		t.Fatal("negative fixture unexpectedly matched real OAuth access TTL")
	}
	if claims.OAuthAccess != 9*time.Hour {
		t.Fatalf("parsed stale OAuth access=%v, want 9h", claims.OAuthAccess)
	}

	staleRefresh := strings.Replace(stale, "Default **99** days", "Default **30** days", 1)
	staleRefresh = strings.Replace(staleRefresh, "**30 days**", "**99 days**", 1)
	claims, err = publicdocs.ParseRetentionClaims(staleRefresh)
	if err != nil {
		t.Fatal(err)
	}
	wantRefreshDays := int(oauth.RefreshTokenTTL / (24 * time.Hour))
	if claims.OAuthRefreshDays == wantRefreshDays {
		t.Fatal("negative fixture unexpectedly matched real OAuth refresh days")
	}

	stalePWRange := strings.Replace(stale, "Default **99** days", "Default **30** days", 1)
	stalePWRange = strings.Replace(stalePWRange, "`5m`..`24h`", "`1m`..`24h`", 1)
	claims, err = publicdocs.ParseRetentionClaims(stalePWRange)
	if err != nil {
		t.Fatal(err)
	}
	if claims.PasswordResetTTLMin == publicdocs.CompactDuration(pwreset.MinTokenTTL) {
		t.Fatal("negative fixture unexpectedly matched real password-reset min TTL")
	}
}

func TestParseMCPToolClaims_NegativeMissingTool(t *testing.T) {
	t.Parallel()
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
	var b strings.Builder
	b.WriteString("<!-- docs-drift:mcp-tools -->\n")
	b.WriteString("| Tool | Title | readOnlyHint | destructiveHint | openWorldHint | What |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
	for _, s := range djmcp.ToolSpecs() {
		ro, dest, ow := s.ReadOnlyHint, s.DestructiveHint, s.OpenWorldHint
		if s.Name == "run_script" {
			ro, dest, ow = true, false, false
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

func TestEnvFlags_NegativeUnknownVarFailsExistenceCheck(t *testing.T) {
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
	missing := publicdocs.MissingEnvFlags(flags, configSourcesBlob(t))
	if len(missing) != 1 || missing[0] != flags[0] {
		t.Fatalf("existence check should fail for sentinel env var; missing=%v", missing)
	}
}

func TestIndexBlockHasExpireAfterSeconds_NegativeJobs(t *testing.T) {
	t.Parallel()
	// Synthetic indexes snippet: jobs with a TTL must be detected.
	src := `
		{
			coll: collJobs,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{{Key: "expires_at", Value: 1}},
					Options: options.Index().SetExpireAfterSeconds(0).SetName("ttl_jobs"),
				},
			},
		},
		{
			coll: collUsageDaily,
			models: []mongo.IndexModel{{
				Keys: bson.D{{Key: "date", Value: 1}},
				Options: options.Index().SetName("idx_usage"),
			}},
		},
`
	has, err := publicdocs.IndexBlockHasExpireAfterSeconds(src, "collJobs")
	if err != nil {
		t.Fatal(err)
	}
	if !has {
		t.Fatal("expected collJobs TTL detection on synthetic fixture")
	}
	hasUsage, err := publicdocs.IndexBlockHasExpireAfterSeconds(src, "collUsageDaily")
	if err != nil {
		t.Fatal(err)
	}
	if hasUsage {
		t.Fatal("collUsageDaily fixture should not report TTL")
	}
}

func TestIndexBlockHasExpireAfterSeconds_CRLFDoesNotBleedIntoNextColl(t *testing.T) {
	t.Parallel()
	// Mirrors indexes.go shape with Windows CRLF: jobs has expires_at key but
	// no TTL; events has SetExpireAfterSeconds. Block parsing must not bleed.
	src := strings.ReplaceAll(`
		{
			coll: collJobs,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{{Key: "expires_at", Value: 1}},
					Options: options.Index().SetName("idx_jobs_pending"),
				},
			},
		},
		{
			coll: collEvents,
			models: []mongo.IndexModel{
				{
					Keys: bson.D{{Key: "ts", Value: 1}},
					Options: options.Index().SetExpireAfterSeconds(30).SetName("ttl_events_ts"),
				},
			},
		},
`, "\n", "\r\n")
	hasJobs, err := publicdocs.IndexBlockHasExpireAfterSeconds(src, "collJobs")
	if err != nil {
		t.Fatal(err)
	}
	if hasJobs {
		t.Fatal("collJobs must not inherit collEvents ExpireAfterSeconds under CRLF")
	}
	hasEvents, err := publicdocs.IndexBlockHasExpireAfterSeconds(src, "collEvents")
	if err != nil {
		t.Fatal(err)
	}
	if !hasEvents {
		t.Fatal("collEvents should still report ExpireAfterSeconds under CRLF")
	}
}
