package publicdocs

import (
	"bufio"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	envVarRe = regexp.MustCompile(`\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b`)
	mcpRowRe = regexp.MustCompile(
		`\|\s*` + "`" + `([a-z_]+)` + "`" + `\s*\|\s*([^|]+)\s*\|\s*(true|false)\s*\|\s*(true|false)\s*\|\s*(true|false)\s*\|`,
	)
	factsValidRe   = regexp.MustCompile(`(?i)valid[^0-9]*(\d+)\.\.(\d+)`)
	pwResetRangeRe = regexp.MustCompile("(?i)valid\\s+`([^`]+)`\\.\\.`([^`]+)`")
	pwResetTTLRe   = regexp.MustCompile(`(?i)(?:default\s+lifetime\s+\*\*|default\s+\*\*|default\s+` + "`" + `)(\d+[smhd])`)
	boldIntRe      = regexp.MustCompile(`\*\*(\d+)\*\*`)
	boldDurRe      = regexp.MustCompile(`\*\*(\d+[smhd])\*\*|` + "`" + `(\d+[smhd])` + "`")
	boldHourRe     = regexp.MustCompile(`(?i)\*\*(\d+)\s*hours?\*\*`)
	boldDayRe      = regexp.MustCompile(`(?i)\*\*(\d+)\s*days?\*\*`)
	anyIntRe       = regexp.MustCompile(`\d+`)
)

// RetentionClaims are machine-checked values extracted from PRIVACY.md.
type RetentionClaims struct {
	FactsRetentionDaysDefault int
	FactsRetentionDaysMin     int
	FactsRetentionDaysMax     int
	EventsTTLDays             int
	PasswordResetTTLDefault   string // e.g. "45m"
	PasswordResetTTLMin       string // e.g. "5m"
	PasswordResetTTLMax       string // e.g. "24h"
	SessionTTLDays            int
	OAuthAccess               time.Duration
	OAuthRefreshDays          int
	UsageDailyNoTTL           bool
	CompletedJobsNoTTL        bool
}

// MCPToolClaim is one row from the SAFETY.md docs-drift MCP table.
type MCPToolClaim struct {
	Name            string
	Title           string
	ReadOnlyHint    bool
	DestructiveHint bool
	OpenWorldHint   bool
}

// ExtractMarkedSection returns lines between <!-- docs-drift:name --> markers.
func ExtractMarkedSection(body, name string) (string, error) {
	start := "<!-- docs-drift:" + name + " -->"
	end := "<!-- /docs-drift:" + name + " -->"
	i := strings.Index(body, start)
	if i < 0 {
		return "", fmt.Errorf("missing marker %s", start)
	}
	rest := body[i+len(start):]
	j := strings.Index(rest, end)
	if j < 0 {
		return "", fmt.Errorf("missing marker %s", end)
	}
	return strings.TrimSpace(rest[:j]), nil
}

// ParseRetentionClaims reads the PRIVACY retention table section.
func ParseRetentionClaims(privacyBody string) (RetentionClaims, error) {
	section, err := ExtractMarkedSection(privacyBody, "retention")
	if err != nil {
		return RetentionClaims{}, err
	}
	var c RetentionClaims
	c.FactsRetentionDaysMin = -1
	c.FactsRetentionDaysMax = -1
	c.FactsRetentionDaysDefault = -1
	c.EventsTTLDays = -1
	c.SessionTTLDays = -1
	c.OAuthRefreshDays = -1

	scanner := bufio.NewScanner(strings.NewReader(section))
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.Contains(line, "|") {
			continue
		}
		low := strings.ToLower(line)
		switch {
		case strings.Contains(low, "facts") && strings.Contains(line, "DAD_JOKE_FACTS_RETENTION_DAYS"):
			days, err := firstInt(line)
			if err != nil {
				return RetentionClaims{}, fmt.Errorf("facts retention default: %w", err)
			}
			c.FactsRetentionDaysDefault = days
			if m := factsValidRe.FindStringSubmatch(line); len(m) == 3 {
				c.FactsRetentionDaysMin, _ = strconv.Atoi(m[1])
				c.FactsRetentionDaysMax, _ = strconv.Atoi(m[2])
			}
		case strings.Contains(low, "events") && (strings.Contains(low, "fixed") || strings.Contains(line, "EventTTLSeconds")):
			days, err := firstInt(line)
			if err != nil {
				return RetentionClaims{}, fmt.Errorf("events ttl days: %w", err)
			}
			c.EventsTTLDays = days
		case strings.Contains(low, "usage_daily"):
			c.UsageDailyNoTTL = strings.Contains(low, "not ttl") || strings.Contains(low, "not ttl'd") || strings.Contains(low, "not ttl’d")
		case strings.Contains(line, "DAD_JOKE_PASSWORD_RESET_TOKEN_TTL") || strings.Contains(low, "password-reset"):
			if m := pwResetTTLRe.FindStringSubmatch(line); len(m) == 2 {
				c.PasswordResetTTLDefault = m[1]
			} else if m := boldDurRe.FindStringSubmatch(line); m != nil {
				if m[1] != "" {
					c.PasswordResetTTLDefault = m[1]
				} else {
					c.PasswordResetTTLDefault = m[2]
				}
			}
			if m := pwResetRangeRe.FindStringSubmatch(line); len(m) == 3 {
				c.PasswordResetTTLMin = m[1]
				c.PasswordResetTTLMax = m[2]
			}
		case strings.Contains(low, "oauth access"):
			if m := boldHourRe.FindStringSubmatch(line); len(m) == 2 {
				n, _ := strconv.Atoi(m[1])
				c.OAuthAccess = time.Duration(n) * time.Hour
			}
		case strings.Contains(low, "oauth refresh"):
			if m := boldDayRe.FindStringSubmatch(line); len(m) == 2 {
				c.OAuthRefreshDays, _ = strconv.Atoi(m[1])
			}
		case strings.Contains(low, "user sessions") || (strings.Contains(low, "sessions") && strings.Contains(line, "SessionTTL")):
			if m := boldDayRe.FindStringSubmatch(line); len(m) == 2 {
				c.SessionTTLDays, _ = strconv.Atoi(m[1])
			}
		case strings.Contains(low, "completed jobs") || (strings.Contains(low, "jobs") && strings.Contains(low, "ttl")):
			c.CompletedJobsNoTTL = strings.Contains(low, "no mongo ttl") || strings.Contains(low, "no ttl")
		}
	}
	if err := scanner.Err(); err != nil {
		return RetentionClaims{}, err
	}
	if c.FactsRetentionDaysDefault < 0 {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing facts default days")
	}
	if c.FactsRetentionDaysMin < 0 || c.FactsRetentionDaysMax < 0 {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing facts valid min..max")
	}
	if c.EventsTTLDays < 0 {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing events ttl days")
	}
	if c.PasswordResetTTLDefault == "" {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing password-reset default TTL")
	}
	if c.PasswordResetTTLMin == "" || c.PasswordResetTTLMax == "" {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing password-reset valid min..max")
	}
	if c.SessionTTLDays < 0 {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing session TTL days")
	}
	if c.OAuthAccess <= 0 {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing OAuth access TTL")
	}
	if c.OAuthRefreshDays < 0 {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: missing OAuth refresh TTL days")
	}
	if !c.UsageDailyNoTTL {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: usage_daily must state not TTL'd")
	}
	if !c.CompletedJobsNoTTL {
		return RetentionClaims{}, fmt.Errorf("PRIVACY retention: completed jobs must state no Mongo TTL")
	}
	return c, nil
}

func firstInt(s string) (int, error) {
	if m := boldIntRe.FindStringSubmatch(s); m != nil {
		return strconv.Atoi(m[1])
	}
	m := anyIntRe.FindString(s)
	if m == "" {
		return 0, fmt.Errorf("no integer in %q", s)
	}
	return strconv.Atoi(m)
}

// CompactDuration formats a duration the way PRIVACY.md states bounds (5m, 45m, 24h).
func CompactDuration(d time.Duration) string {
	if d <= 0 {
		return d.String()
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%dm", int(d/time.Minute))
	}
	return d.String()
}

// ParseMCPToolClaims reads the SAFETY.md MCP tools table.
func ParseMCPToolClaims(safetyBody string) ([]MCPToolClaim, error) {
	section, err := ExtractMarkedSection(safetyBody, "mcp-tools")
	if err != nil {
		return nil, err
	}
	var out []MCPToolClaim
	seen := map[string]bool{}
	scanner := bufio.NewScanner(strings.NewReader(section))
	for scanner.Scan() {
		line := scanner.Text()
		m := mcpRowRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name := m[1]
		if seen[name] {
			return nil, fmt.Errorf("duplicate MCP tool row %q", name)
		}
		seen[name] = true
		out = append(out, MCPToolClaim{
			Name:            name,
			Title:           strings.TrimSpace(m[2]),
			ReadOnlyHint:    m[3] == "true",
			DestructiveHint: m[4] == "true",
			OpenWorldHint:   m[5] == "true",
		})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("SAFETY mcp-tools: no tool rows parsed")
	}
	return out, nil
}

// EnvFlagsFromMarkedSections collects ENV_VAR names from docs-drift:env-flags
// sections in the given bodies.
func EnvFlagsFromMarkedSections(bodies ...string) ([]string, error) {
	seen := map[string]bool{}
	var out []string
	for _, body := range bodies {
		section, err := ExtractMarkedSection(body, "env-flags")
		if err != nil {
			return nil, err
		}
		for _, name := range envVarRe.FindAllString(section, -1) {
			if seen[name] {
				continue
			}
			seen[name] = true
			out = append(out, name)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no env flags found in docs-drift:env-flags sections")
	}
	return out, nil
}

// MissingEnvFlags returns flag names that do not appear in configBlob.
func MissingEnvFlags(flags []string, configBlob string) []string {
	var missing []string
	for _, name := range flags {
		if !strings.Contains(configBlob, name) {
			missing = append(missing, name)
		}
	}
	return missing
}

// ProseMentionsRetentionDefault reports whether privacy prose states the facts default.
func ProseMentionsRetentionDefault(privacyBody string, days int) bool {
	if strings.Contains(privacyBody, fmt.Sprintf("default **%d**", days)) {
		return true
	}
	if strings.Contains(privacyBody, fmt.Sprintf("default `%d`", days)) {
		return true
	}
	return strings.Contains(privacyBody, "DAD_JOKE_FACTS_RETENTION_DAYS") &&
		strings.Contains(privacyBody, strconv.Itoa(days))
}

// IndexBlockHasExpireAfterSeconds reports whether the named coll: constant's
// EnsureIndexes block in indexes.go source sets ExpireAfterSeconds.
// Line endings are normalized so Windows checkouts (CRLF) match Linux.
func IndexBlockHasExpireAfterSeconds(indexesGoSrc, collConst string) (bool, error) {
	src := strings.ReplaceAll(indexesGoSrc, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")
	needle := "coll: " + collConst
	i := strings.Index(src, needle)
	if i < 0 {
		return false, fmt.Errorf("indexes.go missing %q", needle)
	}
	rest := src[i+len(needle):]
	// End at the next collection entry ("coll: Foo"), not a brittle indent match.
	next := strings.Index(rest, "\n\t\t\tcoll:")
	if next < 0 {
		// Fallback: any later "coll: " on its own assignment line.
		next = strings.Index(rest, "\ncoll: ")
	}
	block := rest
	if next >= 0 {
		block = rest[:next]
	}
	return strings.Contains(block, "SetExpireAfterSeconds") ||
		strings.Contains(block, "ExpireAfterSeconds:"), nil
}
