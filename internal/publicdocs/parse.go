package publicdocs

import (
	"bufio"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

var (
	envVarRe = regexp.MustCompile(`\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)\b`)
	mcpRowRe = regexp.MustCompile(
		`\|\s*` + "`" + `([a-z_]+)` + "`" + `\s*\|\s*([^|]+)\s*\|\s*(true|false)\s*\|\s*(true|false)\s*\|\s*(true|false)\s*\|`,
	)
	factsValidRe = regexp.MustCompile(`(?i)valid[^0-9]*(\d+)\.\.(\d+)`)
	pwResetTTLRe = regexp.MustCompile(`(?i)(?:default\s+lifetime\s+\*\*|default\s+\*\*|default\s+` + "`" + `)(\d+[smhd])`)
	boldIntRe    = regexp.MustCompile(`\*\*(\d+)\*\*`)
	boldDurRe    = regexp.MustCompile(`\*\*(\d+[smhd])\*\*|` + "`" + `(\d+[smhd])` + "`")
	anyIntRe     = regexp.MustCompile(`\d+`)
)

// RetentionClaims are machine-checked values extracted from PRIVACY.md.
type RetentionClaims struct {
	FactsRetentionDaysDefault int
	FactsRetentionDaysMin     int
	FactsRetentionDaysMax     int
	EventsTTLDays             int
	PasswordResetTTLDefault   string // e.g. "45m"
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
		case strings.Contains(line, "DAD_JOKE_PASSWORD_RESET_TOKEN_TTL"):
			if m := pwResetTTLRe.FindStringSubmatch(line); len(m) == 2 {
				c.PasswordResetTTLDefault = m[1]
			} else if m := boldDurRe.FindStringSubmatch(line); m != nil {
				if m[1] != "" {
					c.PasswordResetTTLDefault = m[1]
				} else {
					c.PasswordResetTTLDefault = m[2]
				}
			}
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
