package policyapply

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
)

const (
	srpV2Prefix       = `Software\Policies\Microsoft\Windows\SrpV2`
	srpExeCol         = "Exe"
	srpValueName      = "Value"
	srpEnforcement    = "EnforcementMode"
	srpModeEnabled    = "Enabled"
	srpModeAudit      = "AuditOnly"
	srpModeNotCfg     = "NotConfigured"
	sidEveryone       = "S-1-1-0"
	sidAdministrators = "S-1-5-32-544"
	sidLocalSystem    = "S-1-5-18"
)

// ExePolicy is the Exe SrpV2 slice we reconcile into effective AppLocker.
type ExePolicy struct {
	Mode  string // Enabled | AuditOnly | NotConfigured | "" (absent)
	Rules []ExeRule
}

// ExeRule is one SrpV2 Exe\<GUID>\Value XML fragment.
type ExeRule struct {
	ID   string
	XML  string
	Kind string // FileHashRule | FilePublisherRule | FilePathRule | other
}

type srpEntry struct {
	Key   string
	Value string
	Type  string
	Data  json.RawMessage
}

// ExtractExePolicy pulls Exe SrpV2 entries from machine registry instructions.
// Non-Exe SrpV2 collections are ignored for enforcement in this ticket.
func ExtractExePolicy(entries []policy.RegistryEntry) (ExePolicy, error) {
	in := make([]srpEntry, 0, len(entries))
	for _, e := range entries {
		in = append(in, srpEntry{Key: e.Key, Value: e.Value, Type: e.Type, Data: e.Data})
	}
	return extractExePolicy(in)
}

// ExtractExePolicyFromOwned reads Exe rules we previously wrote (manifest).
func ExtractExePolicyFromOwned(owned []gpreg.Owned) ExePolicy {
	in := make([]srpEntry, 0, len(owned))
	for _, o := range owned {
		e := o.Entry
		se := srpEntry{Key: e.Key, Value: e.Value}
		switch e.Type {
		case gpreg.TypeDWORD:
			se.Type = "REG_DWORD"
			if len(e.Data) >= 4 {
				v := uint32(e.Data[0]) | uint32(e.Data[1])<<8 | uint32(e.Data[2])<<16 | uint32(e.Data[3])<<24
				se.Data = json.RawMessage(fmt.Sprintf("%d", v))
			}
		case gpreg.TypeSZ, gpreg.TypeExpandSZ:
			if e.Type == gpreg.TypeSZ {
				se.Type = "REG_SZ"
			} else {
				se.Type = "REG_EXPAND_SZ"
			}
			raw, err := json.Marshal(decodeUTF16Z(e.Data))
			if err != nil {
				continue
			}
			se.Data = raw
		default:
			continue
		}
		in = append(in, se)
	}
	p, err := extractExePolicy(in)
	if err != nil {
		return ExePolicy{}
	}
	return p
}

func extractExePolicy(entries []srpEntry) (ExePolicy, error) {
	var out ExePolicy
	for i, e := range entries {
		col, guid, kind, err := classifySrpEntry(e.Key, e.Value)
		if err != nil {
			return ExePolicy{}, fmt.Errorf("machine[%d]: %w", i, err)
		}
		if col == "" {
			continue
		}
		if !strings.EqualFold(col, srpExeCol) {
			continue // DLL/Script/MSI/Appx: not applied as AppLocker in T-27
		}
		switch kind {
		case srpKindEnforcement:
			mode, err := enforcementModeFromData(e.Type, e.Data)
			if err != nil {
				return ExePolicy{}, fmt.Errorf("machine[%d]: %w", i, err)
			}
			out.Mode = mode
		case srpKindRule:
			xmlStr, err := szDataString(e.Type, e.Data)
			if err != nil {
				return ExePolicy{}, fmt.Errorf("machine[%d]: %w", i, err)
			}
			rule, err := parseExeRule(guid, xmlStr)
			if err != nil {
				return ExePolicy{}, fmt.Errorf("machine[%d]: %w", i, err)
			}
			// Keep one rule per UniqueRuleIdConstraint Id (shared T-27 allow
			// baseline and overlapping scheduled/quota denies share GUIDs).
			dup := false
			low := strings.ToLower(strings.Trim(rule.ID, "{}"))
			for _, existing := range out.Rules {
				if strings.ToLower(strings.Trim(existing.ID, "{}")) == low {
					dup = true
					break
				}
			}
			if dup {
				continue
			}
			out.Rules = append(out.Rules, rule)
		}
	}
	return out, nil
}

func decodeUTF16Z(data []byte) string {
	if len(data) < 2 {
		return ""
	}
	n := len(data) / 2
	u := make([]uint16, n)
	for i := 0; i < n; i++ {
		u[i] = uint16(data[i*2]) | uint16(data[i*2+1])<<8
		if u[i] == 0 {
			u = u[:i]
			break
		}
	}
	var b strings.Builder
	for _, r := range u {
		b.WriteRune(rune(r))
	}
	return b.String()
}

const (
	srpKindNone        = 0
	srpKindEnforcement = 1
	srpKindRule        = 2
)

func classifySrpEntry(key, value string) (collection, guid string, kind int, err error) {
	key = strings.ReplaceAll(key, "/", `\`)
	if !strings.HasPrefix(strings.ToLower(key), strings.ToLower(srpV2Prefix)) {
		return "", "", srpKindNone, nil
	}
	rest := key[len(srpV2Prefix):]
	rest = strings.TrimPrefix(rest, `\`)
	if rest == "" {
		return "", "", srpKindNone, nil
	}
	parts := strings.Split(rest, `\`)
	if len(parts) == 1 {
		collection = parts[0]
		if strings.EqualFold(value, srpEnforcement) {
			return collection, "", srpKindEnforcement, nil
		}
		return collection, "", srpKindNone, nil
	}
	if len(parts) == 2 {
		collection, guid = parts[0], parts[1]
		if strings.EqualFold(value, srpValueName) {
			if !looksLikeGUID(guid) {
				return "", "", 0, fmt.Errorf("SrpV2 rule key must be a GUID, got %q", guid)
			}
			return collection, guid, srpKindRule, nil
		}
	}
	return "", "", srpKindNone, nil
}

func looksLikeGUID(s string) bool {
	s = strings.Trim(s, "{}")
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !isHex(c) {
				return false
			}
		}
	}
	return true
}

func isHex(r rune) bool {
	return (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')
}

func enforcementModeFromData(typ string, data json.RawMessage) (string, error) {
	if !strings.EqualFold(typ, "REG_DWORD") {
		return "", fmt.Errorf("EnforcementMode must be REG_DWORD")
	}
	raw := strings.TrimSpace(string(data))
	switch raw {
	case "1":
		return srpModeEnabled, nil
	case "0":
		return srpModeAudit, nil
	case "2":
		return srpModeNotCfg, nil
	default:
		return "", fmt.Errorf("EnforcementMode data %q is not 0/1/2", raw)
	}
}

func szDataString(typ string, data json.RawMessage) (string, error) {
	if !strings.EqualFold(typ, "REG_SZ") && !strings.EqualFold(typ, "REG_EXPAND_SZ") {
		return "", fmt.Errorf("SrpV2 Value must be REG_SZ")
	}
	raw := strings.TrimSpace(string(data))
	if len(raw) == 0 || raw == "null" {
		return "", fmt.Errorf("SrpV2 Value data is empty")
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		// Allow raw XML when callers pass unquoted content in tests.
		if raw[0] == '<' {
			return raw, nil
		}
		return "", fmt.Errorf("SrpV2 Value data: %w", err)
	}
	return s, nil
}

type xmlRule struct {
	XMLName xml.Name
	ID      string `xml:"Id,attr"`
	Action  string `xml:"Action,attr"`
	SID     string `xml:"UserOrGroupSid,attr"`
	Inner   []byte `xml:",innerxml"`
}

func parseExeRule(guid, xmlStr string) (ExeRule, error) {
	xmlStr = strings.TrimSpace(xmlStr)
	if xmlStr == "" {
		return ExeRule{}, fmt.Errorf("empty rule XML")
	}
	dec := xml.NewDecoder(strings.NewReader(xmlStr))
	var r xmlRule
	if err := dec.Decode(&r); err != nil {
		return ExeRule{}, fmt.Errorf("parse rule XML: %w", err)
	}
	id := strings.Trim(guid, "{}")
	kind := r.XMLName.Local
	return ExeRule{ID: id, XML: xmlStr, Kind: kind}, nil
}

// ValidateExePolicy enforces T-27 safety: writable path rejection, privileged
// deny SIDs, and refuse deny-all-without-allow. Empty (no mode, no rules) is OK.
func ValidateExePolicy(p ExePolicy) error {
	if len(p.Rules) == 0 && (p.Mode == "" || p.Mode == srpModeNotCfg) {
		return nil
	}
	var hasAllowBaseline bool
	var hasDeny bool
	for _, rule := range p.Rules {
		action, sid, pathCond, hasHash, hasPub, err := inspectRule(rule.XML)
		if err != nil {
			return fmt.Errorf("rule %s: %w", rule.ID, err)
		}
		if strings.EqualFold(action, "Deny") {
			hasDeny = true
			if isPrivilegedDenySID(sid) {
				return fmt.Errorf("rule %s: Deny must not target privileged SID %s", rule.ID, sid)
			}
		}
		if strings.EqualFold(action, "Allow") && isAllowBaseline(sid, pathCond) {
			hasAllowBaseline = true
		}
		if pathCond != "" && policy.IsUserWritablePath(pathCond) && !hasHash && !hasPub {
			return fmt.Errorf("rule %s: Exe path %q is user-writable and has no hash or publisher condition", rule.ID, pathCond)
		}
	}
	mode := p.Mode
	if mode == "" && len(p.Rules) > 0 {
		mode = srpModeEnabled
	}
	if mode == srpModeEnabled || mode == srpModeAudit {
		if len(p.Rules) == 0 {
			return fmt.Errorf("exe EnforcementMode=%s with zero rules would deny all; refuse", mode)
		}
		if hasDeny && !hasAllowBaseline {
			return fmt.Errorf("exe rules include Deny without an allow baseline (Everyone Path=* or %%WINDIR%%/%%PROGRAMFILES%% allows); refuse")
		}
		if !hasAllowBaseline && mode == srpModeEnabled {
			return fmt.Errorf("exe EnforcementMode=Enabled without an allow baseline; refuse")
		}
	}
	return nil
}

func isPrivilegedDenySID(sid string) bool {
	sid = strings.TrimSpace(sid)
	switch strings.ToUpper(sid) {
	case sidLocalSystem, "S-1-5-19", "S-1-5-20", sidAdministrators:
		return true
	}
	if strings.HasPrefix(strings.ToUpper(sid), "S-1-5-21-") && strings.HasSuffix(sid, "-500") {
		return true
	}
	return false
}

func isAllowBaseline(sid, path string) bool {
	p := strings.TrimSpace(path)
	p = strings.ReplaceAll(p, "/", `\`)
	upper := strings.ToUpper(p)
	if strings.EqualFold(sid, sidAdministrators) && upper == "*" {
		return true
	}
	if !strings.EqualFold(sid, sidEveryone) {
		return false
	}
	switch upper {
	case "*", `%WINDIR%\*`, `%PROGRAMFILES%\*`, `%OSDRIVE%\PROGRAM FILES\*`:
		return true
	default:
		return false
	}
}

func inspectRule(xmlStr string) (action, sid, pathCond string, hasHash, hasPub bool, err error) {
	dec := xml.NewDecoder(strings.NewReader(xmlStr))
	var r xmlRule
	if err := dec.Decode(&r); err != nil {
		return "", "", "", false, false, err
	}
	action, sid = r.Action, r.SID
	inner := string(r.Inner)
	hasHash = strings.Contains(inner, "FileHashCondition") || strings.Contains(inner, "<FileHash ")
	hasPub = strings.Contains(inner, "FilePublisherCondition")
	if i := strings.Index(inner, `Path="`); i >= 0 {
		rest := inner[i+6:]
		if j := strings.Index(rest, `"`); j >= 0 {
			pathCond = rest[:j]
		}
	}
	return action, sid, pathCond, hasHash, hasPub, nil
}

// OurExeRuleIDs returns lowercase GUIDs we own in an ExePolicy.
func OurExeRuleIDs(p ExePolicy) []string {
	ids := make([]string, 0, len(p.Rules))
	for _, r := range p.Rules {
		ids = append(ids, strings.ToLower(strings.Trim(r.ID, "{}")))
	}
	return ids
}

// OwnedSrpV2 reports whether any owned machine entry is under SrpV2.
func OwnedSrpV2(owned []gpreg.Owned) bool {
	for _, o := range owned {
		if strings.HasPrefix(strings.ToLower(o.Entry.Key), strings.ToLower(srpV2Prefix)) {
			return true
		}
	}
	return false
}

// BuildAppLockerPolicyXML builds a full AppLockerPolicy document for Exe.
func BuildAppLockerPolicyXML(p ExePolicy) (string, error) {
	mode := p.Mode
	if mode == "" {
		if len(p.Rules) == 0 {
			mode = srpModeNotCfg
		} else {
			mode = srpModeEnabled
		}
	}
	var b strings.Builder
	b.WriteString(`<AppLockerPolicy Version="1">`)
	b.WriteString(`<RuleCollection Type="Exe" EnforcementMode="`)
	b.WriteString(mode)
	b.WriteString(`">`)
	for _, r := range p.Rules {
		b.WriteString(strings.TrimSpace(r.XML))
	}
	b.WriteString(`</RuleCollection>`)
	b.WriteString(`</AppLockerPolicy>`)
	return b.String(), nil
}

// HasAllowBaseline reports whether p includes a safe allow baseline rule.
func HasAllowBaseline(p ExePolicy) bool {
	for _, rule := range p.Rules {
		_, sid, pathCond, _, _, err := inspectRule(rule.XML)
		if err != nil {
			continue
		}
		if isAllowBaseline(sid, pathCond) {
			return true
		}
	}
	return false
}

// NormalizePathForCompare lowercases and cleans separators.
func NormalizePathForCompare(p string) string {
	p = strings.ReplaceAll(p, "/", `\`)
	return strings.Map(func(r rune) rune {
		return unicode.ToLower(r)
	}, filepath.Clean(p))
}

// EmptyExePolicy is true when there is nothing for us to enforce.
func EmptyExePolicy(p ExePolicy) bool {
	return len(p.Rules) == 0 && (p.Mode == "" || p.Mode == srpModeNotCfg)
}

// exePolicyEqual reports whether two Exe policies describe the same owned state.
func exePolicyEqual(a, b ExePolicy) bool {
	if a.Mode != b.Mode {
		return false
	}
	if len(a.Rules) != len(b.Rules) {
		return false
	}
	byID := make(map[string]string, len(a.Rules))
	for _, r := range a.Rules {
		id := strings.ToLower(strings.Trim(r.ID, "{}"))
		byID[id] = strings.TrimSpace(r.XML)
	}
	for _, r := range b.Rules {
		id := strings.ToLower(strings.Trim(r.ID, "{}"))
		xml, ok := byID[id]
		if !ok || xml != strings.TrimSpace(r.XML) {
			return false
		}
	}
	return true
}

// MergeAppLockerExeXML merges our desired Exe rules into an existing local
// AppLockerPolicy XML while preserving foreign Exe rules (and other collections).
// previousIDs are rule GUIDs we owned last time (removed if not in desired).
func MergeAppLockerExeXML(existingXML string, desired ExePolicy, previousIDs []string) (string, error) {
	prev := map[string]struct{}{}
	for _, id := range previousIDs {
		prev[strings.ToLower(strings.Trim(id, "{}"))] = struct{}{}
	}
	desiredIDs := map[string]struct{}{}
	for _, r := range desired.Rules {
		desiredIDs[strings.ToLower(strings.Trim(r.ID, "{}"))] = struct{}{}
	}

	type ruleFrag struct {
		id  string
		xml string
	}
	var foreign []ruleFrag
	otherCollections := ""
	existingMode := ""

	if strings.TrimSpace(existingXML) != "" {
		type collection struct {
			Type            string `xml:"Type,attr"`
			EnforcementMode string `xml:"EnforcementMode,attr"`
			Inner           string `xml:",innerxml"`
		}
		type policyDoc struct {
			XMLName     xml.Name     `xml:"AppLockerPolicy"`
			Version     string       `xml:"Version,attr"`
			Collections []collection `xml:"RuleCollection"`
		}
		var doc policyDoc
		if err := xml.Unmarshal([]byte(existingXML), &doc); err != nil {
			// Unreadable existing policy: replace with ours only.
			return BuildAppLockerPolicyXML(desired)
		}
		for _, c := range doc.Collections {
			if !strings.EqualFold(c.Type, srpExeCol) {
				otherCollections += fmt.Sprintf(`<RuleCollection Type="%s" EnforcementMode="%s">%s</RuleCollection>`,
					xmlEscapeAttr(c.Type), xmlEscapeAttr(c.EnforcementMode), c.Inner)
				continue
			}
			existingMode = c.EnforcementMode
			// Split child rules roughly by top-level elements.
			for _, frag := range splitRuleFragments(c.Inner) {
				id := ruleIDFromFragment(frag)
				low := strings.ToLower(strings.Trim(id, "{}"))
				if _, ours := prev[low]; ours {
					continue
				}
				if _, ours := desiredIDs[low]; ours {
					continue
				}
				foreign = append(foreign, ruleFrag{id: id, xml: frag})
			}
		}
	}

	if EmptyExePolicy(desired) && len(foreign) == 0 {
		// No our rules and no foreign Exe rules → NotConfigured flush-friendly policy.
		return `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="NotConfigured"></RuleCollection></AppLockerPolicy>`, nil
	}

	mode := desired.Mode
	if mode == "" || mode == srpModeNotCfg {
		if len(desired.Rules) == 0 {
			if existingMode != "" && !strings.EqualFold(existingMode, srpModeNotCfg) {
				mode = existingMode
			} else {
				mode = srpModeNotCfg
			}
			if len(foreign) == 0 {
				mode = srpModeNotCfg
			}
		} else {
			mode = srpModeEnabled
		}
	}

	var b strings.Builder
	b.WriteString(`<AppLockerPolicy Version="1">`)
	b.WriteString(`<RuleCollection Type="Exe" EnforcementMode="`)
	b.WriteString(mode)
	b.WriteString(`">`)
	for _, f := range foreign {
		b.WriteString(strings.TrimSpace(f.xml))
	}
	for _, r := range desired.Rules {
		b.WriteString(strings.TrimSpace(r.XML))
	}
	b.WriteString(`</RuleCollection>`)
	b.WriteString(otherCollections)
	b.WriteString(`</AppLockerPolicy>`)
	return b.String(), nil
}

func xmlEscapeAttr(s string) string {
	s = strings.ReplaceAll(s, `&`, `&amp;`)
	s = strings.ReplaceAll(s, `"`, `&quot;`)
	s = strings.ReplaceAll(s, `<`, `&lt;`)
	return s
}

func splitRuleFragments(inner string) []string {
	inner = strings.TrimSpace(inner)
	if inner == "" {
		return nil
	}
	var out []string
	for {
		inner = strings.TrimSpace(inner)
		if inner == "" {
			break
		}
		if inner[0] != '<' {
			break
		}
		endName := 1
		for endName < len(inner) && inner[endName] != ' ' && inner[endName] != '>' {
			endName++
		}
		name := inner[1:endName]
		closeTag := "</" + name + ">"
		idx := strings.Index(inner, closeTag)
		if idx < 0 {
			out = append(out, inner)
			break
		}
		frag := inner[:idx+len(closeTag)]
		out = append(out, frag)
		inner = inner[idx+len(closeTag):]
	}
	return out
}

func ruleIDFromFragment(frag string) string {
	const key = `Id="`
	i := strings.Index(frag, key)
	if i < 0 {
		i = strings.Index(frag, `id="`)
		if i < 0 {
			return ""
		}
	}
	rest := frag[i+len(key):]
	j := strings.Index(rest, `"`)
	if j < 0 {
		return ""
	}
	return strings.Trim(rest[:j], "{}")
}
