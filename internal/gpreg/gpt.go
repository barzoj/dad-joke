package gpreg

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Registry CSE and Administrative Templates tool extension GUIDs (MS-GPOL).
const (
	CSERegistry = `{35378EAC-683F-11D2-A89A-00C04FBBCFA2}`
	ToolMachine = `{D02B1F72-3407-48AE-BA88-E8213C6761F1}`
	ToolUser    = `{D02B1F73-3407-48AE-BA88-E8213C6761F1}`
)

var (
	reVersion    = regexp.MustCompile(`(?i)^\s*Version\s*=\s*(\d+)\s*$`)
	reMachineExt = regexp.MustCompile(`(?i)^\s*gPCMachineExtensionNames\s*=\s*(.*)$`)
	reUserExt    = regexp.MustCompile(`(?i)^\s*gPCUserExtensionNames\s*=\s*(.*)$`)
	reSection    = regexp.MustCompile(`(?i)^\s*\[`)
	reGeneral    = regexp.MustCompile(`(?i)^\s*\[General\]\s*$`)
)

// GPT is a parsed GPT.INI (machine Local GPO or per-user gpt.ini).
type GPT struct {
	MachineVersion uint16
	UserVersion    uint16
	MachineExt     string
	UserExt        string
	other          []string
}

// ParseGPT reads Version words and CSE extension lists. Unknown lines are kept.
func ParseGPT(raw []byte) GPT {
	g := GPT{}
	if len(raw) == 0 {
		return g
	}
	text := string(raw)
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	inGeneral := false
	sawSection := false
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if reGeneral.MatchString(trim) {
			inGeneral = true
			sawSection = true
			continue
		}
		if reSection.MatchString(trim) {
			inGeneral = false
			sawSection = true
			g.other = append(g.other, line)
			continue
		}
		if m := reVersion.FindStringSubmatch(trim); m != nil && (!sawSection || inGeneral) {
			v, _ := strconv.ParseUint(m[1], 10, 32)
			// MS-GPOL file-system version: upper 16 bits are the user
			// configuration version; lower 16 bits are the computer version.
			g.UserVersion = uint16((v >> 16) & 0xffff) // #nosec G115
			g.MachineVersion = uint16(v & 0xffff)      // #nosec G115
			continue
		}
		if m := reMachineExt.FindStringSubmatch(trim); m != nil && (!sawSection || inGeneral) {
			g.MachineExt = strings.TrimSpace(m[1])
			continue
		}
		if m := reUserExt.FindStringSubmatch(trim); m != nil && (!sawSection || inGeneral) {
			g.UserExt = strings.TrimSpace(m[1])
			continue
		}
		if trim == "" && !sawSection {
			continue
		}
		g.other = append(g.other, line)
	}
	return g
}

// EncodeGPT writes a GPT.INI body with CRLF line endings.
// Version = (user version << 16) | computer version (MS-GPOL).
func EncodeGPT(g GPT) []byte {
	version := (uint32(g.UserVersion) << 16) | uint32(g.MachineVersion)
	var b strings.Builder
	b.WriteString("[General]\r\n")
	fmt.Fprintf(&b, "Version=%d\r\n", version)
	if g.MachineExt != "" {
		b.WriteString("gPCMachineExtensionNames=" + g.MachineExt + "\r\n")
	}
	if g.UserExt != "" {
		b.WriteString("gPCUserExtensionNames=" + g.UserExt + "\r\n")
	}
	for _, line := range g.other {
		if strings.TrimSpace(line) == "" {
			continue
		}
		b.WriteString(strings.TrimRight(line, "\r\n"))
		b.WriteString("\r\n")
	}
	return []byte(b.String())
}

// BumpMachine increments the computer version (low 16 bits of Version) and
// ensures the registry CSE pair is listed. Existing extension entries are
// preserved. The first bump of an empty machine GPT.INI is Version=1.
func BumpMachine(g GPT) GPT {
	g.MachineVersion = nextWord(g.MachineVersion)
	g.MachineExt = EnsureExtPair(g.MachineExt, CSERegistry, ToolMachine)
	return g
}

// BumpUser increments the user version (high 16 bits of Version) and ensures
// the registry CSE pair is listed. Existing extension entries are preserved.
// The computer word is left unchanged. The first bump of an empty per-user
// gpt.ini is Version=65536; a user word of 0 is what Windows treats as an
// empty per-user Local GPO.
func BumpUser(g GPT) GPT {
	g.UserVersion = nextWord(g.UserVersion)
	g.UserExt = EnsureExtPair(g.UserExt, CSERegistry, ToolUser)
	return g
}

func nextWord(v uint16) uint16 {
	if v == 0xffff {
		return 1
	}
	return v + 1
}

// EnsureExtPair appends [{CSE}{Tool}] if CSE is not already present.
func EnsureExtPair(list, cse, tool string) string {
	cseU := strings.ToUpper(cse)
	if cseU == "" {
		return list
	}
	up := strings.ToUpper(list)
	if strings.Contains(up, cseU) {
		return list
	}
	toolU := strings.ToUpper(tool)
	return list + "[" + cseU + toolU + "]"
}
