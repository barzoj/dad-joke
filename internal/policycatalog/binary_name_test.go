package policycatalog_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/policycatalog"
)

func TestEmit_PublisherBinaryName_GUIDAndXML(t *testing.T) {
	t.Parallel()
	sid := childSID
	pub := "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US"

	rawStar, err := policycatalog.Emit(policycatalog.IDAppLockerBlockExe, map[string]any{
		"sid": sid, "mode": "enforce", "publisher": pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	rawExplicitStar, err := policycatalog.Emit(policycatalog.IDAppLockerBlockExe, map[string]any{
		"sid": sid, "mode": "enforce", "publisher": pub, "binary_name": "*",
	})
	if err != nil {
		t.Fatal(err)
	}
	rawGame, err := policycatalog.Emit(policycatalog.IDAppLockerBlockExe, map[string]any{
		"sid": sid, "mode": "enforce", "publisher": pub, "binary_name": "game.exe",
	})
	if err != nil {
		t.Fatal(err)
	}

	starGUIDs := publisherRuleGUIDs(t, rawStar)
	explicitGUIDs := publisherRuleGUIDs(t, rawExplicitStar)
	gameGUIDs := publisherRuleGUIDs(t, rawGame)
	if len(starGUIDs) != 1 || len(explicitGUIDs) != 1 || len(gameGUIDs) != 1 {
		t.Fatalf("guid counts star=%v explicit=%v game=%v", starGUIDs, explicitGUIDs, gameGUIDs)
	}
	if starGUIDs[0] != explicitGUIDs[0] {
		t.Fatalf("publisher without binary_name must keep same GUID as BinaryName=*: %s vs %s", starGUIDs[0], explicitGUIDs[0])
	}
	if starGUIDs[0] == gameGUIDs[0] {
		t.Fatalf("publisher+binary_name must get distinct GUID from BinaryName=*; both=%s", starGUIDs[0])
	}

	if !publisherXMLHasBinaryName(t, rawStar, "*") {
		t.Fatalf("star xml missing BinaryName=*:\n%s", rawStar)
	}
	if !publisherXMLHasBinaryName(t, rawGame, "game.exe") {
		t.Fatalf("game xml missing BinaryName=game.exe:\n%s", rawGame)
	}
}

func publisherXMLHasBinaryName(t *testing.T, raw json.RawMessage, want string) bool {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	machine, _ := doc["machine"].([]any)
	needle := `BinaryName="` + want + `"`
	for _, item := range machine {
		m, _ := item.(map[string]any)
		data, _ := m["data"].(string)
		if strings.Contains(data, "FilePublisherRule") && strings.Contains(data, needle) {
			return true
		}
	}
	return false
}

func TestEmit_BinaryNameNegatives(t *testing.T) {
	t.Parallel()
	pub := "O=EXAMPLE CORPORATION, L=REDMOND, S=WASHINGTON, C=US"
	cases := []struct {
		name   string
		params map[string]any
		want   string
	}{
		{
			name: "without_publisher",
			params: map[string]any{
				"sid": childSID, "mode": "enforce",
				"sha256": "0x" + strings.Repeat("ab", 32), "binary_name": "game.exe",
			},
			want: "binary_name",
		},
		{
			name: "path_sep",
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "publisher": pub,
				"binary_name": `dir\game.exe`,
			},
			want: "binary_name",
		},
		{
			name: "xml_char",
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "publisher": pub,
				"binary_name": `game".exe`,
			},
			want: "binary_name",
		},
		{
			name: "empty_when_provided",
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "publisher": pub,
				"binary_name": "",
			},
			want: "binary_name",
		},
		{
			name: "whitespace",
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "publisher": pub,
				"binary_name": "game exe",
			},
			want: "binary_name",
		},
		{
			name: "dotdot",
			params: map[string]any{
				"sid": childSID, "mode": "enforce", "publisher": pub,
				"binary_name": "..exe",
			},
			want: "binary_name",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := policycatalog.Emit(policycatalog.IDAppLockerBlockExe, tc.params)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err=%v want %q", err, tc.want)
			}
		})
	}
}

func publisherRuleGUIDs(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	machine, _ := doc["machine"].([]any)
	var out []string
	for _, item := range machine {
		m, _ := item.(map[string]any)
		key, _ := m["key"].(string)
		data, _ := m["data"].(string)
		// Deny publisher rules live under Exe; skip Appx Allow-all publisher baseline.
		if !strings.Contains(key, `\SrpV2\Exe\`) {
			continue
		}
		if !strings.Contains(data, "FilePublisherRule") {
			continue
		}
		// key = ...\SrpV2\Exe\<GUID>
		parts := strings.Split(key, `\`)
		out = append(out, parts[len(parts)-1])
	}
	return out
}
