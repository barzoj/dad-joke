package policyapply

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/barzoj/dad-joke/internal/gpreg"
	"github.com/barzoj/dad-joke/internal/policy"
)

const (
	testDenyGUID  = "11111111-1111-4111-8111-111111111111"
	testAllowGUID = "22222222-2222-4222-8222-222222222222"
	testPathGUID  = "33333333-3333-4333-8333-333333333333"
	testUserSID   = "S-1-5-21-1-2-3-1001"
)

func allowAllXML(id string) string {
	return `<FilePathRule Id="` + id + `" Name="Allow All" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>`
}

func allowAdminsXML(id string) string {
	return `<FilePathRule Id="` + id + `" Name="Allow Admins" Description="" UserOrGroupSid="S-1-5-32-544" Action="Allow"><Conditions><FilePathCondition Path="*" /></Conditions></FilePathRule>`
}

func hashDenyXML(id, sid, hash string) string {
	return `<FileHashRule Id="` + id + `" Name="Deny probe" Description="" UserOrGroupSid="` + sid + `" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA256" Data="` + hash + `" SourceFileName="probe.exe" SourceFileLength="1" /></FileHashCondition></Conditions></FileHashRule>`
}

func pathDenyXML(id, sid, path string) string {
	return `<FilePathRule Id="` + id + `" Name="Deny path" Description="" UserOrGroupSid="` + sid + `" Action="Deny"><Conditions><FilePathCondition Path="` + path + `" /></Conditions></FilePathRule>`
}

func szEntry(key, value, data string) policy.RegistryEntry {
	raw, _ := json.Marshal(data)
	return policy.RegistryEntry{Key: key, Value: value, Type: "REG_SZ", Op: "set", Data: raw}
}

func TestExtractExePolicy_OwnsSrpV2IgnoresForeign(t *testing.T) {
	t.Parallel()
	entries := []policy.RegistryEntry{
		{Key: `Software\Policies\DadJoke`, Value: "Marker", Type: "REG_DWORD", Op: "set", Data: json.RawMessage("1")},
		{Key: `Software\Policies\Microsoft\Windows\SrpV2\Exe`, Value: "EnforcementMode", Type: "REG_DWORD", Op: "set", Data: json.RawMessage("1")},
		szEntry(`Software\Policies\Microsoft\Windows\SrpV2\Exe\`+testAllowGUID, "Value", allowAllXML(testAllowGUID)),
		szEntry(`Software\Policies\Microsoft\Windows\SrpV2\Exe\`+testDenyGUID, "Value", hashDenyXML(testDenyGUID, testUserSID, "0xABCD")),
		szEntry(`Software\Policies\Microsoft\Windows\SrpV2\Dll\`+testPathGUID, "Value", pathDenyXML(testPathGUID, testUserSID, `C:\Windows\System32\x.dll`)),
	}
	p, err := ExtractExePolicy(entries)
	if err != nil {
		t.Fatal(err)
	}
	if p.Mode != srpModeEnabled {
		t.Fatalf("mode=%q", p.Mode)
	}
	if len(p.Rules) != 2 {
		t.Fatalf("rules=%d want 2 (Dll ignored)", len(p.Rules))
	}
}

func TestValidateExePolicy_WritablePathTable(t *testing.T) {
	t.Parallel()
	cases := []struct {
		path    string
		wantErr bool
	}{
		{`%LOCALAPPDATA%\Games\cheat.exe`, true},
		{`%USERPROFILE%\Downloads\a.exe`, true},
		{`%TEMP%\x.exe`, true},
		{`C:\Users\child\AppData\Local\a.exe`, true},
		{`%WINDIR%\System32\notepad.exe`, false},
		{`%PROGRAMFILES%\DadJokeE2E\probe.exe`, false},
		{`C:\Program Files\DadJokeE2E\probe.exe`, false},
	}
	for _, tc := range cases {
		p := ExePolicy{
			Mode: srpModeEnabled,
			Rules: []ExeRule{
				{ID: testAllowGUID, XML: allowAllXML(testAllowGUID), Kind: "FilePathRule"},
				{ID: testPathGUID, XML: pathDenyXML(testPathGUID, testUserSID, tc.path), Kind: "FilePathRule"},
			},
		}
		err := ValidateExePolicy(p)
		if tc.wantErr && err == nil {
			t.Fatalf("path %q: want error", tc.path)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("path %q: unexpected %v", tc.path, err)
		}
	}
}

func TestValidateExePolicy_WritablePathOKWithHash(t *testing.T) {
	t.Parallel()
	xml := `<FileHashRule Id="` + testDenyGUID + `" Name="Deny" Description="" UserOrGroupSid="` + testUserSID + `" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA256" Data="0xAA" SourceFileName="cheat.exe" SourceFileLength="1" /></FileHashCondition></Conditions></FileHashRule>`
	p := ExePolicy{
		Mode: srpModeEnabled,
		Rules: []ExeRule{
			{ID: testAllowGUID, XML: allowAllXML(testAllowGUID)},
			{ID: testDenyGUID, XML: xml},
		},
	}
	if err := ValidateExePolicy(p); err != nil {
		t.Fatal(err)
	}
}

func TestValidateExePolicy_EmptyRulesOK(t *testing.T) {
	t.Parallel()
	if err := ValidateExePolicy(ExePolicy{}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateExePolicy(ExePolicy{Mode: srpModeNotCfg}); err != nil {
		t.Fatal(err)
	}
}

func TestValidateExePolicy_RefuseDenyAllWithoutAllow(t *testing.T) {
	t.Parallel()
	p := ExePolicy{
		Mode: srpModeEnabled,
		Rules: []ExeRule{
			{ID: testDenyGUID, XML: hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
		},
	}
	err := ValidateExePolicy(p)
	if err == nil || !strings.Contains(err.Error(), "allow baseline") {
		t.Fatalf("want allow baseline refusal, got %v", err)
	}
}

func TestValidateExePolicy_EnabledZeroRulesRefuse(t *testing.T) {
	t.Parallel()
	err := ValidateExePolicy(ExePolicy{Mode: srpModeEnabled})
	if err == nil || !strings.Contains(err.Error(), "zero rules") {
		t.Fatalf("got %v", err)
	}
}

func TestValidateExePolicy_AuditVsEnforce(t *testing.T) {
	t.Parallel()
	rules := []ExeRule{
		{ID: testAllowGUID, XML: allowAllXML(testAllowGUID)},
		{ID: testDenyGUID, XML: hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
	}
	if err := ValidateExePolicy(ExePolicy{Mode: srpModeAudit, Rules: rules}); err != nil {
		t.Fatal(err)
	}
	if err := ValidateExePolicy(ExePolicy{Mode: srpModeEnabled, Rules: rules}); err != nil {
		t.Fatal(err)
	}
}

func TestValidateExePolicy_PrivilegedDenyRefused(t *testing.T) {
	t.Parallel()
	p := ExePolicy{
		Mode: srpModeEnabled,
		Rules: []ExeRule{
			{ID: testAllowGUID, XML: allowAllXML(testAllowGUID)},
			{ID: testDenyGUID, XML: hashDenyXML(testDenyGUID, sidAdministrators, "0xAA")},
		},
	}
	err := ValidateExePolicy(p)
	if err == nil || !strings.Contains(err.Error(), "privileged") {
		t.Fatalf("got %v", err)
	}
}

func TestBuildAndMergeAppLockerXML(t *testing.T) {
	t.Parallel()
	desired := ExePolicy{
		Mode: srpModeEnabled,
		Rules: []ExeRule{
			{ID: testAllowGUID, XML: allowAllXML(testAllowGUID)},
			{ID: testDenyGUID, XML: hashDenyXML(testDenyGUID, testUserSID, "0xAA")},
		},
	}
	xmlDoc, err := BuildAppLockerPolicyXML(desired)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(xmlDoc, `EnforcementMode="Enabled"`) || !strings.Contains(xmlDoc, testDenyGUID) {
		t.Fatalf("xml=%s", xmlDoc)
	}

	existing := `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"><FilePathRule Id="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" Name="Foreign" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%WINDIR%\*" /></Conditions></FilePathRule><FileHashRule Id="` + testDenyGUID + `" Name="OldOurs" Description="" UserOrGroupSid="` + testUserSID + `" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA256" Data="0xOLD" SourceFileName="old.exe" SourceFileLength="1" /></FileHashCondition></Conditions></FileHashRule></RuleCollection></AppLockerPolicy>`
	merged, err := MergeAppLockerExeXML(existing, desired, []string{testDenyGUID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(merged, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
		t.Fatal("foreign rule missing")
	}
	if strings.Contains(merged, "0xOLD") {
		t.Fatal("previous our rule should be replaced")
	}
	if !strings.Contains(merged, "0xAA") {
		t.Fatal("desired deny missing")
	}

	cleared, err := MergeAppLockerExeXML(merged, ExePolicy{}, []string{testAllowGUID, testDenyGUID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cleared, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") {
		t.Fatal("foreign must survive teardown")
	}
	if strings.Contains(cleared, testDenyGUID) {
		t.Fatal("ours must be removed")
	}
}

func TestMergeAppLocker_EmptyClearsToNotConfigured(t *testing.T) {
	t.Parallel()
	existing := `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"><FileHashRule Id="` + testDenyGUID + `" Name="Ours" Description="" UserOrGroupSid="` + testUserSID + `" Action="Deny"><Conditions><FileHashCondition><FileHash Type="SHA256" Data="0xAA" SourceFileName="a.exe" SourceFileLength="1" /></FileHashCondition></Conditions></FileHashRule></RuleCollection><RuleCollection Type="Appx" EnforcementMode="Enabled"><FilePublisherRule Id="` + testAppxPackagedGUID + `" Name="Allow All signed packaged apps" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePublisherCondition PublisherName="*" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="0.0.0.0" HighSection="*" /></FilePublisherCondition></Conditions></FilePublisherRule></RuleCollection></AppLockerPolicy>`
	out, err := MergeAppLockerXML(existing, ExePolicy{}, ExePolicy{}, []string{testDenyGUID}, []string{testAppxPackagedGUID})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, `Type="Exe" EnforcementMode="NotConfigured"`) ||
		!strings.Contains(out, `Type="Appx" EnforcementMode="NotConfigured"`) {
		t.Fatalf("want Exe+Appx NotConfigured, got %s", out)
	}
	if strings.Contains(out, testDenyGUID) || strings.Contains(out, testAppxPackagedGUID) {
		t.Fatal("ours still present")
	}
}

func TestValidateAppLockerPair_ExeEnabledRequiresAppx(t *testing.T) {
	t.Parallel()
	exe := ExePolicy{Mode: srpModeEnabled, Rules: []ExeRule{{ID: testAllowGUID, XML: allowAllXML(testAllowGUID)}}}
	if err := ValidateAppLockerPair(exe, ExePolicy{}); err == nil {
		t.Fatal("expected refuse when Exe Enabled without Appx")
	}
	appx := ExePolicy{Mode: srpModeEnabled, Rules: []ExeRule{{ID: testAppxPackagedGUID, XML: allowAppxPackagedXML(testAppxPackagedGUID)}}}
	if err := ValidateAppLockerPair(exe, appx); err != nil {
		t.Fatalf("pair should accept: %v", err)
	}
}

func TestMergeAppLockerXML_PreservesForeignAppx(t *testing.T) {
	t.Parallel()
	const foreignAppx = "ffffffff-ffff-4fff-8fff-ffffffffffff"
	existing := `<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"></RuleCollection><RuleCollection Type="Appx" EnforcementMode="Enabled"><FilePublisherRule Id="` + foreignAppx + `" Name="Foreign" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePublisherCondition PublisherName="CN=Other" ProductName="*" BinaryName="*"><BinaryVersionRange LowSection="*" HighSection="*" /></FilePublisherCondition></Conditions></FilePublisherRule></RuleCollection></AppLockerPolicy>`
	desiredExe := ExePolicy{Mode: srpModeEnabled, Rules: []ExeRule{{ID: testAllowGUID, XML: allowAllXML(testAllowGUID)}}}
	desiredAppx := ExePolicy{Mode: srpModeEnabled, Rules: []ExeRule{{ID: testAppxPackagedGUID, XML: allowAppxPackagedXML(testAppxPackagedGUID)}}}
	merged, err := MergeAppLockerXML(existing, desiredExe, desiredAppx, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(merged, foreignAppx) {
		t.Fatal("foreign Appx rule missing")
	}
	if !strings.Contains(merged, testAppxPackagedGUID) {
		t.Fatal("our Appx rule missing")
	}
}

func TestExtractExePolicyFromOwned(t *testing.T) {
	t.Parallel()
	xml := allowAllXML(testAllowGUID)
	owned := []gpreg.Owned{
		{Entry: gpreg.Entry{
			Key:   `Software\Policies\Microsoft\Windows\SrpV2\Exe`,
			Value: "EnforcementMode",
			Type:  gpreg.TypeDWORD,
			Data:  gpreg.DWORDData(1),
		}},
		{Entry: gpreg.Entry{
			Key:   `Software\Policies\Microsoft\Windows\SrpV2\Exe\` + testAllowGUID,
			Value: "Value",
			Type:  gpreg.TypeSZ,
			Data:  gpreg.SZData(xml),
		}},
	}
	p := ExtractExePolicyFromOwned(owned)
	if p.Mode != srpModeEnabled || len(p.Rules) != 1 {
		t.Fatalf("%+v", p)
	}
	if !OwnedSrpV2(owned) {
		t.Fatal("OwnedSrpV2")
	}
}

func TestValidateExePolicy_EveryoneOnlyBaselineStillOK(t *testing.T) {
	// Foreign / older docs with only Everyone Path=* remain valid; AppContainer
	// Allows are required in catalog emit but are not a ValidateExePolicy gate.
	t.Parallel()
	p := ExePolicy{
		Mode: srpModeEnabled,
		Rules: []ExeRule{
			{ID: testAllowGUID, XML: allowAllXML(testAllowGUID)},
			{ID: testDenyGUID, XML: hashDenyXML(testDenyGUID, testUserSID, "0xABCD")},
		},
	}
	if err := ValidateExePolicy(p); err != nil {
		t.Fatalf("Everyone-only baseline must still validate: %v", err)
	}
	if !HasAllowBaseline(p) {
		t.Fatal("HasAllowBaseline")
	}
}

func TestHasAllowBaseline_AdminsStar(t *testing.T) {
	t.Parallel()
	const adminsID = "fd686d83-a493-436e-8f08-1a6fd3bf388d"
	p := ExePolicy{Rules: []ExeRule{{ID: adminsID, XML: allowAdminsXML(adminsID)}}}
	if !HasAllowBaseline(p) {
		t.Fatal("admins * should count")
	}
}
