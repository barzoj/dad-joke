package policy

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const (
	validUserSID    = "S-1-5-21-1-2-3-1001"
	validMachineSID = "S-1-5-21-3623811015-3361044348-30300820-1013"
)

func emptyDoc() map[string]any {
	return map[string]any{
		"schema":  1,
		"machine": []any{},
		"users":   map[string]any{},
	}
}

func dword(key, value string, data int) map[string]any {
	return map[string]any{
		"key": key, "value": value, "type": "REG_DWORD", "data": data, "op": "set",
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hoursStd(t *testing.T, n int) string {
	t.Helper()
	raw := make([]byte, n)
	return base64.StdEncoding.EncodeToString(raw)
}

func hoursURL(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 21)
	raw[0] = 0xfb // standard base64 uses '+' here; URL-safe uses '-'
	return base64.URLEncoding.EncodeToString(raw)
}

func TestValidate_HappyPathEmpty(t *testing.T) {
	t.Parallel()
	if err := Validate(mustJSON(t, emptyDoc())); err != nil {
		t.Fatalf("empty document: %v", err)
	}
}

func TestValidate_HappyPathMachineAndUserDWORD(t *testing.T) {
	t.Parallel()
	doc := emptyDoc()
	doc["machine"] = []any{
		dword(`Software\Policies\Microsoft\Windows\System`, "DisableCMD", 1),
	}
	doc["users"] = map[string]any{
		validUserSID: []any{
			dword(`Software\Microsoft\Windows\CurrentVersion\Policies\System`, "DisableTaskMgr", 1),
		},
	}
	if err := Validate(mustJSON(t, doc)); err != nil {
		t.Fatalf("valid machine+user DWORD: %v", err)
	}
}

func TestValidate_DeleteOpsWithAndWithoutData(t *testing.T) {
	t.Parallel()
	key := `Software\Policies\Microsoft\Windows\System`
	ops := []string{"delete", "delete_vals", "delete_keys"}
	for _, op := range ops {
		for _, withData := range []bool{false, true} {
			entry := map[string]any{
				"key": key, "value": "Extra", "type": "REG_DWORD", "op": op,
			}
			if withData {
				entry["data"] = 1
			}
			doc := emptyDoc()
			doc["machine"] = []any{entry}
			name := op + "_no_data"
			if withData {
				name = op + "_with_data"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				if err := Validate(mustJSON(t, doc)); err != nil {
					t.Fatalf("%s: %v", name, err)
				}
			})
		}
	}
}

func TestValidate_AC3Rejects(t *testing.T) {
	t.Parallel()
	key := `Software\Policies\Microsoft\Windows\System`
	cases := []struct {
		name  string
		doc   func() map[string]any
		field string
	}{
		{
			name: "missing_schema",
			doc: func() map[string]any {
				return map[string]any{"machine": []any{}, "users": map[string]any{}}
			},
			field: "document.schema",
		},
		{
			name: "invalid_schema_2",
			doc: func() map[string]any {
				d := emptyDoc()
				d["schema"] = 2
				return d
			},
			field: "document.schema",
		},
		{
			name: "invalid_schema_0",
			doc: func() map[string]any {
				d := emptyDoc()
				d["schema"] = 0
				return d
			},
			field: "document.schema",
		},
		{
			name: "invalid_schema_string",
			doc: func() map[string]any {
				d := emptyDoc()
				d["schema"] = "1"
				return d
			},
			field: "document.schema",
		},
		{
			name: "user_entry_without_sid_key",
			doc: func() map[string]any {
				d := emptyDoc()
				d["users"] = map[string]any{
					"": []any{dword(key, "X", 1)},
				}
				return d
			},
			field: "document.users",
		},
		{
			name: "sid_does_not_parse",
			doc: func() map[string]any {
				d := emptyDoc()
				d["users"] = map[string]any{
					"not-a-sid": []any{dword(key, "X", 1)},
				}
				return d
			},
			field: "document.users",
		},
		{
			name: "privileged_sid_system",
			doc: func() map[string]any {
				d := emptyDoc()
				d["users"] = map[string]any{
					"S-1-5-18": []any{dword(key, "X", 1)},
				}
				return d
			},
			field: "document.users",
		},
		{
			name: "type_outside_enum",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_NONE", "data": 1, "op": "set"},
				}
				return d
			},
			field: "document.machine[0].type",
		},
		{
			name: "op_outside_enum",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_DWORD", "data": 1, "op": "create"},
				}
				return d
			},
			field: "document.machine[0].op",
		},
		{
			name: "dword_not_number",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_DWORD", "data": "1", "op": "set"},
				}
				return d
			},
			field: "document.machine[0].data",
		},
		{
			name: "dword_fraction",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_DWORD", "data": 1.5, "op": "set"},
				}
				return d
			},
			field: "document.machine[0].data",
		},
		{
			name: "dword_too_large",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_DWORD", "data": 4294967296, "op": "set"},
				}
				return d
			},
			field: "document.machine[0].data",
		},
		{
			name: "multi_sz_not_list",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_MULTI_SZ", "data": "a", "op": "set"},
				}
				return d
			},
			field: "document.machine[0].data",
		},
		{
			name: "multi_sz_empty_string",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_MULTI_SZ", "data": []any{"ok", ""}, "op": "set"},
				}
				return d
			},
			field: "document.machine[0].data",
		},
		{
			name: "binary_not_base64",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_BINARY", "data": "@@@", "op": "set"},
				}
				return d
			},
			field: "document.machine[0].data",
		},
		{
			name: "duplicate_machine_key_value",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					dword(key, "X", 1),
					dword(key, "X", 2),
				}
				return d
			},
			field: "document.machine[1]",
		},
		{
			name: "hours_invalid_base64",
			doc: func() map[string]any {
				d := emptyDoc()
				d["extras"] = map[string]any{
					"logon_hours": []any{map[string]any{"sid": validUserSID, "hours": "!!!"}},
				}
				return d
			},
			field: "document.extras.logon_hours[0].hours",
		},
		{
			name: "key_outside_allowlist",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{dword(`Software\Foo\Bar`, "X", 1)}
				return d
			},
			field: "document.machine[0].key",
		},
		{
			name: "hklm_prefix",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{dword(`HKLM\Software\Policies\Microsoft\Windows\System`, "X", 1)}
				return d
			},
			field: "document.machine[0].key",
		},
		{
			name: "dotdot_in_key",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{dword(`Software\Policies\..\Other`, "X", 1)}
				return d
			},
			field: "document.machine[0].key",
		},
		{
			name: "unknown_field",
			doc: func() map[string]any {
				d := emptyDoc()
				d["block"] = []any{"game.exe"}
				return d
			},
			field: "document",
		},
		{
			name: "set_missing_data",
			doc: func() map[string]any {
				d := emptyDoc()
				d["machine"] = []any{
					map[string]any{"key": key, "value": "X", "type": "REG_DWORD", "op": "set"},
				}
				return d
			},
			field: "document.machine[0].data",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := Validate(mustJSON(t, tc.doc()))
			if err == nil {
				t.Fatal("expected error")
			}
			var pe *Error
			if !asError(err, &pe) {
				t.Fatalf("err type %T: %v", err, err)
			}
			if pe.Field != tc.field && !strings.HasPrefix(pe.Field, tc.field) {
				t.Fatalf("field = %q, want prefix %q (err=%v)", pe.Field, tc.field, err)
			}
		})
	}
}

func asError(err error, target **Error) bool {
	if err == nil {
		return false
	}
	e, ok := err.(*Error)
	if !ok {
		return false
	}
	*target = e
	return true
}

func TestValidate_KeyAllowlist(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		key  string
		ok   bool
	}{
		{name: "policies_prefix_exact", key: `Software\Policies`, ok: true},
		{name: "policies_subkey", key: `Software\Policies\Microsoft\Windows\Safer\CodeIdentifiers`, ok: true},
		{name: "currentversion_policies_exact", key: `Software\Microsoft\Windows\CurrentVersion\Policies`, ok: true},
		{name: "currentversion_policies_subkey", key: `Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`, ok: true},
		{name: "mixed_case", key: `SOFTWARE\policies\Microsoft\Windows\System`, ok: true},
		{name: "forward_slashes", key: `Software/Policies/Microsoft`, ok: false},
		{name: "trailing_slash", key: `Software\Policies\`, ok: false},
		{name: "empty_key", key: "", ok: false},
		{name: "hive_hklm", key: `HKLM\Software\Policies\Microsoft`, ok: false},
		{name: "hive_hkey_local_machine", key: `HKEY_LOCAL_MACHINE\Software\Policies\Microsoft`, ok: false},
		{name: "hive_hkcu", key: `HKCU\Software\Policies\Microsoft`, ok: false},
		{name: "hive_hku", key: `HKU\Software\Policies\Microsoft`, ok: false},
		{name: "dotdot", key: `Software\Policies\..\Other`, ok: false},
		{name: "policies_prefix_sibling", key: `Software\PoliciesFoo`, ok: false},
		{name: "unrelated", key: `SYSTEM\CurrentControlSet\Services`, ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := emptyDoc()
			doc["machine"] = []any{dword(tc.key, "X", 1)}
			err := Validate(mustJSON(t, doc))
			if tc.ok && err != nil {
				t.Fatalf("key %q: %v", tc.key, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("key %q: want reject", tc.key)
			}
		})
	}
}

func TestValidate_SIDTable(t *testing.T) {
	t.Parallel()
	key := `Software\Policies\Microsoft\Windows\System`
	long := "S-1-5-21-" + strings.Repeat("1", 200)
	cases := []struct {
		name string
		sid  string
		ok   bool
	}{
		{name: "valid_machine_sid", sid: validMachineSID, ok: true},
		{name: "valid_domain_sid", sid: validUserSID, ok: true},
		{name: "local_system", sid: "S-1-5-18", ok: false},
		{name: "local_service", sid: "S-1-5-19", ok: false},
		{name: "network_service", sid: "S-1-5-20", ok: false},
		{name: "administrators", sid: "S-1-5-32-544", ok: false},
		{name: "rid_500", sid: "S-1-5-21-1-2-3-500", ok: false},
		{name: "rid_1500_ok", sid: "S-1-5-21-1-2-3-1500", ok: true},
		{name: "rid_500_lowercase_s", sid: "s-1-5-21-1-2-3-500", ok: false},
		{name: "malformed", sid: "not-a-sid", ok: false},
		{name: "truncated", sid: "S-1-5", ok: false},
		{name: "extra_long", sid: long, ok: false},
		{name: "system_lowercase", sid: "s-1-5-18", ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name+"_users", func(t *testing.T) {
			t.Parallel()
			doc := emptyDoc()
			doc["users"] = map[string]any{
				tc.sid: []any{dword(key, "X", 1)},
			}
			err := Validate(mustJSON(t, doc))
			if tc.ok && err != nil {
				t.Fatalf("sid %q: %v", tc.sid, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("sid %q: want reject", tc.sid)
			}
		})
		t.Run(tc.name+"_logon_hours", func(t *testing.T) {
			t.Parallel()
			doc := emptyDoc()
			doc["extras"] = map[string]any{
				"logon_hours": []any{
					map[string]any{"sid": tc.sid, "hours": hoursStd(t, 21)},
				},
			}
			err := Validate(mustJSON(t, doc))
			if tc.ok && err != nil {
				t.Fatalf("sid %q: %v", tc.sid, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("sid %q: want reject", tc.sid)
			}
		})
	}
}

func TestValidate_Hours(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		hours string
		ok    bool
	}{
		{name: "0_bits_empty", hours: "", ok: false},
		{name: "167_bits_20_bytes", hours: hoursStd(t, 20), ok: false},
		{name: "168_bits_21_bytes", hours: hoursStd(t, 21), ok: true},
		{name: "169_bits_22_bytes", hours: hoursStd(t, 22), ok: false},
		{name: "non_base64", hours: "!!!!", ok: false},
		{name: "url_safe", hours: hoursURL(t), ok: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			doc := emptyDoc()
			doc["extras"] = map[string]any{
				"logon_hours": []any{
					map[string]any{"sid": validUserSID, "hours": tc.hours},
				},
			}
			err := Validate(mustJSON(t, doc))
			if tc.ok && err != nil {
				t.Fatalf("hours %q: %v", tc.hours, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("hours %q: want reject", tc.hours)
			}
		})
	}
}

func TestValidate_DataTypesHappy(t *testing.T) {
	t.Parallel()
	key := `Software\Policies\Microsoft\WindowsFirewall\FirewallRules`
	cases := []map[string]any{
		{"key": key, "value": "Rule", "type": "REG_SZ", "data": "<xml/>", "op": "set"},
		{"key": key, "value": "Path", "type": "REG_EXPAND_SZ", "data": `%SystemRoot%\System32`, "op": "set"},
		{"key": key, "value": "Q", "type": "REG_QWORD", "data": 1, "op": "set"},
		{"key": key, "value": "Qs", "type": "REG_QWORD", "data": "18446744073709551615", "op": "set"},
		{"key": key, "value": "M", "type": "REG_MULTI_SZ", "data": []any{"a", "b"}, "op": "set"},
		{"key": key, "value": "B", "type": "REG_BINARY", "data": base64.StdEncoding.EncodeToString([]byte{0, 1, 2}), "op": "set"},
		{"key": key, "value": "", "type": "REG_SZ", "data": "default", "op": "set"},
	}
	for i, entry := range cases {
		doc := emptyDoc()
		doc["machine"] = []any{entry}
		if err := Validate(mustJSON(t, doc)); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
	}
}

func TestValidate_DuplicateUserKeyValue(t *testing.T) {
	t.Parallel()
	key := `Software\Microsoft\Windows\CurrentVersion\Policies\System`
	doc := emptyDoc()
	doc["users"] = map[string]any{
		validUserSID: []any{
			dword(key, "DisableTaskMgr", 1),
			dword(key, "DisableTaskMgr", 0),
		},
	}
	err := Validate(mustJSON(t, doc))
	if err == nil {
		t.Fatal("expected duplicate error")
	}
}

func TestValidate_SameKeyDifferentSidesOK(t *testing.T) {
	t.Parallel()
	key := `Software\Policies\Microsoft\Windows\System`
	doc := emptyDoc()
	doc["machine"] = []any{dword(key, "X", 1)}
	doc["users"] = map[string]any{
		validUserSID: []any{dword(key, "X", 1)},
	}
	if err := Validate(mustJSON(t, doc)); err != nil {
		t.Fatal(err)
	}
}

func TestValidate_NotObject(t *testing.T) {
	t.Parallel()
	if err := Validate([]byte(`[]`)); err == nil {
		t.Fatal("array document")
	}
	if err := Validate([]byte(`null`)); err == nil {
		t.Fatal("null document")
	}
	if err := Validate([]byte(`"`)); err == nil {
		t.Fatal("truncated json")
	}
}

func TestValidate_UnknownNestedField(t *testing.T) {
	t.Parallel()
	key := `Software\Policies\Microsoft\Windows\System`
	doc := emptyDoc()
	doc["machine"] = []any{
		map[string]any{"key": key, "value": "X", "type": "REG_DWORD", "data": 1, "op": "set", "extra": true},
	}
	if err := Validate(mustJSON(t, doc)); err == nil {
		t.Fatal("unknown field on registry entry")
	}
	doc = emptyDoc()
	doc["extras"] = map[string]any{"foo": 1}
	if err := Validate(mustJSON(t, doc)); err == nil {
		t.Fatal("unknown field on extras")
	}
}

func TestError_MessageIncludesFieldPath(t *testing.T) {
	t.Parallel()
	doc := emptyDoc()
	doc["schema"] = 9
	err := Validate(mustJSON(t, doc))
	if err == nil || !strings.Contains(err.Error(), "document.schema") {
		t.Fatalf("message = %v", err)
	}
}
