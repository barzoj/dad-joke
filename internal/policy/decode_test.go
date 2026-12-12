package policy

import "testing"

func TestDecodeHappyPath(t *testing.T) {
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
	got, err := Decode(mustJSON(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Machine) != 1 || got.Machine[0].Value != "DisableCMD" {
		t.Fatalf("machine: %+v", got.Machine)
	}
	if len(got.Users[validUserSID]) != 1 {
		t.Fatalf("users: %+v", got.Users)
	}
}

func TestDecodeRejectsInvalid(t *testing.T) {
	t.Parallel()
	if _, err := Decode([]byte(`{"schema":1}`)); err == nil {
		t.Fatal("expected error")
	}
}

func TestDecodeLogonHours(t *testing.T) {
	t.Parallel()
	mask := AllDeniedHours()
	SetHourBit(mask, 0, 5, true)
	enc, err := EncodeHoursMask(mask)
	if err != nil {
		t.Fatal(err)
	}
	doc := emptyDoc()
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": validUserSID, "hours": enc},
		},
	}
	got, err := Decode(mustJSON(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(got.LogonHours) != 1 || got.LogonHours[0].SID != validUserSID {
		t.Fatalf("%+v", got.LogonHours)
	}
	if !HoursEqual(got.LogonHours[0].Hours, mask) {
		t.Fatalf("hours %x want %x", got.LogonHours[0].Hours, mask)
	}
	if got.LogonHours[0].WarnMinutes != 10 {
		t.Fatalf("missing warn_minutes must default to 10; got %d", got.LogonHours[0].WarnMinutes)
	}
}

func TestDecodeLogonHours_WarnMinutes(t *testing.T) {
	t.Parallel()
	enc, err := EncodeHoursMask(AllAllowedHours())
	if err != nil {
		t.Fatal(err)
	}
	doc := emptyDoc()
	doc["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": validUserSID, "hours": enc, "warn_minutes": 5},
		},
	}
	got, err := Decode(mustJSON(t, doc))
	if err != nil {
		t.Fatal(err)
	}
	if got.LogonHours[0].WarnMinutes != 5 {
		t.Fatalf("warn_minutes=%d want 5", got.LogonHours[0].WarnMinutes)
	}

	docBad := emptyDoc()
	docBad["extras"] = map[string]any{
		"logon_hours": []any{
			map[string]any{"sid": validUserSID, "hours": enc, "warn_minutes": 61},
		},
	}
	if _, err := Decode(mustJSON(t, docBad)); err == nil {
		t.Fatal("warn_minutes=61 must be rejected")
	}
}
