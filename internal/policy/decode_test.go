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
