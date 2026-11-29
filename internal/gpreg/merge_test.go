package gpreg

import (
	"bytes"
	"testing"
)

func TestMergePreservesForeignAndRestoresCapture(t *testing.T) {
	t.Parallel()
	foreign := Entry{Key: `Software\Policies\Foreign`, Value: "KeepMe", Type: TypeDWORD, Data: DWORDData(0xF00D)}
	ours := Entry{Key: `Software\Policies\Ours`, Value: "Temp", Type: TypeDWORD, Data: DWORDData(0xBEEF)}
	replaced := Entry{Key: `Software\Policies\Shared`, Value: "X", Type: TypeDWORD, Data: DWORDData(1)}
	desiredReplace := Entry{Key: `Software\Policies\Shared`, Value: "X", Type: TypeDWORD, Data: DWORDData(9)}

	first := Merge([]Entry{foreign, replaced}, []Entry{ours, desiredReplace}, nil)
	if !first.Changed {
		t.Fatal("first merge should change")
	}
	if len(first.Entries) != 3 {
		t.Fatalf("entries=%d", len(first.Entries))
	}
	if !Equal(first.Entries[0], foreign) {
		t.Fatalf("foreign not first: %+v", first.Entries[0])
	}
	var capShared *Capture
	for _, o := range first.Owned {
		if o.Entry.Value == "X" {
			capShared = o.Previous
		}
	}
	if capShared == nil || !capShared.Present || capShared.Entry.Data[0] != 1 {
		t.Fatalf("expected capture of previous Shared=1, got %+v", capShared)
	}

	second := Merge(first.Entries, []Entry{ours, desiredReplace}, first.Owned)
	if second.Changed {
		t.Fatal("second merge of same document must be a no-op")
	}
	if !bytes.Equal(Encode(first.Entries), Encode(second.Entries)) {
		t.Fatal("second merge must be byte-identical")
	}

	// Remove ours: foreign stays, Shared restores to 1.
	rolled := Merge(second.Entries, nil, second.Owned)
	if !rolled.Changed {
		t.Fatal("rollback should change")
	}
	if len(rolled.Entries) != 2 {
		t.Fatalf("rollback entries=%d %+v", len(rolled.Entries), rolled.Entries)
	}
	if !Equal(rolled.Entries[0], foreign) {
		t.Fatalf("foreign lost: %+v", rolled.Entries[0])
	}
	if !Equal(rolled.Entries[1], replaced) {
		t.Fatalf("capture not restored: %+v", rolled.Entries[1])
	}
}

func TestMergeAppendsNewOwned(t *testing.T) {
	t.Parallel()
	foreign := Entry{Key: `Software\Policies\F`, Value: "A", Type: TypeDWORD, Data: DWORDData(1)}
	ours := Entry{Key: `Software\Policies\O`, Value: "B", Type: TypeDWORD, Data: DWORDData(2)}
	r := Merge([]Entry{foreign}, []Entry{ours}, nil)
	if !r.Changed || len(r.Entries) != 2 {
		t.Fatalf("%+v", r)
	}
	if !Equal(r.Entries[1], ours) {
		t.Fatalf("ours not appended: %+v", r.Entries)
	}
}

func TestGPTBumpPreservesForeignExtAndWraps(t *testing.T) {
	t.Parallel()
	raw := []byte("[General]\r\nVersion=1\r\ngPCMachineExtensionNames=[{AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA}{BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB}]\r\n")
	g := ParseGPT(raw)
	if g.UserVersion != 1 || g.MachineVersion != 0 {
		t.Fatalf("parsed words machine=%d user=%d", g.MachineVersion, g.UserVersion)
	}
	g = BumpMachine(g)
	if g.MachineVersion != 1 {
		t.Fatalf("machine version=%d", g.MachineVersion)
	}
	if !bytes.Contains([]byte(g.MachineExt), []byte("AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA")) {
		t.Fatalf("foreign CSE lost: %s", g.MachineExt)
	}
	if !bytes.Contains([]byte(stringsToUpper(g.MachineExt)), []byte(stringsToUpper(CSERegistry))) {
		t.Fatalf("registry CSE missing: %s", g.MachineExt)
	}
	g.MachineVersion = 0xffff
	g = BumpMachine(g)
	if g.MachineVersion != 1 {
		t.Fatalf("wrap: %d", g.MachineVersion)
	}

	u := BumpUser(GPT{})
	if u.UserVersion != 1 {
		t.Fatalf("user version=%d", u.UserVersion)
	}
	enc := EncodeGPT(u)
	if !bytes.Contains(enc, []byte(CSERegistry)) || !bytes.Contains(enc, []byte(ToolUser)) {
		t.Fatalf("user gpt: %s", enc)
	}
}

func stringsToUpper(s string) string {
	b := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		b[i] = c
	}
	return string(b)
}
