package gpreg

import (
	"bytes"
	"testing"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	t.Parallel()
	entries := []Entry{
		{
			Key:   `Software\Microsoft\Windows\CurrentVersion\Policies\System`,
			Value: "DisableTaskMgr",
			Type:  TypeDWORD,
			Data:  DWORDData(1),
		},
		{
			Key:   `Software\Policies\Microsoft\Windows\System`,
			Value: "", // default value name
			Type:  TypeSZ,
			Data:  SZData("hello"),
		},
		{
			Key:   `Software\Policies\App`,
			Value: "Paths",
			Type:  TypeMultiSZ,
			Data:  MultiSZData([]string{`C:\Windows`, "second"}),
		},
		{
			Key:   `Software\Policies\Unicode`,
			Value: "名前",
			Type:  TypeSZ,
			Data:  SZData("café"),
		},
		{
			Key:   `Software\Policies\Microsoft\Windows\**del.`,
			Value: "**del.SomeValue",
			Type:  TypeSZ,
			Data:  SZData(""),
		},
		{
			Key:   `Software\Policies\Microsoft\Windows\System`,
			Value: "**delvals.",
			Type:  TypeSZ,
			Data:  SZData(" "),
		},
		{
			Key:   `Software\Policies\Microsoft\Windows\System`,
			Value: "**DeleteKeys",
			Type:  TypeSZ,
			Data:  SZData("SubKey"),
		},
	}
	raw := Encode(entries)
	if !bytes.HasPrefix(raw, polSignature) {
		t.Fatal("missing PReg signature")
	}
	if raw[8] != 0x5b || raw[9] != 0x00 {
		t.Fatalf("expected '[' as 5B 00 at offset 8, got %02x %02x", raw[8], raw[9])
	}
	if raw[10] == 0x00 && raw[11] == 0x00 {
		t.Fatal("'[' must not be NUL-terminated")
	}
	got, err := Decode(raw)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !EqualSlice(entries, got) {
		t.Fatalf("round-trip mismatch\ngot  %+v\nwant %+v", got, entries)
	}
}

func TestEncodeKnownDWORDHex(t *testing.T) {
	t.Parallel()
	raw := Encode([]Entry{{
		Key:   `SOFTWARE\Policies\MyApp`,
		Value: "Enable",
		Type:  TypeDWORD,
		Data:  DWORDData(1),
	}})
	wantTail := []byte{
		0x5B, 0x00,
		0x53, 0x00, 0x4F, 0x00, 0x46, 0x00, 0x54, 0x00, 0x57, 0x00, 0x41, 0x00, 0x52, 0x00, 0x45, 0x00,
		0x5C, 0x00, 0x50, 0x00, 0x6F, 0x00, 0x6C, 0x00, 0x69, 0x00, 0x63, 0x00, 0x69, 0x00, 0x65, 0x00, 0x73, 0x00,
		0x5C, 0x00, 0x4D, 0x00, 0x79, 0x00, 0x41, 0x00, 0x70, 0x00, 0x70, 0x00, 0x00, 0x00,
		0x3B, 0x00,
		0x45, 0x00, 0x6E, 0x00, 0x61, 0x00, 0x62, 0x00, 0x6C, 0x00, 0x65, 0x00, 0x00, 0x00,
		0x3B, 0x00,
		0x04, 0x00, 0x00, 0x00,
		0x3B, 0x00,
		0x04, 0x00, 0x00, 0x00,
		0x3B, 0x00,
		0x01, 0x00, 0x00, 0x00,
		0x5D, 0x00,
	}
	if !bytes.Equal(raw[8:], wantTail) {
		t.Fatalf("encoding mismatch\ngot  %x\nwant %x", raw[8:], wantTail)
	}
}

func TestDecodeEmpty(t *testing.T) {
	t.Parallel()
	got, err := Decode(nil)
	if err != nil || got != nil {
		t.Fatalf("empty: %v %v", got, err)
	}
}

func TestDecodeBadSignature(t *testing.T) {
	t.Parallel()
	if _, err := Decode([]byte("xxxx\x01\x00\x00\x00")); err == nil {
		t.Fatal("expected error")
	}
}

func TestFromInstructionOps(t *testing.T) {
	t.Parallel()
	set, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "V", Type: "REG_DWORD", Op: "set", Data: []byte("1"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if set.Type != TypeDWORD || !bytes.Equal(set.Data, DWORDData(1)) {
		t.Fatalf("set: %+v", set)
	}

	del, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "V", Type: "REG_DWORD", Op: "delete",
	})
	if err != nil {
		t.Fatal(err)
	}
	if del.Value != "**del.V" || del.Type != TypeSZ {
		t.Fatalf("delete: %+v", del)
	}

	dv, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "V", Type: "REG_DWORD", Op: "delete_vals",
	})
	if err != nil {
		t.Fatal(err)
	}
	if dv.Value != "**delvals." {
		t.Fatalf("delete_vals: %+v", dv)
	}

	dk, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "Sub", Type: "REG_SZ", Op: "delete_keys",
	})
	if err != nil {
		t.Fatal(err)
	}
	if dk.Value != "**DeleteKeys" || !bytes.Equal(dk.Data, SZData("Sub")) {
		t.Fatalf("delete_keys: %+v", dk)
	}
}

func TestFromInstructionTypes(t *testing.T) {
	t.Parallel()
	sz, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "S", Type: "REG_SZ", Op: "set", Data: []byte(`"hi"`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if sz.Type != TypeSZ || !bytes.Equal(sz.Data, SZData("hi")) {
		t.Fatalf("sz: %+v", sz)
	}
	multi, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "M", Type: "REG_MULTI_SZ", Op: "set", Data: []byte(`["a","b"]`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(multi.Data, MultiSZData([]string{"a", "b"})) {
		t.Fatalf("multi: %x", multi.Data)
	}
	bin, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "B", Type: "REG_BINARY", Op: "set", Data: []byte(`"AQID"`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bin.Data, []byte{1, 2, 3}) {
		t.Fatalf("bin: %x", bin.Data)
	}
	qw, err := FromInstruction(Instruction{
		Key: `Software\Policies\X`, Value: "Q", Type: "REG_QWORD", Op: "set", Data: []byte(`"4294967296"`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if qw.Type != TypeQWORD || !bytes.Equal(qw.Data, QWORDData(4294967296)) {
		t.Fatalf("qword: %+v", qw)
	}
}
