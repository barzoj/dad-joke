// Package gpreg implements MS-GPREG Registry.pol encode, decode, and merge.
// It is pure Go so unit tests run on Linux.
package gpreg

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"unicode/utf16"
)

// Registry.pol value types (MS-GPREG / winnt.h).
const (
	TypeSZ       uint32 = 1
	TypeExpandSZ uint32 = 2
	TypeBinary   uint32 = 3
	TypeDWORD    uint32 = 4
	TypeMultiSZ  uint32 = 7
	TypeQWORD    uint32 = 11
)

var polSignature = []byte{'P', 'R', 'e', 'g'}

// Entry is one Registry.pol instruction.
type Entry struct {
	Key   string
	Value string
	Type  uint32
	Data  []byte
}

// Encode builds a Registry.pol body.
// Delimiters [, ;, ] are single UTF-16LE code units (not NUL-terminated).
// Key and Value are UTF-16LE NUL-terminated. Type and Size are uint32 LE.
func Encode(entries []Entry) []byte {
	var b bytes.Buffer
	b.Write(polSignature)
	_ = binary.Write(&b, binary.LittleEndian, uint32(1))
	for _, e := range entries {
		writeUTF16Char(&b, '[')
		writeUTF16Z(&b, e.Key)
		writeUTF16Char(&b, ';')
		writeUTF16Z(&b, e.Value)
		writeUTF16Char(&b, ';')
		_ = binary.Write(&b, binary.LittleEndian, e.Type)
		writeUTF16Char(&b, ';')
		_ = binary.Write(&b, binary.LittleEndian, u32len(len(e.Data)))
		writeUTF16Char(&b, ';')
		b.Write(e.Data)
		writeUTF16Char(&b, ']')
	}
	return b.Bytes()
}

// Decode reads Registry.pol entries. An empty or missing body yields no entries.
func Decode(data []byte) ([]Entry, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) < 8 || !bytes.Equal(data[:4], polSignature) {
		return nil, fmt.Errorf("gpreg: bad Registry.pol signature")
	}
	ver := binary.LittleEndian.Uint32(data[4:8])
	if ver != 1 {
		return nil, fmt.Errorf("gpreg: unsupported Registry.pol version %d", ver)
	}
	i := 8
	var out []Entry
	for i < len(data) {
		if i+2 > len(data) {
			return nil, fmt.Errorf("gpreg: truncated entry at %d", i)
		}
		if binary.LittleEndian.Uint16(data[i:]) != '[' {
			return nil, fmt.Errorf("gpreg: expected '[' at %d", i)
		}
		i += 2
		key, n, err := readUTF16Z(data[i:])
		if err != nil {
			return nil, err
		}
		i += n
		if i+2 > len(data) || binary.LittleEndian.Uint16(data[i:]) != ';' {
			return nil, fmt.Errorf("gpreg: expected ';' after key")
		}
		i += 2
		val, n, err := readUTF16Z(data[i:])
		if err != nil {
			return nil, err
		}
		i += n
		if i+2 > len(data) || binary.LittleEndian.Uint16(data[i:]) != ';' {
			return nil, fmt.Errorf("gpreg: expected ';' after value")
		}
		i += 2
		if i+4 > len(data) {
			return nil, fmt.Errorf("gpreg: truncated type")
		}
		typ := binary.LittleEndian.Uint32(data[i:])
		i += 4
		if i+2 > len(data) || binary.LittleEndian.Uint16(data[i:]) != ';' {
			return nil, fmt.Errorf("gpreg: expected ';' after type")
		}
		i += 2
		if i+4 > len(data) {
			return nil, fmt.Errorf("gpreg: truncated size")
		}
		sz := binary.LittleEndian.Uint32(data[i:])
		i += 4
		if i+2 > len(data) || binary.LittleEndian.Uint16(data[i:]) != ';' {
			return nil, fmt.Errorf("gpreg: expected ';' after size")
		}
		i += 2
		remain := len(data) - i
		if remain < 0 || uint64(sz) > uint64(remain) { // #nosec G115 -- remain checked non-negative
			return nil, fmt.Errorf("gpreg: truncated data")
		}
		nbytes := int(sz) // #nosec G115 -- sz bounded by remain
		d := append([]byte(nil), data[i:i+nbytes]...)
		i += nbytes
		if i+2 > len(data) || binary.LittleEndian.Uint16(data[i:]) != ']' {
			return nil, fmt.Errorf("gpreg: expected ']'")
		}
		i += 2
		out = append(out, Entry{Key: key, Value: val, Type: typ, Data: d})
	}
	return out, nil
}

func writeUTF16Char(b *bytes.Buffer, c byte) {
	var enc [2]byte
	binary.LittleEndian.PutUint16(enc[:], uint16(c))
	b.Write(enc[:])
}

func u32len(n int) uint32 {
	if n < 0 || n > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n) // #nosec G115 -- bounded above
}

func writeUTF16Z(b *bytes.Buffer, s string) {
	b.Write(EncodeUTF16Z(s))
}

// EncodeUTF16Z encodes s as UTF-16LE with a trailing NUL.
func EncodeUTF16Z(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, (len(u)+1)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(out[i*2:], v)
	}
	return out
}

func readUTF16Z(b []byte) (string, int, error) {
	if len(b) < 2 {
		return "", 0, fmt.Errorf("gpreg: truncated utf16")
	}
	var u []uint16
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v == 0 {
			return string(utf16.Decode(u)), i + 2, nil
		}
		u = append(u, v)
	}
	return "", 0, fmt.Errorf("gpreg: unterminated utf16")
}

// Equal reports whether a and b are the same instruction (including data bytes).
func Equal(a, b Entry) bool {
	return a.Key == b.Key && a.Value == b.Value && a.Type == b.Type && bytes.Equal(a.Data, b.Data)
}

// EqualSlice reports whether a and b are the same sequence of instructions.
func EqualSlice(a, b []Entry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}
