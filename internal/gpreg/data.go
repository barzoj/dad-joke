package gpreg

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// DWORDData encodes v as little-endian REG_DWORD bytes.
func DWORDData(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

// QWORDData encodes v as little-endian REG_QWORD bytes.
func QWORDData(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}

// SZData encodes s as UTF-16LE with a trailing NUL (REG_SZ / REG_EXPAND_SZ).
func SZData(s string) []byte {
	return EncodeUTF16Z(s)
}

// MultiSZData encodes strings as a MULTI_SZ: each NUL-terminated, then an extra NUL.
// An empty list is a single NUL (two zero bytes).
func MultiSZData(parts []string) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, EncodeUTF16Z(p)...)
	}
	b = append(b, 0, 0)
	return b
}

const (
	opSet        = "set"
	opDelete     = "delete"
	opDeleteVals = "delete_vals"
	opDeleteKeys = "delete_keys"

	typeSZ       = "REG_SZ"
	typeExpandSZ = "REG_EXPAND_SZ"
	typeDWORD    = "REG_DWORD"
	typeQWORD    = "REG_QWORD"
	typeMultiSZ  = "REG_MULTI_SZ"
	typeBinary   = "REG_BINARY"
)

// Instruction is a PolicyDocument registry entry converted to a pol instruction.
type Instruction struct {
	Key   string
	Value string
	Type  string
	Op    string
	Data  json.RawMessage
}

// FromInstruction maps a PolicyDocument registry op onto an MS-GPREG Entry.
func FromInstruction(in Instruction) (Entry, error) {
	switch in.Op {
	case opSet:
		typ, data, err := encodeTypedData(in.Type, in.Data)
		if err != nil {
			return Entry{}, err
		}
		return Entry{Key: in.Key, Value: in.Value, Type: typ, Data: data}, nil
	case opDelete:
		return Entry{
			Key:   in.Key,
			Value: "**del." + in.Value,
			Type:  TypeSZ,
			Data:  SZData(""),
		}, nil
	case opDeleteVals:
		return Entry{
			Key:   in.Key,
			Value: "**delvals.",
			Type:  TypeSZ,
			Data:  SZData(" "),
		}, nil
	case opDeleteKeys:
		return Entry{
			Key:   in.Key,
			Value: "**DeleteKeys",
			Type:  TypeSZ,
			Data:  SZData(in.Value),
		}, nil
	default:
		return Entry{}, fmt.Errorf("gpreg: unknown op %q", in.Op)
	}
}

func encodeTypedData(typ string, raw json.RawMessage) (uint32, []byte, error) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil, fmt.Errorf("gpreg: data is required for set")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return 0, nil, fmt.Errorf("gpreg: data is invalid JSON")
	}
	switch typ {
	case typeSZ:
		s, ok := v.(string)
		if !ok {
			return 0, nil, fmt.Errorf("gpreg: REG_SZ data must be a string")
		}
		return TypeSZ, SZData(s), nil
	case typeExpandSZ:
		s, ok := v.(string)
		if !ok {
			return 0, nil, fmt.Errorf("gpreg: REG_EXPAND_SZ data must be a string")
		}
		return TypeExpandSZ, SZData(s), nil
	case typeDWORD:
		n, ok := v.(json.Number)
		if !ok {
			return 0, nil, fmt.Errorf("gpreg: REG_DWORD data must be a number")
		}
		u, err := strconv.ParseUint(n.String(), 10, 32)
		if err != nil {
			return 0, nil, fmt.Errorf("gpreg: REG_DWORD data must be a 32-bit number")
		}
		return TypeDWORD, DWORDData(uint32(u)), nil
	case typeQWORD:
		var u uint64
		var err error
		switch t := v.(type) {
		case json.Number:
			u, err = strconv.ParseUint(t.String(), 10, 64)
		case string:
			u, err = strconv.ParseUint(t, 10, 64)
		default:
			return 0, nil, fmt.Errorf("gpreg: REG_QWORD data must be a 64-bit number")
		}
		if err != nil {
			return 0, nil, fmt.Errorf("gpreg: REG_QWORD data must be a 64-bit number")
		}
		return TypeQWORD, QWORDData(u), nil
	case typeMultiSZ:
		arr, ok := v.([]any)
		if !ok {
			return 0, nil, fmt.Errorf("gpreg: REG_MULTI_SZ data must be a list of strings")
		}
		parts := make([]string, 0, len(arr))
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return 0, nil, fmt.Errorf("gpreg: REG_MULTI_SZ data must be a list of strings")
			}
			parts = append(parts, s)
		}
		return TypeMultiSZ, MultiSZData(parts), nil
	case typeBinary:
		s, ok := v.(string)
		if !ok {
			return 0, nil, fmt.Errorf("gpreg: REG_BINARY data must be standard base64")
		}
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return 0, nil, fmt.Errorf("gpreg: REG_BINARY data must be standard base64")
		}
		return TypeBinary, b, nil
	default:
		return 0, nil, fmt.Errorf("gpreg: unsupported type %q", typ)
	}
}
