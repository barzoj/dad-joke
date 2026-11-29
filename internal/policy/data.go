package policy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"unicode/utf8"
)

const dwordMax = 4294967295

func checkData(typ string, data json.RawMessage, required bool, field string) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || string(data) == "null" {
		if required {
			return fail(field, "data is required")
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fail(field, "data is invalid JSON")
	}
	if dec.More() {
		return fail(field, "data is invalid JSON")
	}
	switch typ {
	case typeSZ, typeExpandSZ:
		s, ok := v.(string)
		if !ok {
			return fail(field, "data must be a string")
		}
		if !utf8.ValidString(s) {
			return fail(field, "data must be valid UTF-8")
		}
		return nil
	case typeDWORD:
		n, ok := v.(json.Number)
		if !ok {
			return fail(field, "data must be a 32-bit number")
		}
		i, err := strconv.ParseUint(n.String(), 10, 32)
		if err != nil {
			return fail(field, "data must be a 32-bit number")
		}
		if i > dwordMax {
			return fail(field, "data must be a 32-bit number")
		}
		return nil
	case typeQWORD:
		switch t := v.(type) {
		case json.Number:
			_, err := strconv.ParseUint(t.String(), 10, 64)
			if err != nil {
				return fail(field, "data must be a 64-bit number")
			}
			return nil
		case string:
			_, err := strconv.ParseUint(t, 10, 64)
			if err != nil {
				return fail(field, "data must be a 64-bit number")
			}
			return nil
		default:
			return fail(field, "data must be a 64-bit number")
		}
	case typeMultiSZ:
		arr, ok := v.([]any)
		if !ok {
			return fail(field, "data must be a list of strings")
		}
		for _, item := range arr {
			s, ok := item.(string)
			if !ok {
				return fail(field, "data must be a list of strings")
			}
			if s == "" {
				return fail(field, "REG_MULTI_SZ strings must be non-empty")
			}
			if !utf8.ValidString(s) {
				return fail(field, "data must be valid UTF-8")
			}
		}
		return nil
	case typeBinary:
		s, ok := v.(string)
		if !ok {
			return fail(field, "data must be standard base64")
		}
		if _, err := base64.StdEncoding.DecodeString(s); err != nil {
			return fail(field, "data must be standard base64")
		}
		return nil
	default:
		return fail(field, "unsupported type")
	}
}
