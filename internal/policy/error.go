package policy

import "fmt"

// Code is the stable ErrorResponse.code for a rejected PolicyDocument.
const Code = "invalid_policy"

// Error is a validation failure with a stable field path.
type Error struct {
	Field string
	Msg   string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Field == "" {
		return e.Msg
	}
	return e.Field + ": " + e.Msg
}

func fail(field, msg string) *Error {
	return &Error{Field: field, Msg: msg}
}

func failf(field, format string, args ...any) *Error {
	return &Error{Field: field, Msg: fmt.Sprintf(format, args...)}
}
