package store

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"
)

// factCursorPayload is the opaque ControlAPI fact list cursor.
type factCursorPayload struct {
	TS time.Time `json:"ts"`
	ID string    `json:"id"`
}

// EncodeFactCursor builds an opaque cursor from (ts, id).
func EncodeFactCursor(ts time.Time, id string) string {
	raw, err := json.Marshal(factCursorPayload{TS: ts.UTC(), ID: id})
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// DecodeFactCursor parses an opaque fact list cursor.
func DecodeFactCursor(cursor string) (time.Time, string, error) {
	if cursor == "" {
		return time.Time{}, "", fmt.Errorf("%w: empty cursor", ErrInvalid)
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return time.Time{}, "", fmt.Errorf("%w: cursor encoding", ErrInvalid)
	}
	var p factCursorPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return time.Time{}, "", fmt.Errorf("%w: cursor payload", ErrInvalid)
	}
	if p.ID == "" || p.TS.IsZero() {
		return time.Time{}, "", fmt.Errorf("%w: cursor fields", ErrInvalid)
	}
	return p.TS.UTC(), p.ID, nil
}

// FactAfterCursor reports whether ft is strictly after the cursor position
// in the deterministic (ts, id) order.
func FactAfterCursor(ft Fact, cursorTS time.Time, cursorID string) bool {
	if ft.TS.After(cursorTS) {
		return true
	}
	if ft.TS.Equal(cursorTS) && ft.ID > cursorID {
		return true
	}
	return false
}

// CompareFacts orders by ts ascending, then id ascending.
func CompareFacts(a, b Fact) int {
	if a.TS.Before(b.TS) {
		return -1
	}
	if a.TS.After(b.TS) {
		return 1
	}
	switch {
	case a.ID < b.ID:
		return -1
	case a.ID > b.ID:
		return 1
	default:
		return 0
	}
}
