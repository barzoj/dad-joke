package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/barzoj/dad-joke/internal/store"
)

func TestFactCursor_RoundTripAndOrder(t *testing.T) {
	t.Parallel()
	ts := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	cur := store.EncodeFactCursor(ts, "f-1")
	gotTS, gotID, err := store.DecodeFactCursor(cur)
	if err != nil {
		t.Fatal(err)
	}
	if !gotTS.Equal(ts) || gotID != "f-1" {
		t.Fatalf("got (%v, %q)", gotTS, gotID)
	}

	if _, _, err := store.DecodeFactCursor(""); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("empty: %v", err)
	}
	if _, _, err := store.DecodeFactCursor("%%%"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("bad b64: %v", err)
	}
	if _, _, err := store.DecodeFactCursor("e30"); !errors.Is(err, store.ErrInvalid) { // "{}"
		t.Fatalf("empty fields: %v", err)
	}

	a := store.Fact{TS: ts, ID: "a"}
	b := store.Fact{TS: ts, ID: "b"}
	if !store.FactAfterCursor(b, ts, "a") {
		t.Fatal("b should be after cursor a at equal ts")
	}
	if store.FactAfterCursor(a, ts, "a") {
		t.Fatal("a should not be after itself")
	}
	if store.CompareFacts(a, b) >= 0 {
		t.Fatal("a < b by id")
	}
}
