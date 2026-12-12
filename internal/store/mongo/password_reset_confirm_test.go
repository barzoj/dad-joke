package mongo

import (
	"errors"
	"testing"

	"go.mongodb.org/mongo-driver/v2/mongo"
)

func TestIsTransactionUnsupported(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"plain", errors.New("write failed"), false},
		{"transaction numbers", errors.New("Transaction numbers are only allowed on a replica set member or mongos"), true},
		{"replica set wording", errors.New("cannot start transaction on standalone; need replica set"), true},
		{"command 20", mongo.CommandError{Code: 20, Message: "IllegalOperation"}, true},
		{"other command", mongo.CommandError{Code: 11000, Message: "duplicate"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isTransactionUnsupported(tc.err); got != tc.want {
				t.Fatalf("got %v want %v for %v", got, tc.want, tc.err)
			}
		})
	}
}
