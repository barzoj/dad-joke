package policyapply

import (
	"errors"
	"testing"

	"github.com/barzoj/dad-joke/internal/config"
)

func TestRedactErrStripsToken(t *testing.T) {
	t.Parallel()
	secret := "super-secret-policy-token-value-do-not-leak"
	got := redactErr(errors.New("GET failed bearer "+secret), secret)
	if got == "" {
		t.Fatal("empty")
	}
	if contains(got, secret) {
		t.Fatalf("token leaked: %s", got)
	}
	if !contains(got, config.RedactedToken) {
		t.Fatalf("missing redaction marker: %s", got)
	}
}
