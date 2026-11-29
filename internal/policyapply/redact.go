package policyapply

import (
	"strings"

	"github.com/barzoj/dad-joke/internal/config"
)

func redactSecret(s, secret string) string {
	if secret == "" || s == "" {
		return s
	}
	if !strings.Contains(s, secret) {
		return s
	}
	return strings.ReplaceAll(s, secret, config.RedactedToken)
}

func redactErr(err error, secret string) string {
	if err == nil {
		return ""
	}
	return redactSecret(err.Error(), secret)
}
