package oauth

import (
	"net/http"
	"testing"
)

func TestAuthorizeInfraError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		err  *authorizeError
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "invalid_client", err: &authorizeError{status: http.StatusBadRequest, code: "invalid_client"}, want: false},
		{name: "redirect_mismatch", err: &authorizeError{status: http.StatusBadRequest, code: "invalid_request"}, want: false},
		{name: "pkce", err: &authorizeError{status: http.StatusBadRequest, code: "invalid_request", redirectURI: "http://x"}, want: false},
		{name: "store_503", err: &authorizeError{status: http.StatusServiceUnavailable, code: "server_error", desc: "client lookup failed"}, want: true},
		{name: "server_error_code", err: &authorizeError{status: http.StatusBadRequest, code: "server_error"}, want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := authorizeInfraError(tc.err); got != tc.want {
				t.Fatalf("authorizeInfraError(%+v)=%v want %v", tc.err, got, tc.want)
			}
		})
	}
}
