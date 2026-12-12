package oauth

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             code,
		"error_description": desc,
	})
}

func writeOAuthErrorRetryAfter(w http.ResponseWriter, retryAfter time.Duration, code, desc string) {
	secs := int(retryAfter / time.Second)
	if secs < 1 {
		secs = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(secs))
	writeOAuthError(w, http.StatusTooManyRequests, code, desc)
}
