//go:build e2ediag && windows

package policyapply

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/barzoj/dad-joke/internal/acl"
	"github.com/barzoj/dad-joke/internal/installer"
)

// e2eLastNotifyFile is written under ProgramData when NotifySession succeeds
// (e2ediag builds only). Win11 Pro scheduled-block / daily-quota E2E asserts
// the warn toast was launched into the console session without adding
// production facts.
const e2eLastNotifyFile = "e2e-last-notify.json"

type e2eLastNotify struct {
	SessionID uint32    `json:"session_id"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	At        time.Time `json:"at"`
}

func e2eRecordNotify(sessionID uint32, title, body string) {
	paths := installer.DefaultPaths()
	path := filepath.Join(paths.DataDir, e2eLastNotifyFile)
	_ = os.MkdirAll(paths.DataDir, 0o700)
	raw, err := json.Marshal(e2eLastNotify{
		SessionID: sessionID,
		Title:     title,
		Body:      body,
		At:        time.Now().UTC(),
	})
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
	_ = acl.Apply(path)
}
