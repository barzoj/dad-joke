//go:build e2ediag && !windows

package sessionagent

func e2eLaunchAsSession(sessionID uint32, exe string, args []string, waitMS int) e2eLaunchResult {
	return e2eLaunchResult{
		SessionID: sessionID,
		Err:       "e2e launch_as_session is Windows-only",
	}
}
