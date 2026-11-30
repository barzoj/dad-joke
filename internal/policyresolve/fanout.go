package policyresolve

import "github.com/barzoj/dad-joke/internal/store"

// SelectReferencing returns assignments whose profile_ids contain profileID.
// Pure selector — no store I/O.
func SelectReferencing(assignments []store.Assignment, profileID string) []store.Assignment {
	if profileID == "" || len(assignments) == 0 {
		return nil
	}
	var out []store.Assignment
	for _, a := range assignments {
		for _, id := range a.ProfileIDs {
			if id == profileID {
				out = append(out, a)
				break
			}
		}
	}
	return out
}
