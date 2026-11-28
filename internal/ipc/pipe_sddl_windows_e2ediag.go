//go:build windows && e2ediag

package ipc

import "golang.org/x/sys/windows"

// capturePipeSDDL reads the effective security descriptor from the server's
// own named-pipe handle (e2ediag builds only). Production builds use a no-op stub.
func capturePipeSDDL(h windows.Handle) string {
	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION,
	)
	if err != nil {
		sd, err = windows.GetSecurityInfo(
			h,
			windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION,
		)
	}
	if err != nil || sd == nil {
		return ""
	}
	return sd.String()
}
