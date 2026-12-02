package policyapply

import (
	"path/filepath"

	"github.com/barzoj/dad-joke/internal/installer"
)

const (
	policyDirName     = "policy"
	manifestFileName  = "state.json"
	documentFileName  = "document.json"
	manifestSchema    = 1
	pluginName        = "policy"
	gpupdateExe       = `C:\Windows\System32\gpupdate.exe`
	defaultMachineGPO = `C:\Windows\System32\GroupPolicy`
	defaultUserGPO    = `C:\Windows\System32\GroupPolicyUsers`
)

// Paths locates Local GPO files and the agent policy manifest.
type Paths struct {
	DataDir              string
	GroupPolicyRoot      string
	GroupPolicyUsersRoot string
}

// DefaultPaths returns production ProgramData + System32 GroupPolicy locations.
func DefaultPaths() Paths {
	return Paths{
		DataDir:              installer.DefaultPaths().DataDir,
		GroupPolicyRoot:      defaultMachineGPO,
		GroupPolicyUsersRoot: defaultUserGPO,
	}
}

func (p Paths) ManifestDir() string {
	return filepath.Join(p.DataDir, policyDirName)
}

func (p Paths) ManifestPath() string {
	return filepath.Join(p.ManifestDir(), manifestFileName)
}

// DocumentPath is the last successfully applied PolicyDocument JSON (for
// schedule re-convergence on restart without a version bump).
func (p Paths) DocumentPath() string {
	return filepath.Join(p.ManifestDir(), documentFileName)
}

func (p Paths) MachinePol() string {
	return filepath.Join(p.GroupPolicyRoot, "Machine", "Registry.pol")
}

func (p Paths) MachineGPT() string {
	return filepath.Join(p.GroupPolicyRoot, "GPT.INI")
}

func (p Paths) UserRoot(sid string) string {
	return filepath.Join(p.GroupPolicyUsersRoot, sid)
}

func (p Paths) UserPol(sid string) string {
	return filepath.Join(p.UserRoot(sid), "User", "Registry.pol")
}

func (p Paths) UserGPT(sid string) string {
	return filepath.Join(p.UserRoot(sid), "GPT.INI")
}
