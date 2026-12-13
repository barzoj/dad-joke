package publicsite

// Public HTML paths served by Mount (exact paths; trailing-slash variants redirect).
const (
	PathLanding = "/"
	PathPrivacy = "/privacy"
	PathSafety  = "/safety"
	PathFAQ     = "/faq"
	PathPricing = "/pricing"
)

// DocRoutes maps HTTP paths to embedded markdown filenames in docpages.FS.
func DocRoutes() []struct {
	Path string
	File string
} {
	return []struct {
		Path string
		File string
	}{
		{Path: PathPrivacy, File: "PRIVACY.md"},
		{Path: PathSafety, File: "SAFETY.md"},
		{Path: PathFAQ, File: "FAQ.md"},
		{Path: PathPricing, File: "PRICING.md"},
	}
}
