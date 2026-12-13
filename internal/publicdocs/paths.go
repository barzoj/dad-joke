package publicdocs

// Stable public page paths at the repository root (directory-form URLs).
const (
	PrivacyPath = "PRIVACY.md"
	SafetyPath  = "SAFETY.md"
	FAQPath     = "FAQ.md"
	PricingPath = "PRICING.md"
)

// StablePublicPages is the ordered set of required public pages.
func StablePublicPages() []string {
	return []string{PrivacyPath, SafetyPath, FAQPath, PricingPath}
}
