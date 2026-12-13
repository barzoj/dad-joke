// Package docpages embeds the stable public markdown pages from the repository
// root so cmd/server can serve them as HTML without shipping loose files
// (distroless image) and without duplicating prose.
package docpages

import "embed"

// FS holds PRIVACY.md, SAFETY.md, FAQ.md, and PRICING.md (single source of truth).
//
//go:embed PRIVACY.md SAFETY.md FAQ.md PRICING.md
var FS embed.FS
