// ABOUTME: Joins a source's several licences into one SPDX OR expression when the format defines them as a choice.
// ABOUTME: Used by every licence parser whose list means "pick one" (Maven, composer, npm, gemspec, trove classifiers).
package ecosystem

import "github.com/think-ahead/kunnus-scanner/internal/license"

// licenseAlternatives joins licences that a format lists as alternatives into
// one SPDX OR expression. The SBOM stage reads several values for one package
// as licences that all apply and joins them with AND, so a parser whose list
// means a choice must state that before the values leave it as separate
// strings. Each value is normalized first, so an unmapped name becomes a
// LicenseRef operand rather than turning the whole joined string into one
// opaque LicenseRef. Zero or one value is returned unchanged.
func licenseAlternatives(raws []string) []string {
	if len(raws) < 2 {
		return raws
	}
	seen := make(map[string]bool)
	var parts []license.Normalized
	for _, raw := range raws {
		n, ok := license.Normalize(raw)
		if !ok || seen[n.Value] {
			continue
		}
		seen[n.Value] = true
		parts = append(parts, n)
	}
	if len(parts) == 0 {
		return nil
	}
	return []string{license.Combine(license.Or, parts).Value}
}
