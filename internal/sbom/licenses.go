// ABOUTME: Stage: attaches SPDX-conformant licenses to each CDX component from its scalibr packages.
// ABOUTME: Normalization (string -> SPDX id/expression/LicenseRef) lives in internal/license; this file only maps to CDX.
package sbom

import (
	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"

	"github.com/think-ahead/kunnus-scanner/internal/license"
)

// injectLicensesCDX fills in Component.Licenses for any component that has a PURL
// and no licenses yet, from one of two sources: the offline licenseMap mined
// from lockfiles (e.g. composer.lock) when it has an entry, otherwise the
// matching scalibr packages' declared licenses (apk/rpm extractors, the offline
// enrichers, or the deps.dev enricher). Each value is
// normalized to an SPDX identifier, SPDX expression, or LicenseRef-... custom id
// (see internal/license) so the output satisfies BSI §6.1.
//
// Licenses are written with acknowledgement "concluded": the license a package
// declares in its own metadata is, for a component consumed as-is, the
// distribution license under which the licensee may use it — the BSI §5.2.2
// required field. Components with no license from either source are left
// untouched.
//
// Inventory licenses are matched on scalibr's raw PURL (this stage runs before
// normalizePURLsCDX); the offline map is keyed by the conventional PURL, so it
// is matched on the normalized component PURL.
func injectLicensesCDX(bom *cyclonedx.BOM, inv inventory.Inventory, licenseMap license.Map) {
	byPURL := indexInventoryByPURL(inv)
	forEachComponent(bom, func(c *cyclonedx.Component) {
		if c.PackageURL == "" {
			return
		}
		// Preserve any license the converter or dedup already established.
		if c.Licenses != nil && len(*c.Licenses) > 0 {
			return
		}
		// Each source states the package's whole licence, so they are never
		// joined: the offline map (the package's own lockfile entry) wins, and
		// the inventory licence is the fallback.
		raws := licenseMap[normalizePURL(c.PackageURL)]
		if len(raws) == 0 {
			raws = inventoryLicenses(byPURL[c.PackageURL])
		}
		choices := licenseChoices(raws)
		if len(choices) > 0 {
			c.Licenses = &choices
		}
	})
}

// inventoryLicenses gathers the raw license strings across every package sharing
// a PURL.
func inventoryLicenses(pkgs []*extractor.Package) []string {
	var raws []string
	for _, p := range pkgs {
		if p != nil {
			raws = append(raws, p.Licenses...)
		}
	}
	return raws
}

// licenseChoices normalizes and deduplicates raw license strings into CDX
// license choices. Dedup is on the normalized value, so "MIT" and "mit" collapse
// to one entry.
//
// CycloneDX admits either a list of license objects or exactly one expression,
// never a mix: strict consumers (Dependency-Track) reject the whole SBOM
// otherwise. So when an expression appears alongside any other licence, all of
// them are folded into one expression joined with AND. AND is the conjunction a
// list of licences states for a distributed package — a Debian copyright file
// names a licence per file set, and all of them apply — while a dual-licence
// choice survives intact inside its own parentheses (license.Combine). Sources
// whose lists mean a choice (Maven, composer, npm, gemspec, trove classifiers)
// join them with OR themselves before they reach this stage.
func licenseChoices(raws []string) cyclonedx.Licenses {
	seen := make(map[string]bool)
	var norms []license.Normalized
	hasExpression := false
	for _, raw := range raws {
		n, ok := license.Normalize(raw)
		if !ok || seen[n.Value] {
			continue
		}
		seen[n.Value] = true
		n = cdxEncodable(n)
		norms = append(norms, n)
		hasExpression = hasExpression || n.Kind == license.KindExpression
	}
	if hasExpression && len(norms) > 1 {
		return cyclonedx.Licenses{licenseChoice(license.Combine(license.And, norms))}
	}
	var out cyclonedx.Licenses
	for _, n := range norms {
		out = append(out, licenseChoice(n))
	}
	return out
}

// cdxEncodable reclassifies an SPDX id that CycloneDX 1.6 does not list for
// license.id — a LicenseRef or DocumentRef, a `+` form, an id newer than the
// spec's copy of the SPDX list — as an expression: the expression field takes
// any valid SPDX expression, a lone id included. Listed ids are unchanged.
func cdxEncodable(n license.Normalized) license.Normalized {
	if n.Kind == license.KindID && !cdxLicenseIDs()[n.Value] {
		n.Kind = license.KindExpression
	}
	return n
}

// licenseChoice maps one normalized license to its CDX representation. A single
// SPDX identifier and a LicenseRef use the structured License object (so the
// acknowledgement is carried and BSI's concluded-license check can see it); a
// compound expression uses the expression form, which CDX requires for
// operators.
func licenseChoice(n license.Normalized) cyclonedx.LicenseChoice {
	switch n.Kind {
	case license.KindExpression:
		ack := cyclonedx.LicenseAcknowledgementConcluded
		return cyclonedx.LicenseChoice{Expression: n.Value, Acknowledgement: &ack}
	case license.KindCustomRef:
		return cyclonedx.LicenseChoice{License: &cyclonedx.License{
			Name:            n.Value,
			Acknowledgement: cyclonedx.LicenseAcknowledgementConcluded,
		}}
	default: // KindID
		return cyclonedx.LicenseChoice{License: &cyclonedx.License{
			ID:              n.Value,
			Acknowledgement: cyclonedx.LicenseAcknowledgementConcluded,
		}}
	}
}
