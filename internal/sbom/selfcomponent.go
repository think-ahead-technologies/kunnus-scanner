// ABOUTME: Stage: drops the self-component a manifest extractor emits for the scanned project itself.
// ABOUTME: python/pyprojecttoml reports the [project] table as one package carrying Metadata — that is the scanned tree, duplicating metadata.component.
package sbom

import (
	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pyprojecttoml"
	"github.com/google/osv-scalibr/inventory"
)

// suppressManifestSelfComponents drops a component when every package behind
// its PURL carries pyprojecttoml.Metadata — i.e. the component exists only
// because a pyproject.toml named the project itself, and the SBOM's root
// metadata.component already says that. A lockfile that genuinely pins the
// same name and version contributes a package with lock metadata instead, so
// the component survives — the same both-signals caution as the
// binary-classifier overlap and declared-range stages. The plugin stays
// enabled deliberately: the metadata's dependency lists are the only record
// of what a pyproject.toml declares.
func suppressManifestSelfComponents(bom *cyclonedx.BOM, inv inventory.Inventory) {
	if bom == nil || bom.Components == nil {
		return
	}
	byPURL := indexInventoryByPURL(inv)
	comps := *bom.Components
	out := make([]cyclonedx.Component, 0, len(comps))
	for i := range comps {
		c := comps[i]
		if selfOnlyComponent(c.PackageURL, byPURL) {
			continue
		}
		out = append(out, c)
	}
	*bom.Components = out
}

// selfOnlyComponent reports whether purl maps to one or more packages and all
// of them are manifest self-components. A component with no purl, or whose
// purl matches no package, is never dropped — suppression must not invent or
// lose components on a join miss.
func selfOnlyComponent(purl string, byPURL map[string][]*extractor.Package) bool {
	if purl == "" {
		return false
	}
	pkgs := byPURL[purl]
	if len(pkgs) == 0 {
		return false
	}
	for _, p := range pkgs {
		if _, ok := p.Metadata.(*pyprojecttoml.Metadata); !ok {
			return false
		}
	}
	return true
}
