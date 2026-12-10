// ABOUTME: Post-scan fix-up: expands pyproject.toml-declared dependencies back into packages.
// ABOUTME: scalibr's python/pyprojecttoml reports only the project itself and carries [project.dependencies] in its Metadata; without this, pyproject-only projects lose all dependency components.
package scan

import (
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pyprojecttoml"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
)

// expandPyprojectDeclarations appends one declared-range package per entry of
// every package's pyprojecttoml.Metadata — [project.dependencies] and each
// [project.optional-dependencies] group. Upstream's extractor stopped emitting
// these as packages (the rewrite that moved them into Metadata), which would
// silently drop every dependency of a pyproject-only project; this restores the
// old coverage at the same floor versions scalibr used to report. The
// project's own package is kept as-is; the sbom encode stage
// (suppressManifestSelfComponents) drops it from the BOM as a self-component,
// and suppressResolvedDeclarations drops the declared twins a lockfile pins.
//
// Like backfillKernelModulePURLs, this runs on every scan result so both the
// scan-seam tests and the sbom encoder see the same inventory.
func expandPyprojectDeclarations(inv inventory.Inventory) inventory.Inventory {
	var extra []*extractor.Package
	for _, p := range inv.Packages {
		if p == nil {
			continue
		}
		md, ok := p.Metadata.(*pyprojecttoml.Metadata)
		if !ok || md == nil {
			continue
		}
		var deps []string
		deps = append(deps, md.Dependencies...)
		for _, group := range md.OptionalDependencies {
			deps = append(deps, group...)
		}
		for _, dep := range deps {
			name, version, ok := pyprojectFloor(dep)
			if !ok {
				continue
			}
			extra = append(extra, &extractor.Package{
				Name:     name,
				Version:  version,
				PURLType: purl.TypePyPi,
				Location: p.Location,
			})
		}
	}
	inv.Packages = append(inv.Packages, extra...)
	return inv
}

// pyprojectFloor parses a PEP 508 requirement string into (name, floor version),
// mirroring the floor rule scalibr's own pyprojecttoml extractor used before
// the rewrite: an explicit comparator (===, ==, >=, <=, ~=) contributes its
// version as the lowest admitted one; anything with an unsupported operator
// (*, <, comma ranges, !=) or a bare name yields no version at all; a string
// that leaves no valid package name behind is skipped entirely.
var (
	pyprojectUnsupported = regexp.MustCompile(`\*|<[^=]|,|!=`)
	pyprojectExtras      = regexp.MustCompile(`\[[^\[\]]*\]`)
	pyprojectWhitespace  = regexp.MustCompile(`[ \t\r]`)
	pyprojectValidName   = regexp.MustCompile(`(?i)^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$`)
)

func pyprojectFloor(req string) (name, version string, ok bool) {
	// Environment markers ("; python_version < '3.9'") carry no package data.
	req = strings.SplitN(req, ";", 2)[0]
	req = pyprojectWhitespace.ReplaceAllString(req, "")
	req = pyprojectExtras.ReplaceAllString(req, "")
	if pyprojectUnsupported.FindString(req) != "" {
		name = pyprojectName(req)
	} else {
		for _, sep := range []string{"===", "==", ">=", "<=", "~="} {
			if strings.Contains(req, sep) {
				n, v, _ := strings.Cut(req, sep)
				name, version = n, v
				break
			}
		}
		if name == "" {
			name = req
		}
	}
	if !pyprojectValidName.MatchString(name) {
		return "", "", false
	}
	return name, version, true
}

// pyprojectName extracts just the package name from a PEP 508 string.
func pyprojectName(s string) string {
	for _, sep := range []string{"===", "==", ">=", "<=", "~=", "!=", "<"} {
		s, _, _ = strings.Cut(s, sep)
	}
	return s
}
