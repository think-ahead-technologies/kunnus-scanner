// ABOUTME: Tests for the stage that drops the self-component python/pyprojecttoml emits for the scanned project itself.
// ABOUTME: Covers the drop, the lockfile that pins the same purl (which must survive), and a non-python control.
package sbom

import (
	"testing"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pyprojecttoml"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
)

// selfPkg builds the package python/pyprojecttoml emits for the project named
// in [project]: the project itself, carrying the extractor's Metadata.
func selfPkg(name, version string) *extractor.Package {
	return &extractor.Package{
		Name:     name,
		Version:  version,
		PURLType: purl.TypePyPi,
		Metadata: &pyprojecttoml.Metadata{Dependencies: []string{"requests>=2.0"}},
	}
}

// lockPkg builds a package extracted from a lockfile — same purl, but the
// metadata is the lock's, not pyprojecttoml's.
func lockPkg(name, version string) *extractor.Package {
	return &extractor.Package{
		Name:     name,
		Version:  version,
		PURLType: purl.TypePyPi,
		Metadata: nil,
	}
}

func TestSuppressManifestSelfComponents_DropsSelf(t *testing.T) {
	bom := &cyclonedx.BOM{Components: &[]cyclonedx.Component{
		{Name: "flask", Version: "3.2.0.dev", PackageURL: "pkg:pypi/flask@3.2.0.dev", Evidence: occs("pyproject.toml")},
		{Name: "requests", Version: "2.31.0", PackageURL: "pkg:pypi/requests@2.31.0", Evidence: occs("requirements.txt")},
	}}
	inv := inventory.Inventory{Packages: []*extractor.Package{
		selfPkg("flask", "3.2.0.dev"),
		lockPkg("requests", "2.31.0"),
	}}

	suppressManifestSelfComponents(bom, inv)

	assertPURLs(t, bom,
		[]string{"pkg:pypi/requests@2.31.0"},
		[]string{"pkg:pypi/flask@3.2.0.dev"},
	)
}

func TestSuppressManifestSelfComponents_LockSharesPURLKeepsComponent(t *testing.T) {
	// A lock beside the pyproject.toml genuinely pins the project's own name
	// and version: that package has no pyprojecttoml.Metadata, so the purl is
	// not self-only and the component must survive.
	bom := &cyclonedx.BOM{Components: &[]cyclonedx.Component{
		{Name: "flask", Version: "3.2.0.dev", PackageURL: "pkg:pypi/flask@3.2.0.dev", Evidence: occs("pyproject.toml")},
	}}
	inv := inventory.Inventory{Packages: []*extractor.Package{
		selfPkg("flask", "3.2.0.dev"),
		lockPkg("flask", "3.2.0.dev"),
	}}

	suppressManifestSelfComponents(bom, inv)

	assertPURLs(t, bom,
		[]string{"pkg:pypi/flask@3.2.0.dev"},
		nil,
	)
}

func TestSuppressManifestSelfComponents_NonPythonControl(t *testing.T) {
	// A component whose purl has no pyprojecttoml package behind it — here a
	// lock-only python pin and a non-python component — is never dropped.
	bom := &cyclonedx.BOM{Components: &[]cyclonedx.Component{
		{Name: "requests", Version: "2.31.0", PackageURL: "pkg:pypi/requests@2.31.0", Evidence: occs("requirements.txt")},
		{Name: "lodash", Version: "4.17.21", PackageURL: "pkg:npm/lodash@4.17.21", Evidence: occs("package-lock.json")},
	}}
	inv := inventory.Inventory{Packages: []*extractor.Package{
		lockPkg("requests", "2.31.0"),
		{Name: "lodash", Version: "4.17.21", PURLType: purl.TypeNPM},
	}}

	suppressManifestSelfComponents(bom, inv)

	assertPURLs(t, bom,
		[]string{"pkg:pypi/requests@2.31.0", "pkg:npm/lodash@4.17.21"},
		nil,
	)
}
