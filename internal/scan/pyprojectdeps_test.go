// ABOUTME: Tests for the post-scan expansion of pyprojecttoml.Metadata declarations into packages.
// ABOUTME: Covers the floor rule (mirroring scalibr's old extractor), versionless shapes, and purl normalization.
package scan

import (
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pyprojecttoml"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
)

func TestPyprojectFloor(t *testing.T) {
	cases := []struct {
		in          string
		wantName    string
		wantVersion string
		wantOK      bool
	}{
		{"requests>=2.31.0", "requests", "2.31.0", true},
		{"click==8.1.3", "click", "8.1.3", true},
		{"flit_core~=3.11", "flit_core", "3.11", true},
		{"python-dotenv", "python-dotenv", "", true},
		// Unsupported operators admit no floor: versionless, like scalibr did.
		{"foo<2.0", "foo", "", true},
		{"foo>=1.0,<2.0", "foo", "", true},
		{"foo!=1.0", "foo", "", true},
		// A bare wildcard leaves an invalid name behind: skipped entirely,
		// exactly like scalibr's old extractor did.
		{"foo*", "", "", false},
		// Markers, extras and whitespace are stripped before parsing.
		{"requests[socks]>=2.31.0; python_version >= '3.9'", "requests", "2.31.0", true},
		{"Ruamel.YAML >= 0.18", "Ruamel.YAML", "0.18", true},
		// Not a package name at all.
		{"!!!", "", "", false},
	}
	for _, tc := range cases {
		name, version, ok := pyprojectFloor(tc.in)
		if ok != tc.wantOK {
			t.Errorf("pyprojectFloor(%q) ok = %v, want %v", tc.in, ok, tc.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if name != tc.wantName || version != tc.wantVersion {
			t.Errorf("pyprojectFloor(%q) = (%q, %q), want (%q, %q)", tc.in, name, version, tc.wantName, tc.wantVersion)
		}
	}
}

func TestExpandPyprojectDeclarations(t *testing.T) {
	inv := inventory.Inventory{Packages: []*extractor.Package{
		{
			Name:     "flask",
			Version:  "3.2.0.dev",
			PURLType: purl.TypePyPi,
			Location: extractor.LocationFromPath("pyproject.toml"),
			Metadata: &pyprojecttoml.Metadata{
				Dependencies:         []string{"blinker>=1.9.0", "werkzeug>=3.1.0"},
				OptionalDependencies: map[string][]string{"dotenv": {"python-dotenv"}},
			},
		},
		// A lockfile package without pyprojecttoml.Metadata contributes nothing.
		{Name: "requests", Version: "2.31.0", PURLType: purl.TypePyPi},
	}}

	out := expandPyprojectDeclarations(inv)

	got := map[string]bool{}
	for _, p := range out.Packages {
		if u := p.PURL(); u != nil {
			got[u.String()] = true
		}
	}
	for _, want := range []string{
		"pkg:pypi/flask@3.2.0.dev", // the self package stays
		"pkg:pypi/requests@2.31.0", // untouched lockfile package
		"pkg:pypi/blinker@1.9.0",
		"pkg:pypi/werkzeug@3.1.0",
		"pkg:pypi/python-dotenv", // bare requirement: versionless
	} {
		if !got[want] {
			t.Errorf("expected purl %q in expanded inventory; got:\n  %v", want, got)
		}
	}
	// The declared packages must point at the declaring pyproject.toml so the
	// sbom declared-range stage can match them against a lock's directory.
	for _, p := range out.Packages {
		if p.Metadata != nil {
			continue // the self package
		}
		if p.Name == "requests" {
			continue // pre-existing lockfile package
		}
		if p.Location.PathOrEmpty() != "pyproject.toml" {
			t.Errorf("declared package %s: location = %q, want pyproject.toml", p.Name, p.Location.PathOrEmpty())
		}
	}
}

func TestExpandPyprojectDeclarations_NoMetadata(t *testing.T) {
	inv := inventory.Inventory{Packages: []*extractor.Package{
		{Name: "requests", Version: "2.31.0", PURLType: purl.TypePyPi},
	}}
	out := expandPyprojectDeclarations(inv)
	if len(out.Packages) != 1 {
		t.Errorf("expected 1 package, got %d", len(out.Packages))
	}
}
