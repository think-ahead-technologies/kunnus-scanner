// ABOUTME: Tests the CDX license-injection stage: scalibr package licenses -> component.licenses[].
// ABOUTME: Verifies SPDX id/expression/LicenseRef encoding, acknowledgement, dedup, and no-override.
package sbom

import (
	"testing"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"

	"github.com/think-ahead/kunnus-scanner/internal/license"
)

// licensedComponent builds a one-package inventory and a matching component,
// runs the stage, and returns the component's license choices.
func injectAndGet(t *testing.T, pkgLicenses []string, existing *cyclonedx.Licenses) cyclonedx.Licenses {
	t.Helper()
	pkg := &extractor.Package{
		Name:     "fixture",
		Version:  "1.0.0",
		PURLType: "cargo",
		Licenses: pkgLicenses,
	}
	purl := pkg.PURL().String()
	comp := cyclonedx.Component{PackageURL: purl}
	comp.Licenses = existing
	bom := &cyclonedx.BOM{Components: &[]cyclonedx.Component{comp}}
	inv := inventory.Inventory{Packages: []*extractor.Package{pkg}}

	injectLicensesCDX(bom, inv, nil)

	got := (*bom.Components)[0].Licenses
	if got == nil {
		return nil
	}
	return *got
}

func TestInjectLicenses_SPDXIdentifier(t *testing.T) {
	lics := injectAndGet(t, []string{"MIT"}, nil)
	if len(lics) != 1 {
		t.Fatalf("got %d licenses, want 1", len(lics))
	}
	lc := lics[0]
	if lc.License == nil || lc.License.ID != "MIT" {
		t.Errorf("license = %+v, want License.ID=MIT", lc)
	}
	if lc.License.Name != "" {
		t.Errorf("License.Name = %q, want empty for an SPDX id", lc.License.Name)
	}
	if lc.License.Acknowledgement != cyclonedx.LicenseAcknowledgementConcluded {
		t.Errorf("acknowledgement = %q, want concluded", lc.License.Acknowledgement)
	}
}

func TestInjectLicenses_AliasToSPDX(t *testing.T) {
	lics := injectAndGet(t, []string{"GPLv2+"}, nil)
	if len(lics) != 1 || lics[0].License == nil || lics[0].License.ID != "GPL-2.0-or-later" {
		t.Fatalf("got %+v, want License.ID=GPL-2.0-or-later", lics)
	}
}

func TestInjectLicenses_Expression(t *testing.T) {
	lics := injectAndGet(t, []string{"MIT OR Apache-2.0"}, nil)
	if len(lics) != 1 {
		t.Fatalf("got %d licenses, want 1", len(lics))
	}
	if lics[0].Expression != "MIT OR Apache-2.0" {
		t.Errorf("expression = %q, want \"MIT OR Apache-2.0\"", lics[0].Expression)
	}
	if lics[0].License != nil {
		t.Errorf("License should be nil for an expression choice, got %+v", lics[0].License)
	}
}

func TestInjectLicenses_CustomRef(t *testing.T) {
	lics := injectAndGet(t, []string{"Weird Vendor EULA!"}, nil)
	if len(lics) != 1 || lics[0].License == nil {
		t.Fatalf("got %+v, want a License choice", lics)
	}
	if lics[0].License.ID != "" {
		t.Errorf("License.ID = %q, want empty for a custom ref", lics[0].License.ID)
	}
	if lics[0].License.Name != "LicenseRef-kunnus-Weird-Vendor-EULA" {
		t.Errorf("License.Name = %q, want LicenseRef-kunnus-Weird-Vendor-EULA", lics[0].License.Name)
	}
}

func TestInjectLicenses_DropsNoAssertion(t *testing.T) {
	if lics := injectAndGet(t, []string{"NOASSERTION", ""}, nil); len(lics) != 0 {
		t.Errorf("got %d licenses, want 0 for no-assertion input", len(lics))
	}
}

func TestInjectLicenses_DedupAndUnion(t *testing.T) {
	// Same license twice (one as alias) collapses; distinct ones both survive.
	lics := injectAndGet(t, []string{"MIT", "mit", "Apache-2.0"}, nil)
	ids := map[string]bool{}
	for _, lc := range lics {
		if lc.License != nil {
			ids[lc.License.ID] = true
		}
	}
	if len(lics) != 2 || !ids["MIT"] || !ids["Apache-2.0"] {
		t.Errorf("got %d licenses %v, want exactly MIT + Apache-2.0", len(lics), ids)
	}
}

func TestInjectLicenses_FromOfflineMap(t *testing.T) {
	// A component with no inventory licence picks up the offline licence map,
	// keyed by the conventional (normalized) purl — composer emits an escaped
	// %2F separator before normalization, so the lookup must normalize first.
	const rawPURL = "pkg:composer/psr%2Flog@3.0.0"
	const normPURL = "pkg:composer/psr/log@3.0.0"
	bom := &cyclonedx.BOM{Components: &[]cyclonedx.Component{{PackageURL: rawPURL}}}
	licenseMap := license.Map{normPURL: {"MIT"}}

	injectLicensesCDX(bom, inventory.Inventory{}, licenseMap)

	lics := (*bom.Components)[0].Licenses
	if lics == nil || len(*lics) != 1 || (*lics)[0].License == nil || (*lics)[0].License.ID != "MIT" {
		t.Fatalf("offline-map licence not applied: %+v", lics)
	}
}

// Two sources each state the whole licence of one package. Joining them would
// claim something neither said ("(MIT OR Apache-2.0) AND MIT"), so the offline
// lockfile map — the package's own data, read from the scanned tree — wins over
// the inventory licence (which, for composer packages, only deps.dev supplies).
func TestInjectLicenses_OfflineMapWinsOverInventory(t *testing.T) {
	pkg := &extractor.Package{
		Name:     "psr/log",
		Version:  "3.0.0",
		PURLType: "composer",
		Licenses: []string{"MIT OR Apache-2.0"},
	}
	rawPURL := pkg.PURL().String()
	bom := &cyclonedx.BOM{Components: &[]cyclonedx.Component{{PackageURL: rawPURL}}}
	licenseMap := license.Map{normalizePURL(rawPURL): {"MIT"}}

	injectLicensesCDX(bom, inventory.Inventory{Packages: []*extractor.Package{pkg}}, licenseMap)

	lics := (*bom.Components)[0].Licenses
	if lics == nil || len(*lics) != 1 || (*lics)[0].License == nil || (*lics)[0].License.ID != "MIT" {
		t.Fatalf("got %+v, want only the offline-map licence MIT", lics)
	}
}

func TestInjectLicenses_DoesNotOverrideExisting(t *testing.T) {
	existing := cyclonedx.Licenses{{License: &cyclonedx.License{ID: "BSD-3-Clause"}}}
	lics := injectAndGet(t, []string{"MIT"}, &existing)
	if len(lics) != 1 || lics[0].License.ID != "BSD-3-Clause" {
		t.Errorf("existing licenses were overwritten: got %+v", lics)
	}
}

// CycloneDX allows a component's licenses to be either a list of license
// objects or exactly one expression — never a mix (issue #157). A Debian
// copyright file routinely yields both, so every licence is folded into a
// single AND-joined expression, compound parts parenthesized.
func TestInjectLicenses_ExpressionAmongOthersMergesToOneExpression(t *testing.T) {
	lics := injectAndGet(t, []string{
		"Libpng",
		"MIT",
		"GPL-2 or BSD-like with advertising clause",
		"libpng OR Apache-2.0 OR BSD-3-clause",
		"Apache-2.0",
	}, nil)
	if len(lics) != 1 {
		t.Fatalf("got %d license choices, want 1 merged expression: %+v", len(lics), lics)
	}
	lc := lics[0]
	if lc.License != nil {
		t.Errorf("License = %+v, want nil for an expression choice", lc.License)
	}
	want := "Libpng AND MIT AND LicenseRef-kunnus-GPL-2-or-BSD-like-with-advertising-clause" +
		" AND (Libpng OR Apache-2.0 OR BSD-3-Clause) AND Apache-2.0"
	if lc.Expression != want {
		t.Errorf("expression =\n  %q\nwant\n  %q", lc.Expression, want)
	}
	if lc.Acknowledgement == nil || *lc.Acknowledgement != cyclonedx.LicenseAcknowledgementConcluded {
		t.Errorf("acknowledgement = %v, want concluded", lc.Acknowledgement)
	}
	if n, ok := license.Normalize(lc.Expression); !ok || n.Kind != license.KindExpression {
		t.Errorf("merged expression %q is not a valid SPDX expression (got %+v)", lc.Expression, n)
	}
}

func TestInjectLicenses_TwoExpressionsMergeToOne(t *testing.T) {
	lics := injectAndGet(t, []string{"MIT OR Apache-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"}, nil)
	if len(lics) != 1 {
		t.Fatalf("got %d license choices, want 1: %+v", len(lics), lics)
	}
	want := "(MIT OR Apache-2.0) AND (GPL-2.0-only WITH Classpath-exception-2.0)"
	if lics[0].Expression != want {
		t.Errorf("expression = %q, want %q", lics[0].Expression, want)
	}
}

func TestInjectLicenses_IDsWithoutExpressionStayLicenseObjects(t *testing.T) {
	lics := injectAndGet(t, []string{"MIT", "Weird Vendor EULA!"}, nil)
	if len(lics) != 2 {
		t.Fatalf("got %d license choices, want 2: %+v", len(lics), lics)
	}
	for _, lc := range lics {
		if lc.License == nil || lc.Expression != "" {
			t.Errorf("choice %+v, want a license object", lc)
		}
	}
}

// license.id is an enum of the SPDX ids CycloneDX 1.6 lists. A valid SPDX value
// outside it — a LicenseRef, a `+` form, an id newer than the list — goes in
// the expression form, which takes any SPDX expression.
func TestInjectLicenses_IDOutsideCycloneDXListIsExpression(t *testing.T) {
	cases := map[string]string{
		"LicenseRef-Vendor":          "LicenseRef-Vendor",
		"(LicenseRef-Vendor)":        "LicenseRef-Vendor",
		"MIT+":                       "MIT+",
		"(Unicode-3.0)":              "Unicode-3.0",
		"DocumentRef-x:LicenseRef-y": "DocumentRef-x:LicenseRef-y",
	}
	for in, want := range cases {
		lics := injectAndGet(t, []string{in}, nil)
		if len(lics) != 1 || lics[0].License != nil || lics[0].Expression != want {
			t.Errorf("%q: got %+v, want one expression %q", in, lics, want)
		}
	}
}

func TestInjectLicenses_ListedIDStaysLicenseObject(t *testing.T) {
	for _, in := range []string{"(MIT)", "GPL-2.0+"} {
		lics := injectAndGet(t, []string{in}, nil)
		if len(lics) != 1 || lics[0].License == nil || lics[0].Expression != "" {
			t.Errorf("%q: got %+v, want one license object", in, lics)
		}
	}
}

func TestInjectLicenses_IDOutsideListMergesWithOthers(t *testing.T) {
	lics := injectAndGet(t, []string{"MIT", "Unicode-3.0"}, nil)
	if len(lics) != 1 || lics[0].Expression != "MIT AND Unicode-3.0" {
		t.Errorf("got %+v, want one expression \"MIT AND Unicode-3.0\"", lics)
	}
}
