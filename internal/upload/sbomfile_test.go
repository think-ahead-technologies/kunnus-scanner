// ABOUTME: Tests for the pre-upload SBOM check: format sniffing and root-version derivation.
// ABOUTME: Runs against real CycloneDX/SPDX fixtures in testdata/ plus hand-built edge cases.
package upload

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInspect_RealFixtures(t *testing.T) {
	tests := []struct {
		file        string
		wantFormat  Format
		wantVersion string
	}{
		// Produced by `kunnus sbom repo --component-version 1.4.2` over
		// testdata/ecosystems/go: the exact shape the release pipeline uploads.
		{file: "kunnus-repo.cdx.json", wantFormat: FormatCycloneDX, wantVersion: "1.4.2"},
		// SPDX 2.3 with the described package named via a DESCRIBES relationship.
		{file: "relationship.spdx.json", wantFormat: FormatSPDX, wantVersion: "3.2.1"},
		// SPDX 2.2 style: the described package named via documentDescribes.
		{file: "document-describes.spdx.json", wantFormat: FormatSPDX, wantVersion: "0.9.0"},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", tt.file))
			if err != nil {
				t.Fatal(err)
			}
			info, err := InspectSBOM(data)
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if info.Format != tt.wantFormat {
				t.Errorf("Format = %q, want %q", info.Format, tt.wantFormat)
			}
			if info.Version != tt.wantVersion {
				t.Errorf("Version = %q, want %q", info.Version, tt.wantVersion)
			}
		})
	}
}

func TestInspect_KunnusPlaceholderVersionIsNotUsed(t *testing.T) {
	// `kunnus sbom` run without --component-version backfills the root
	// component's version with its own build version (BSI wants the field
	// set) and marks it with the kunnus:version-backfilled property. That
	// value describes the scanner, not the product; filing the SBOM under
	// it would put it on the wrong release.
	data, err := os.ReadFile(filepath.Join("testdata", "kunnus-no-version.cdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	info, err := InspectSBOM(data)
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Version != "" || info.PlaceholderVersion != "0.0.0-dev" {
		t.Errorf("Inspect = %+v, want Version empty and PlaceholderVersion 0.0.0-dev", info)
	}

	// The property alone decides: a deliberate --component-version that
	// happens to equal the generating kunnus build's version is NOT a
	// placeholder, even though the metadata.tools kunnus entry carries the
	// same version.
	equal := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"kunnus","version":"1.2.1"}]},"component":{"name":"w","version":"1.2.1"}}}`
	info, err = InspectSBOM([]byte(equal))
	if err != nil {
		t.Fatalf("Inspect equal: %v", err)
	}
	if info.Version != "1.2.1" || info.PlaceholderVersion != "" {
		t.Errorf("equal version without property: Inspect = %+v, want Version 1.2.1 and no placeholder", info)
	}

	// CycloneDX <= 1.4 lists tools as a plain array; the property rule is
	// shape-independent.
	legacy := `{"bomFormat":"CycloneDX","specVersion":"1.4","metadata":{"tools":[{"vendor":"x","name":"kunnus","version":"1.2.1"}],"component":{"name":"w","version":"1.2.1","properties":[{"name":"kunnus:version-backfilled","value":"true"}]}}}`
	info, err = InspectSBOM([]byte(legacy))
	if err != nil {
		t.Fatalf("Inspect legacy: %v", err)
	}
	if info.Version != "" || info.PlaceholderVersion != "1.2.1" {
		t.Errorf("legacy tools with property: Inspect = %+v, want placeholder 1.2.1", info)
	}

	// Another tool sharing the root version is no evidence of a placeholder.
	other := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"tools":{"components":[{"name":"syft","version":"1.2.1"}]},"component":{"name":"w","version":"1.2.1"}}}`
	info, err = InspectSBOM([]byte(other))
	if err != nil {
		t.Fatalf("Inspect other: %v", err)
	}
	if info.Version != "1.2.1" {
		t.Errorf("other tool: Version = %q, want 1.2.1", info.Version)
	}
}

func TestInspect_RejectsNonSBOMs(t *testing.T) {
	tests := map[string]string{
		"empty":            ``,
		"not json":         `hello world`,
		"json array":       `[1,2,3]`,
		"empty object":     `{}`,
		"unrelated json":   `{"format":"spdx","name":"x"}`,
		"cdx wrong format": `{"bomFormat":"SPDX","specVersion":"1.6"}`,
		"cdx no spec":      `{"bomFormat":"CycloneDX"}`,
		"spdx bad version": `{"spdxVersion":"2.3","SPDXID":"SPDXRef-DOCUMENT"}`,
		"trailing garbage": `{"bomFormat":"CycloneDX","specVersion":"1.6"} trailing`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := InspectSBOM([]byte(body))
			if !errors.Is(err, ErrNotSBOM) {
				t.Fatalf("InspectSBOM(%q) err = %v, want ErrNotSBOM", body, err)
			}
		})
	}
}

func TestInspect_NoVersionIsNotAnError(t *testing.T) {
	// A valid SBOM without a root version still inspects cleanly; whether a
	// missing version is fatal is decided by Do, which may have one from the
	// caller.
	tests := map[string]string{
		"cdx no metadata":  `{"bomFormat":"CycloneDX","specVersion":"1.6"}`,
		"cdx no component": `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{}}`,
		"cdx blank":        `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"name":"x","version":"  "}}}`,
		"spdx no describe": `{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"SPDXRef-a","versionInfo":"1.0"}]}`,
		"spdx dangling":    `{"spdxVersion":"SPDX-2.3","documentDescribes":["SPDXRef-missing"],"packages":[]}`,
	}
	for name, body := range tests {
		t.Run(name, func(t *testing.T) {
			info, err := InspectSBOM([]byte(body))
			if err != nil {
				t.Fatalf("Inspect: %v", err)
			}
			if info.Version != "" {
				t.Errorf("Version = %q, want empty", info.Version)
			}
		})
	}
}

func TestInspect_SPDXNeverGuessesFromUndescribedPackages(t *testing.T) {
	// The first package in the list is a dependency, not the subject of the
	// document; taking its version would file the SBOM under the wrong release.
	body := `{
	  "spdxVersion": "SPDX-2.3",
	  "packages": [
	    {"SPDXID": "SPDXRef-dep", "versionInfo": "9.9.9"},
	    {"SPDXID": "SPDXRef-app", "versionInfo": "2.0.0"}
	  ],
	  "relationships": [
	    {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-dep"},
	    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"}
	  ]
	}`
	info, err := InspectSBOM([]byte(body))
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if info.Version != "2.0.0" {
		t.Errorf("Version = %q, want 2.0.0 (the described package)", info.Version)
	}
}

func TestInspect_ErrorDoesNotEchoContent(t *testing.T) {
	// The file may be anything the user pointed at (a .env, a key). Keep its
	// bytes out of error messages that end up in CI logs.
	const secret = "AKIA-not-an-sbom-SECRET"
	_, err := InspectSBOM([]byte(`{"token":"` + secret + `"}`))
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error leaks file content: %v", err)
	}
}
