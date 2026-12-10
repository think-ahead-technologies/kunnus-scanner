// ABOUTME: Validates sbom.Encode output against the official CycloneDX 1.6 JSON schema.
// ABOUTME: Strict consumers (Dependency-Track) reject schema-invalid SBOMs outright, so this guards every stage's output shape.
package sbom

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/think-ahead/kunnus-scanner/internal/bom"
	"github.com/think-ahead/kunnus-scanner/internal/scan"
)

const cdxSchemaBase = "http://cyclonedx.org/schema/"

// cdx16Schema compiles the vendored CycloneDX 1.6 schema, resolving its
// references offline: the bom and JSF schemas from testdata, the SPDX schema
// from the copy embedded in the encoder (cdxids.go), so the list that picks
// license.id and the list that validates it are one file.
func cdx16Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		raw := cdxSPDXSchema
		if name != "spdx.schema.json" {
			var err error
			if raw, err = os.ReadFile(filepath.Join("testdata", "cyclonedx-schema", name)); err != nil {
				t.Fatalf("read schema %s: %v", name, err)
			}
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("parse schema %s: %v", name, err)
		}
		if err := c.AddResource(cdxSchemaBase+name, doc); err != nil {
			t.Fatalf("add schema %s: %v", name, err)
		}
	}
	sch, err := c.Compile(cdxSchemaBase + "bom-1.6.schema.json")
	if err != nil {
		t.Fatalf("compile CycloneDX 1.6 schema: %v", err)
	}
	return sch
}

// assertSchemaValid encodes result, validates the JSON against CycloneDX 1.6,
// and returns the decoded document for further assertions.
func assertSchemaValid(t *testing.T, result *scan.Result) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	if err := Encode(&buf, result, bom.ComponentInfo{Name: "fixture", Version: "1.0.0", Type: "application"},
		bom.Series{}, bom.LifecyclePreBuild, bom.Author{}, nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	doc, err := jsonschema.UnmarshalJSON(&buf)
	if err != nil {
		t.Fatalf("output is not JSON: %v", err)
	}
	if err := cdx16Schema(t).Validate(doc); err != nil {
		t.Errorf("SBOM violates the CycloneDX 1.6 schema:\n%v", err)
	}
	obj, _ := doc.(map[string]any)
	// The schema types specVersion as any string, so a document declaring a
	// newer version would still validate: pin the version Encode promises.
	if got := obj["specVersion"]; got != "1.6" {
		t.Errorf("specVersion = %v, want 1.6", got)
	}
	return obj
}

// componentLicenses returns the licenses array of the component named name.
func componentLicenses(t *testing.T, doc map[string]any, name string) []any {
	t.Helper()
	comps, _ := doc["components"].([]any)
	for _, c := range comps {
		if m, _ := c.(map[string]any); m["name"] == name {
			lics, _ := m["licenses"].([]any)
			return lics
		}
	}
	t.Fatalf("component %q not in SBOM", name)
	return nil
}

func TestEncode_SchemaValid_Minimal(t *testing.T) {
	assertSchemaValid(t, sampleResult())
}

// Issue #157: one Debian package whose copyright file yields single licences,
// a LicenseRef, and a compound expression. Mixing license objects with an
// expression in one licenses array is a schema violation.
func TestEncode_SchemaValid_MixedLicenses(t *testing.T) {
	pkgs := []*extractor.Package{
		{
			Name:     "libpng16-16t64",
			Version:  "1.6.43-5ubuntu0.7",
			PURLType: "cargo",
			Licenses: []string{
				"Libpng", "MIT", "GPL-2 or BSD-like with advertising clause",
				"libpng OR Apache-2.0 OR BSD-3-clause", "Apache-2.0",
			},
		},
		{Name: "only-ids", Version: "1.0.0", PURLType: "cargo", Licenses: []string{"MIT", "Weird Vendor EULA!"}},
		{Name: "only-expr", Version: "1.0.0", PURLType: "cargo", Licenses: []string{"MIT OR Apache-2.0"}},
		{Name: "unlisted-ids", Version: "1.0.0", PURLType: "cargo", Licenses: []string{"MIT", "(Unicode-3.0)"}},
		{Name: "licenseref", Version: "1.0.0", PURLType: "cargo", Licenses: []string{"(LicenseRef-Vendor)"}},
		{Name: "plus", Version: "1.0.0", PURLType: "cargo", Licenses: []string{"MIT+"}},
		{Name: "documentref", Version: "1.0.0", PURLType: "cargo", Licenses: []string{"DocumentRef-x:LicenseRef-y"}},
	}
	doc := assertSchemaValid(t, &scan.Result{Inventory: inventory.Inventory{Packages: pkgs}})

	// The schema also accepts a component with no licenses at all, so check
	// the merged expression survived the whole Encode pipeline.
	lics := componentLicenses(t, doc, "libpng16-16t64")
	want := "Libpng AND MIT AND LicenseRef-kunnus-GPL-2-or-BSD-like-with-advertising-clause" +
		" AND (Libpng OR Apache-2.0 OR BSD-3-Clause) AND Apache-2.0"
	if len(lics) != 1 {
		t.Fatalf("libpng licenses = %v, want one merged expression", lics)
	}
	if got := lics[0].(map[string]any)["expression"]; got != want {
		t.Errorf("libpng expression = %v, want %q", got, want)
	}
}
