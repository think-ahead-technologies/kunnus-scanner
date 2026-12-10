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
// references to the SPDX and JSF schemas from testdata (never the network).
func cdx16Schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		raw, err := os.ReadFile(filepath.Join("testdata", "cyclonedx-schema", name))
		if err != nil {
			t.Fatalf("read schema %s: %v", name, err)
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

// assertSchemaValid encodes result and validates the JSON against CycloneDX 1.6.
func assertSchemaValid(t *testing.T, result *scan.Result) {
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
	}
	assertSchemaValid(t, &scan.Result{Inventory: inventory.Inventory{Packages: pkgs}})
}
