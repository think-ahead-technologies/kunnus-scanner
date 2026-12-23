// ABOUTME: Tests for the BOM-level metadata stage: root-component enrichment.
// ABOUTME: Covers the version field, which is never invented when unknown.
package sbom

import (
	"testing"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
)

func TestEnrichRootComponent_VersionKeptWhenGiven(t *testing.T) {
	// An operator-supplied version (--component-version, or a mode-native
	// identity like a container tag) is the author's own statement: untouched.
	c := &cyclonedx.Component{Name: "my-product", Version: "1.2.3"}
	enrichRootComponent(c)
	if c.Version != "1.2.3" {
		t.Errorf("root version = %q, want 1.2.3", c.Version)
	}
}

func TestEnrichRootComponent_VersionNotInventedWhenUnknown(t *testing.T) {
	// The scanner does not know what version of the product it is looking at.
	// Filling the field with anything (the scanner's own version, a timestamp)
	// would state something false in the slot consumers read as the product
	// version; the honest answer is no version plus an unknown marker.
	c := &cyclonedx.Component{Name: "my-product"}
	enrichRootComponent(c)
	if c.Version != "" {
		t.Errorf("root version = %q, want empty", c.Version)
	}
	if v, ok := propValue(*c, "kunnus:version-backfilled"); ok {
		t.Errorf("root carries kunnus:version-backfilled=%q, want no backfill marker", v)
	}
}

func TestEnrichRootComponent_SupplierFallback(t *testing.T) {
	// Unlike the version, the supplier has a truthful default: kunnus authored
	// the document.
	c := &cyclonedx.Component{Name: "my-product"}
	enrichRootComponent(c)
	if c.Supplier == nil || c.Supplier.Name != creatorName {
		t.Errorf("root supplier = %+v, want %s", c.Supplier, creatorName)
	}
}
