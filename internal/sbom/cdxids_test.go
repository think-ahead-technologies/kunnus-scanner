// ABOUTME: Tests the embedded CycloneDX 1.6 SPDX id list that decides license.id vs expression.
// ABOUTME: Pins a listed id, a deprecated-but-listed id, and values the list deliberately lacks.
package sbom

import "testing"

func TestCDXLicenseIDs(t *testing.T) {
	ids := cdxLicenseIDs()
	for _, id := range []string{"MIT", "Apache-2.0", "GPL-2.0+", "Libpng"} {
		if !ids[id] {
			t.Errorf("%q missing from the CycloneDX 1.6 id list", id)
		}
	}
	for _, id := range []string{"Unicode-3.0", "MIT+", "LicenseRef-Vendor", "mit"} {
		if ids[id] {
			t.Errorf("%q unexpectedly in the CycloneDX 1.6 id list", id)
		}
	}
}
