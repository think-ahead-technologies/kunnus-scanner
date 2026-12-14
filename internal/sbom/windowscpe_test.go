// ABOUTME: Tests for the Windows OS CPE: scalibr's Windows product token + build → the NVD dictionary form.
// ABOUTME: Covers the token rules (plain, release suffix, R2, unknown) and the full Encode path.
package sbom

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	winmeta "github.com/google/osv-scalibr/extractor/standalone/windows/common/metadata"
	"github.com/google/osv-scalibr/inventory"

	"github.com/think-ahead/kunnus-scanner/internal/bom"
)

// TestWindowsOSCPE pins the mapping from scalibr's Windows product token
// (winproducts: "windows_server_2022", "windows_10:22H2", ...) to the product
// names NVD files Windows CVEs under. The expected strings are the forms NVD
// uses in its cpeMatch criteria (verified against CVE-2024-21338:
// windows_server_2022, windows_server_2022_23h2, windows_10_22h2,
// windows_11_23h2, each with a build-number version range), so the full build
// is the version that range is compared against.
func TestWindowsOSCPE(t *testing.T) {
	tests := []struct {
		name, product, version, want string
	}{
		{
			name:    "server release: product as-is, full build as version",
			product: "windows_server_2022",
			version: "10.0.20348.2322",
			want:    "cpe:2.3:o:microsoft:windows_server_2022:10.0.20348.2322:*:*:*:*:*:*:*",
		},
		{
			name:    "server feature release: suffix joins the product (NVD windows_server_2022_23h2)",
			product: "windows_server_2022:23H2",
			version: "10.0.25398.709",
			want:    "cpe:2.3:o:microsoft:windows_server_2022_23h2:10.0.25398.709:*:*:*:*:*:*:*",
		},
		{
			name:    "client feature release: windows_10_22h2",
			product: "windows_10:22H2",
			version: "10.0.19045.4046",
			want:    "cpe:2.3:o:microsoft:windows_10_22h2:10.0.19045.4046:*:*:*:*:*:*:*",
		},
		{
			name:    "client numeric release: windows_10_1809",
			product: "windows_10:1809",
			version: "10.0.17763.5458",
			want:    "cpe:2.3:o:microsoft:windows_10_1809:10.0.17763.5458:*:*:*:*:*:*:*",
		},
		{
			name:    "windows 11: windows_11_23h2",
			product: "windows_11:23H2",
			version: "10.0.22631.3155",
			want:    "cpe:2.3:o:microsoft:windows_11_23h2:10.0.22631.3155:*:*:*:*:*:*:*",
		},
		{
			// NVD files the R2 server releases as version "r2" of the base
			// product (cpe:2.3:o:microsoft:windows_server_2012:r2:...), not as
			// a product of their own.
			name:    "R2 is the version slot of the base product",
			product: "windows_server_2012:r2",
			version: "6.3.9600.21620",
			want:    "cpe:2.3:o:microsoft:windows_server_2012:r2:*:*:*:*:*:*:*",
		},
		{
			// winproducts returns "unknownWindows" for a build it has no row
			// for. No product, no CPE — guessing one would be a false match.
			name:    "unknown build yields no CPE",
			product: "unknownWindows",
			version: "10.0.99999.1",
			want:    "",
		},
		{
			// A wildcard version would match every CVE ever filed for the
			// product (the kernelCPE rule).
			name:    "no version yields no CPE",
			product: "windows_server_2022",
			version: "",
			want:    "",
		},
		{
			name:    "no product yields no CPE",
			product: "",
			version: "10.0.20348.2322",
			want:    "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := windowsOSCPE(tc.product, tc.version); got != tc.want {
				t.Errorf("windowsOSCPE(%q, %q) = %q, want %q", tc.product, tc.version, got, tc.want)
			}
		})
	}
}

// windowsOSPackage builds the package scalibr's windows/regosversion (and
// windows/dismpatch) emit for the running Windows host.
func windowsOSPackage(product, version string) *extractor.Package {
	return &extractor.Package{
		Name:     product,
		Version:  version,
		PURLType: "windows",
		Plugins:  []string{"windows/regosversion"},
		Metadata: &winmeta.OSVersion{Product: product, FullVersion: version},
	}
}

// TestEncode_WindowsOSComponentCPE drives the whole encoder over the package
// shapes the Windows registry extractors produce, so the purl join between the
// CDX component and its inventory package (scalibr's pkg:generic/microsoft/...
// with a buildnumber qualifier) is exercised for real.
func TestEncode_WindowsOSComponentCPE(t *testing.T) {
	inv := inventory.Inventory{Packages: []*extractor.Package{
		windowsOSPackage("windows_server_2022", "10.0.20348.2322"),
		windowsOSPackage("windows_server_2022:23H2", "10.0.25398.709"),
		windowsOSPackage("unknownWindows", "10.0.99999.1"),
	}}

	var buf bytes.Buffer
	if err := Encode(&buf, Options{
		Inventory: inv,
		Component: bom.ComponentInfo{Name: "Windows", Type: bom.ComponentTypeOS},
	}); err != nil {
		t.Fatalf("Encode: %v", err)
	}
	var doc struct {
		Components []struct {
			Name string `json:"name"`
			CPE  string `json:"cpe"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	got := make(map[string]string, len(doc.Components))
	for _, c := range doc.Components {
		got[c.Name] = c.CPE
	}

	want := map[string]string{
		"windows_server_2022":      "cpe:2.3:o:microsoft:windows_server_2022:10.0.20348.2322:*:*:*:*:*:*:*",
		"windows_server_2022:23H2": "cpe:2.3:o:microsoft:windows_server_2022_23h2:10.0.25398.709:*:*:*:*:*:*:*",
		// Recognised as the OS but unmappable: no CPE at all — in particular
		// not the PURL heuristic's a:unknownwindows:unknownwindows.
		"unknownWindows": "",
	}
	for name, w := range want {
		g, ok := got[name]
		if !ok {
			t.Errorf("component %q missing from SBOM; got %v", name, got)
			continue
		}
		if g != w {
			t.Errorf("component %q cpe = %q, want %q", name, g, w)
		}
	}
}
