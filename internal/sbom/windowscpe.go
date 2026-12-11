// ABOUTME: CPE for the Windows OS package: scalibr's Windows product token + build → NVD's microsoft product names.
// ABOUTME: A fixed translation of source data, not a dictionary lookup; unknown releases get no CPE.
package sbom

import (
	"strings"

	"github.com/google/osv-scalibr/extractor"
	winmeta "github.com/google/osv-scalibr/extractor/standalone/windows/common/metadata"
)

// windowsUnknownProduct is the token scalibr's winproducts returns for a
// Windows build it has no row for.
const windowsUnknownProduct = "unknownWindows"

// windowsOSVersion returns the OS-version metadata of the first package behind
// a component that came from scalibr's Windows OS extractors
// (windows/regosversion, windows/dismpatch). Those are the only producers of
// winmeta.OSVersion, so the metadata type identifies the OS package without
// keying on extractor names.
func windowsOSVersion(pkgs []*extractor.Package) (*winmeta.OSVersion, bool) {
	for _, p := range pkgs {
		if md, ok := p.Metadata.(*winmeta.OSVersion); ok && md != nil {
			return md, true
		}
	}
	return nil, false
}

// windowsOSCPE returns the NVD dictionary CPE for a Windows release, or ""
// when none can be stated.
//
// scalibr names the release with a product token from its winproducts table —
// "windows_server_2022", or, for a release NVD splits per feature update,
// "<base>:<release>" ("windows_server_2022:23H2", "windows_10:22H2"). NVD files
// Windows CVEs under exactly those products with the feature release joined
// by an underscore (windows_server_2022_23h2, windows_10_22h2,
// windows_11_23h2), and bounds them by build number
// (versionEndExcluding 10.0.20348.2322), so the full build is the version.
// The R2 server releases are the exception: NVD has no windows_server_2012_r2
// product, it files them as version "r2" of the base product, where the build
// has no slot.
//
// An unknown or empty product, or an empty build, yields "": a guessed
// product is a false match, and a wildcard version would match every CVE
// ever filed against the product (the kernelCPE rule).
func windowsOSCPE(product, version string) string {
	if product == "" || product == windowsUnknownProduct || version == "" {
		return ""
	}
	base, release, hasRelease := strings.Cut(product, ":")
	switch {
	case !hasRelease:
	case strings.EqualFold(release, "r2"):
		version = "r2"
	default:
		base += "_" + release
	}
	out := formatCPE23("o", "microsoft", base, version)
	if !isValidCPE23(out) {
		return ""
	}
	return out
}
