// ABOUTME: Binary e2e: `sbom os` over a mounted rootfs whose etc/os-release is an absolute symlink.
// ABOUTME: Unix-only; a decoy at the host end of the link proves the distro comes from the scanned root, not the host.

//go:build unix

package main_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestCLI_SBOM_OS_AbsoluteOSReleaseLinkStaysInRoot: a firmware root whose
// etc/os-release links to an absolute path must be described by its own
// distro. Resolving that link on the scanning host stamped every OS package
// with the host's distribution, in both purl and cpe, with exit code 0.
func TestCLI_SBOM_OS_AbsoluteOSReleaseLinkStaysInRoot(t *testing.T) {
	alpine := filepath.Join(moduleRoot(t), "testdata", "osfamilies", "alpine")
	hostTarget := filepath.Join(t.TempDir(), "os-release")
	writeFile(t, hostTarget, "ID=decoy\nVERSION_ID=99\n")

	root := t.TempDir()
	copyTree(t, alpine, root)
	genuine, err := os.ReadFile(filepath.Join(root, "etc", "os-release"))
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(root, hostTarget), string(genuine))
	if err := os.Remove(filepath.Join(root, "etc", "os-release")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostTarget, filepath.Join(root, "etc", "os-release")); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(t.TempDir(), "sbom.json")
	_, stderr, err := runKunnus(t, "sbom", "os", "--target-os", "linux", "--output", outPath, root)
	if err != nil {
		t.Fatalf("sbom os: %v\nstderr:\n%s", err, stderr)
	}

	var doc struct {
		Components []struct {
			PURL string `json:"purl"`
			CPE  string `json:"cpe"`
		} `json:"components"`
	}
	if err := json.Unmarshal([]byte(readSBOM(t, outPath)), &doc); err != nil {
		t.Fatalf("sbom is not valid JSON: %v", err)
	}
	purls, cpes := map[string]bool{}, map[string]bool{}
	for _, c := range doc.Components {
		purls[c.PURL] = true
		cpes[c.CPE] = true
		if strings.Contains(c.PURL, "decoy") || strings.Contains(c.CPE, "decoy") {
			t.Errorf("component %q / %q carries the host-side decoy distro", c.PURL, c.CPE)
		}
	}
	const wantPURL = "pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64&distro=3.18.4&origin=musl"
	const wantCPE = "cpe:2.3:o:alpine:musl:1.2.4-r2:*:*:*:*:*:*:*"
	if !purls[wantPURL] {
		t.Errorf("missing purl %q; got %v", wantPURL, purls)
	}
	if !cpes[wantCPE] {
		t.Errorf("missing cpe %q; got %v", wantCPE, cpes)
	}
}
