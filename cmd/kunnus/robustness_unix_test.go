// ABOUTME: Binary e2e for special files in the scan root: a lockfile symlinked to /dev/zero and a FIFO lockfile.
// ABOUTME: Unix-only because it builds real symlinks and FIFOs (CRA A1-03).

//go:build unix

package main_test

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestCLI_SBOM_Repo_SpecialFilesDoNotHangOrExhaustMemory: a symlink to
// /dev/zero can be committed to git, and a FIFO can sit in an unpacked
// firmware tree. Before, the first exhausted memory in the planning-time
// lockfile parser and the second blocked the scan forever. runKunnus's own
// 60 s deadline turns a regression into a test failure rather than a hang.
func TestCLI_SBOM_Repo_SpecialFilesDoNotHangOrExhaustMemory(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), goModWithTestify)
	if err := os.Symlink("/dev/zero", filepath.Join(root, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "Cargo.lock"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}
	outPath := filepath.Join(t.TempDir(), "sbom.json")

	_, stderr, err := runKunnus(t, "sbom", "repo", "--output", outPath, root)
	if err != nil {
		t.Fatalf("sbom repo: %v\nstderr:\n%s", err, stderr)
	}
	if !strings.Contains(readSBOM(t, outPath), "testify") {
		t.Error("SBOM missing the go.mod components")
	}
	if !strings.Contains(stderr, "non-regular") {
		t.Errorf("skipping the special files should be logged:\n%s", stderr)
	}
}
