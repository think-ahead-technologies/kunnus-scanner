// ABOUTME: Binary e2e for untrusted-input robustness: crafted YAML, per-file size limit, scan timeout, flag validation.
// ABOUTME: Asserts exit codes and that the SBOM is (or is not) written, through the real CLI.
package main_test

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const goModWithTestify = "module example.com/x\n\ngo 1.21\n\nrequire github.com/stretchr/testify v1.8.0\n"

// exitCode returns the process exit code carried by err (0 for nil).
func exitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("kunnus did not run: %v", err)
	}
	return ee.ExitCode()
}

// readSBOM asserts outPath holds a CycloneDX document and returns it as text.
func readSBOM(t *testing.T, outPath string) string {
	t.Helper()
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("SBOM not written: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil || doc["bomFormat"] != "CycloneDX" {
		t.Fatalf("output is not a CycloneDX SBOM (%v):\n%s", err, data)
	}
	return string(data)
}

// TestCLI_SBOM_Repo_CraftedYAMLDoesNotCrash: a pnpm-lock.yaml with the
// yaml.v3 merge-key crasher used to abort every repo scan with a Go panic
// (exit 2, no SBOM). It hits both kunnus's planning-time parser and scalibr's
// own pnpm extractor; now the first logs and moves on and the second is a
// recorded plugin failure: exit 1, SBOM written, other components intact.
func TestCLI_SBOM_Repo_CraftedYAMLDoesNotCrash(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "pnpm-lock.yaml"), "<< :\n <<:\n? </(:on:!  << : 4B\n/< : 4B\n")
	writeFile(t, filepath.Join(root, "go.mod"), goModWithTestify)
	outPath := filepath.Join(t.TempDir(), "sbom.json")

	_, stderr, err := runKunnus(t, "sbom", "repo", "--output", outPath, root)
	if code := exitCode(t, err); code != 1 {
		t.Fatalf("exit code = %d, want 1 (partial scan)\nstderr:\n%s", code, stderr)
	}
	if strings.Contains(stderr, "goroutine ") {
		t.Errorf("stderr carries a Go panic trace:\n%s", stderr)
	}
	if !strings.Contains(stderr, "javascript/pnpmlock") {
		t.Errorf("stderr does not name the failed plugin:\n%s", stderr)
	}
	if !strings.Contains(readSBOM(t, outPath), "testify") {
		t.Error("SBOM lost the go.mod components beside the crafted lockfile")
	}
}

func TestCLI_SBOM_Repo_MaxFileSize(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), goModWithTestify)
	outPath := filepath.Join(t.TempDir(), "sbom.json")

	_, stderr, err := runKunnus(t, "sbom", "repo", "--max-file-size", "16", "--output", outPath, root)
	if code := exitCode(t, err); code != 1 {
		t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "size limit") || !strings.Contains(stderr, "go.mod") {
		t.Errorf("stderr does not explain the skipped file:\n%s", stderr)
	}
	if strings.Contains(readSBOM(t, outPath), "testify") {
		t.Error("an over-limit go.mod was extracted anyway")
	}

	// 0 disables the limit.
	_, stderr, err = runKunnus(t, "sbom", "repo", "--max-file-size", "0", "--output", outPath, root)
	if err != nil {
		t.Fatalf("--max-file-size 0: %v\n%s", err, stderr)
	}
	if !strings.Contains(readSBOM(t, outPath), "testify") {
		t.Error("--max-file-size 0 must read the file")
	}
}

// TestCLI_SBOM_Repo_TruncatedManifestFailsThePlugin is the CRA A1-08
// regression: a platformio.ini whose 1.1 MiB comment line ends the line scan
// used to drop the lib_deps entry below it (hidden/Evil) with only a WARN and
// exit 0. A truncated manifest is now a plugin failure like an over-limit
// file: exit 1, the warning names the file, and the SBOM is still written
// with the entries read before the cut.
func TestCLI_SBOM_Repo_TruncatedManifestFailsThePlugin(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "platformio.ini"),
		"[env:a]\nlib_deps = bblanchon/ArduinoJson@6.21.5\n"+
			"; "+strings.Repeat("x", 1100<<10)+"\n"+
			"[env:b]\nlib_deps = hidden/Evil@1.0.0\n")
	outPath := filepath.Join(t.TempDir(), "sbom.json")

	_, stderr, err := runKunnus(t, "sbom", "repo", "--output", outPath, root)
	if code := exitCode(t, err); code != 1 {
		t.Fatalf("exit code = %d, want 1 (a truncated manifest is a plugin failure)\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "platformio.ini") || !strings.Contains(stderr, "kunnus/platformio") {
		t.Errorf("stderr does not name the truncated file and its plugin:\n%s", stderr)
	}
	sbom := readSBOM(t, outPath)
	if !strings.Contains(sbom, "ArduinoJson") {
		t.Error("SBOM lost the lib_deps entry read before the cut")
	}
	if strings.Contains(sbom, "Evil") {
		t.Error("an entry past the cut reached the SBOM; the scan did not stop where the warning says")
	}
}

func TestCLI_SBOM_Repo_InvalidMaxFileSizeFailsBeforeScan(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), goModWithTestify)
	outPath := filepath.Join(t.TempDir(), "sbom.json")
	_, stderr, err := runKunnus(t, "sbom", "repo", "--max-file-size", "lots", "--output", outPath, root)
	if err == nil || !strings.Contains(stderr, "--max-file-size") {
		t.Fatalf("want a --max-file-size error, got %v\n%s", err, stderr)
	}
	if _, statErr := os.Stat(outPath); statErr == nil {
		t.Error("an SBOM was written despite an invalid flag")
	}
}

func TestCLI_SBOM_Repo_Timeout(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), goModWithTestify)
	outPath := filepath.Join(t.TempDir(), "sbom.json")

	_, stderr, err := runKunnus(t, "sbom", "repo", "--timeout", "1ns", "--output", outPath, root)
	if code := exitCode(t, err); code != 1 {
		t.Fatalf("exit code = %d, want 1\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "timed out") {
		t.Errorf("stderr does not report the timeout:\n%s", stderr)
	}
	if _, statErr := os.Stat(outPath); statErr == nil {
		t.Error("a timed-out scan must not write an SBOM")
	}
}
