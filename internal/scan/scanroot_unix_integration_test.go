// ABOUTME: Scan-seam proof that scalibr's own extractors resolve absolute links inside the scan root, not on the host.
// ABOUTME: Unix-only: builds an alpine rootfs whose etc/os-release is an absolute symlink with a decoy at the host end.

//go:build unix

package scan_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/mode"
	osmode "github.com/think-ahead/kunnus-scanner/internal/mode/os"
	"github.com/think-ahead/kunnus-scanner/internal/scan"
)

// TestOSScan_AbsoluteOSReleaseLinkResolvesInsideRoot: scalibr's apk extractor
// reads etc/os-release itself to stamp the purl namespace and distro
// qualifier. With the link resolved on the scanning host, every package was
// attributed to the host's distribution (exit 0, no warning). The decoy at the
// host end of the link makes the failure deterministic on any unix host.
func TestOSScan_AbsoluteOSReleaseLinkResolvesInsideRoot(t *testing.T) {
	root := decoyAlpineRoot(t, filepath.Join(moduleRoot(t), "testdata", "osfamilies", "alpine"))

	plan, err := osmode.New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	t.Cleanup(func() { _ = plan.Close() })
	res, err := scan.Run(context.Background(), plan.Config)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	got := inventoryPURLs(res)
	const want = "pkg:apk/alpine/musl@1.2.4-r2?arch=x86_64&distro=3.18.4&origin=musl"
	if !got[want] {
		t.Errorf("want %q (distro read from the scanned root); got:\n  %s", want, strings.Join(sortedKeys(got), "\n  "))
	}
	for p := range got {
		if strings.Contains(p, "decoy") {
			t.Errorf("purl %q carries the host-side decoy distro: the link escaped the scan root", p)
		}
	}
}

// decoyAlpineRoot copies the alpine fixture into a fresh root and replaces its
// etc/os-release with an absolute symlink. The link target exists on the host
// (ID=decoy) and, at the same path inside the root, holds the fixture's real
// os-release.
func decoyAlpineRoot(t *testing.T, fixture string) string {
	t.Helper()
	hostTarget := filepath.Join(t.TempDir(), "os-release")
	mustWriteFile(t, hostTarget, []byte("ID=decoy\nVERSION_ID=99\n"))

	root := t.TempDir()
	if err := os.CopyFS(root, os.DirFS(fixture)); err != nil {
		t.Fatalf("copy fixture: %v", err)
	}
	genuine, err := os.ReadFile(filepath.Join(root, "etc", "os-release"))
	if err != nil {
		t.Fatal(err)
	}
	mustWriteFile(t, filepath.Join(root, hostTarget), genuine)
	if err := os.Remove(filepath.Join(root, "etc", "os-release")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hostTarget, filepath.Join(root, "etc", "os-release")); err != nil {
		t.Fatal(err)
	}
	return root
}

func mustWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}
