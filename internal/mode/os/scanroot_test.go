// ABOUTME: Drift guard: the scan root mode/os hands to scalibr is the confined safeio.RootFS for every target OS.
// ABOUTME: A plain os.DirFS here would let scalibr's extractors follow absolute links onto the scanning host.
package os

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/mode"
	"github.com/think-ahead/kunnus-scanner/internal/safeio"
)

func TestPlan_ScanRootIsConfined(t *testing.T) {
	for _, target := range []string{"linux", "windows", "mac"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			mkdir(t, filepath.Join(root, "var", "lib", "dpkg"))
			writeFile(t, filepath.Join(root, "var", "lib", "dpkg", "status"), "")

			plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: target})
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			roots := plan.Config.ScanRoots
			if len(roots) != 1 {
				t.Fatalf("want exactly one scan root, got %d", len(roots))
			}
			if _, ok := roots[0].FS.(*safeio.RootFS); !ok {
				t.Errorf("ScanRoots[0].FS is %T; want *safeio.RootFS so links resolve inside the scan root", roots[0].FS)
			}
		})
	}
}

func TestPlan_SymlinkedRootIsCanonicalised(t *testing.T) {
	target := t.TempDir()
	mkdir(t, filepath.Join(target, "var", "lib", "dpkg"))
	writeFile(t, filepath.Join(target, "var", "lib", "dpkg", "status"), "")
	link := filepath.Join(t.TempDir(), "rootlink")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	plan, err := New().Plan(context.Background(), link, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	want, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	root := plan.Config.ScanRoots[0]
	if root.Path != want {
		t.Errorf("ScanRoot.Path = %q; want the canonical root %q", root.Path, want)
	}
	if rfs, ok := root.FS.(*safeio.RootFS); !ok || rfs.Dir() != root.Path {
		t.Errorf("ScanRoot.FS (%T) and ScanRoot.Path %q must name the same directory", root.FS, root.Path)
	}
	if plan.Component.Name != "rootlink" {
		t.Errorf("Component.Name = %q; the root component keeps the name the user gave", plan.Component.Name)
	}
}

func TestPlan_CloseReleasesTheScanRoot(t *testing.T) {
	const status = "Package: base-files\nStatus: install ok installed\n"
	root := t.TempDir()
	mkdir(t, filepath.Join(root, "var", "lib", "dpkg"))
	writeFile(t, filepath.Join(root, "var", "lib", "dpkg", "status"), status)

	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Close == nil {
		t.Fatal("Plan.Close is nil; the runner must be able to release the scan root's directory handle")
	}
	scanFS := plan.Config.ScanRoots[0].FS
	if got, err := fs.ReadFile(scanFS, "var/lib/dpkg/status"); err != nil || string(got) != status {
		t.Fatalf("read before Close = %q, %v; want the dpkg status written above", got, err)
	}
	if err := plan.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := fs.ReadFile(scanFS, "var/lib/dpkg/status"); err == nil {
		t.Error("read after Close succeeded; Close must release the root handle")
	}
}
