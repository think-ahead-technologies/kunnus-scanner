// ABOUTME: Drift guard: the scan root mode/repo hands to scalibr is the confined safeio.RootFS.
// ABOUTME: A plain os.DirFS here would let scalibr's extractors follow absolute links out of the scanned tree.
package repo

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/mode"
	"github.com/think-ahead/kunnus-scanner/internal/safeio"
)

func TestPlan_ScanRootIsConfined(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/x\n\ngo 1.21\n")

	plan, err := New().Plan(context.Background(), root, mode.Overrides{})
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
}

func TestPlan_SymlinkedRootIsCanonicalised(t *testing.T) {
	target := t.TempDir()
	writeFile(t, filepath.Join(target, "go.mod"), "module example.com/x\n\ngo 1.21\n")
	link := filepath.Join(t.TempDir(), "rootlink")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}

	plan, err := New().Plan(context.Background(), link, mode.Overrides{})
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
	for _, d := range plan.Config.DirsToSkip {
		if !strings.HasPrefix(d, want+string(filepath.Separator)) {
			t.Errorf("DirsToSkip entry %q is not under the canonical root %q; scalibr would not match it", d, want)
		}
	}
}

func TestPlan_CloseReleasesTheScanRoot(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/x\n\ngo 1.21\n")

	plan, err := New().Plan(context.Background(), root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Close == nil {
		t.Fatal("Plan.Close is nil; the runner must be able to release the scan root's directory handle")
	}
	scanFS := plan.Config.ScanRoots[0].FS
	if _, err := fs.ReadFile(scanFS, "go.mod"); err != nil {
		t.Fatalf("read before Close: %v", err)
	}
	if err := plan.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := fs.ReadFile(scanFS, "go.mod"); err == nil {
		t.Error("read after Close succeeded; Close must release the root handle")
	}
}
