// ABOUTME: Drift guard: the scan root mode/repo hands to scalibr is the confined safeio.RootFS.
// ABOUTME: A plain os.DirFS here would let scalibr's extractors follow absolute links out of the scanned tree.
package repo

import (
	"context"
	"path/filepath"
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
