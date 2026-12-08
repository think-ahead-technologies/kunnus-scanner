// ABOUTME: Drift guard: the scan root mode/os hands to scalibr is the confined safeio.RootFS for every target OS.
// ABOUTME: A plain os.DirFS here would let scalibr's extractors follow absolute links onto the scanning host.
package os

import (
	"context"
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
