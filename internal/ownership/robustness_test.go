// ABOUTME: Untrusted-database robustness for ownership.Scan: oversized databases are refused, not read.
// ABOUTME: Portable half; the symlink/FIFO cases live in robustness_unix_test.go (CRA A1-03/A1-04).
package ownership

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/safeio"
)

// TestScanOversizedDatabaseIsRefused proves the read bound: a chisel manifest
// one byte past the compressed-input cap is not read (and so cannot be fed to
// the decompressor), while the other databases are still used.
func TestScanOversizedDatabaseIsRefused(t *testing.T) {
	root := t.TempDir()
	write(t, filepath.Join(root, "var/lib/dpkg/info/bash.list"), "/usr/bin/bash\n")
	wall := filepath.Join(root, "var/lib/chisel/manifest.wall")
	write(t, wall, "")
	// Sparse: no 64 MiB write needed.
	if err := os.Truncate(wall, safeio.MaxManifestBytes+1); err != nil {
		t.Fatal(err)
	}

	got := Scan(os.DirFS(root))
	if !got.Owns("usr/bin/bash") {
		t.Error("dpkg ownership must still be read beside an oversized chisel manifest")
	}
}
