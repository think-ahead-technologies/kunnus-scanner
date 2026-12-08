// ABOUTME: Survey must never open symlinks or special files: a lockfile linked to /dev/zero or a FIFO lockfile.
// ABOUTME: Unix-only because it creates real symlinks and FIFOs (CRA A1-03).

//go:build unix

package ecosystem

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func TestSurvey_SkipsSymlinksAndSpecialFiles(t *testing.T) {
	root := t.TempDir()
	// A symlink committed to git: reading it would stream /dev/zero into
	// io.ReadAll until memory runs out.
	if err := os.Symlink("/dev/zero", filepath.Join(root, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	// A FIFO: opening it blocks until a writer appears, i.e. forever.
	if err := syscall.Mkfifo(filepath.Join(root, "Cargo.lock"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}
	// A link out of the scan root to a real, readable host file.
	host := filepath.Join(t.TempDir(), "go.sum")
	writeAt(t, filepath.Dir(host), "go.sum", "github.com/x/y v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n")
	if err := os.Symlink(host, filepath.Join(root, "go.sum")); err != nil {
		t.Fatal(err)
	}

	type result struct{ ecos []string }
	done := make(chan result, 1)
	go func() {
		ecos, digests, _, _, _ := Survey(os.DirFS(root))
		if len(digests) != 0 {
			t.Errorf("digests mined from non-regular files: %v", digests)
		}
		done <- result{ecos}
	}()
	select {
	case r := <-done:
		// The names still flag their ecosystems; only reading is refused.
		for _, want := range []string{"npm", "cargo", "go"} {
			if !slices.Contains(r.ecos, want) {
				t.Errorf("ecosystems = %v, want %s still detected from the marker name", r.ecos, want)
			}
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Survey blocked on a FIFO or an endless symlink target")
	}
}
