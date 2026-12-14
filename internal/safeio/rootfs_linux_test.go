// ABOUTME: Linux-only RootFS tests for kernel magic links (/proc/<pid>/root, /proc/self/fd/N) as scan roots.
// ABOUTME: Their link text is not their target, so the root must be the directory the kernel opens.
package safeio

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// A magic link's text names a path in the reader's view, which need not be
// the directory the kernel opens: /proc/<pid>/root reads as "/" for another
// mount namespace. Here a deleted directory's fd link reads as
// "<dir> (deleted)", and a decoy directory of exactly that name exists, so
// evaluating the link text lands in the decoy while the kernel opens the real
// (deleted, empty) directory.
func TestOpenRoot_MagicLinkRootIsTheKernelsTarget(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "scanned")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(real)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := os.Remove(real); err != nil {
		t.Fatal(err)
	}
	decoy := real + " (deleted)"
	if err := os.Mkdir(decoy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoy, "decoy"), []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := fmt.Sprintf("/proc/self/fd/%d", d.Fd())
	if text, err := os.Readlink(link); err != nil || text != decoy {
		t.Skipf("fd link reads %q (%v); this kernel does not expose the deleted-directory text", text, err)
	}

	r, err := OpenRoot(link)
	if err != nil {
		t.Fatalf("OpenRoot(%s): %v", link, err)
	}
	t.Cleanup(func() { _ = r.Close() })

	if r.Dir() != link {
		t.Errorf("Dir() = %q; want the link as given, since its text names another directory", r.Dir())
	}
	// The kernel's target is deleted, so listing it fails with ENOENT; a
	// lookup of the decoy's one file shows which tree the root serves.
	if _, err := fs.Stat(r, "decoy"); err == nil {
		t.Error("decoy is visible through the root; the scan would cover the wrong tree")
	}
}
