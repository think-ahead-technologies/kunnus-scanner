// ABOUTME: Vendored-library hashing must only read regular files inside the scan root.
// ABOUTME: Unix-only because it builds real symlinks and FIFOs.

//go:build unix

package vendored

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestSurvey_HashesOnlyRegularFilesInsideRoot(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "third_party", "zlib")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "zlib.c"), []byte("int main(void){return 0;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Endless device, a host file outside the root, and a FIFO — all named
	// like C sources.
	if err := os.Symlink("/dev/zero", filepath.Join(lib, "zero.h")); err != nil {
		t.Fatal(err)
	}
	host := filepath.Join(t.TempDir(), "secret.h")
	if err := os.WriteFile(host, []byte("host file\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(host, filepath.Join(lib, "secret.h")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(lib, "pipe.c"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}

	type out struct {
		hits []Hit
		n    int
	}
	done := make(chan out, 1)
	go func() {
		hits, digests := Survey(os.DirFS(root), filepath.Base(root))
		n := 0
		for _, hs := range digests {
			n += len(hs)
		}
		done <- out{hits, n}
	}()
	select {
	case r := <-done:
		if len(r.hits) != 1 {
			t.Fatalf("hits = %+v, want the one zlib library", r.hits)
		}
		if r.n != 1 {
			t.Errorf("hashed %d files, want only the regular zlib.c", r.n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Survey blocked on a FIFO or device")
	}
}
