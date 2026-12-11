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

// Bazel- and monorepo-style trees often vendor a library as a directory of
// symlinks into a shared source tree. Its sources are never read through the
// links (see above), but they still show the directory holds C/C++ code: the
// library is reported, without per-file digests.
func TestSurvey_LibraryOfSymlinkedSourcesIsReported(t *testing.T) {
	root := t.TempDir()
	shared := filepath.Join(root, "src", "zlib")
	lib := filepath.Join(root, "third_party", "zlib")
	for _, d := range []string{shared, lib} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"zlib.c", "zlib.h"} {
		if err := os.WriteFile(filepath.Join(shared, name), []byte("/* zlib */\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", "..", "src", "zlib", name), filepath.Join(lib, name)); err != nil {
			t.Fatal(err)
		}
	}

	hits, digests := Survey(os.DirFS(root), filepath.Base(root))
	if len(hits) != 1 || hits[0].RelPath != "third_party/zlib" {
		t.Fatalf("hits = %+v, want the symlinked third_party/zlib library", hits)
	}
	if n := len(digests[hits[0].PURL]); n != 0 {
		t.Errorf("hashed %d files through symlinks, want none", n)
	}
}

// A FIFO or device named like a source file is not source code: a directory
// holding nothing else is not a C/C++ library.
func TestSurvey_SpecialFilesAloneAreNotALibrary(t *testing.T) {
	root := t.TempDir()
	lib := filepath.Join(root, "third_party", "notalib")
	if err := os.MkdirAll(lib, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(lib, "pipe.c"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}

	if hits, _ := Survey(os.DirFS(root), filepath.Base(root)); len(hits) != 0 {
		t.Errorf("hits = %+v, want none for a directory holding only a FIFO", hits)
	}
}
