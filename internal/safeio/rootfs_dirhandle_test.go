// ABOUTME: Tests for RootFS's post-open directory check, which closes the Lstat→open gap on directory opens.
// ABOUTME: A path swapped from a directory to a link onto a file must never hand back a readable file handle.
package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRequireDirRefusesAFileHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host-file")
	if err := os.WriteFile(path, []byte("host content"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	got, err := requireDir(f, "usr/lib")
	if !errors.Is(err, ErrNotRegular) {
		t.Fatalf("requireDir(file handle) error = %v; want ErrNotRegular", err)
	}
	if got != nil {
		t.Fatal("requireDir(file handle) returned a handle; a swapped path must never yield file content")
	}
	// A second Close reports os.ErrClosed on every OS; Stat on a closed handle
	// does not (Windows reports an invalid handle instead).
	if err := f.Close(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("file handle still open after refusal (Close err = %v); requireDir must close it", err)
	}
}

func TestRequireDirKeepsADirectoryHandle(t *testing.T) {
	f, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })

	got, err := requireDir(f, "usr/lib")
	if err != nil {
		t.Fatalf("requireDir(directory handle) error = %v; want nil", err)
	}
	if got != f {
		t.Error("requireDir(directory handle) must return the handle it was given")
	}
}
