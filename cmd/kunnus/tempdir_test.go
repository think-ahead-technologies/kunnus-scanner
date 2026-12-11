// ABOUTME: Tests the per-process private temp directory: temp files land inside it and are removed with it.
// ABOUTME: The abandoned-writer case (a file still open) lives in tempdir_unix_test.go.

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// isolatedTempEnv points every variable os.TempDir reads at a fresh directory
// for the test and returns it.
func isolatedTempEnv(t *testing.T) string {
	t.Helper()
	parent := t.TempDir()
	for _, k := range tempDirEnv {
		t.Setenv(k, parent)
	}
	return parent
}

func assertDirEmpty(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("left behind in %s: %v", dir, names)
	}
}

func TestUsePrivateTempDir_RedirectsTempFilesAndRemovesThem(t *testing.T) {
	parent := isolatedTempEnv(t)

	cleanup := usePrivateTempDir()
	private := os.TempDir()
	if filepath.Dir(private) != parent {
		t.Fatalf("os.TempDir() = %q, want a directory inside %q", private, parent)
	}
	f, err := os.CreateTemp("", "image-blob-*")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(f.Name()) != private {
		t.Errorf("temp file %q created outside the private directory %q", f.Name(), private)
	}
	_ = f.Close()

	cleanup()
	assertDirEmpty(t, parent)
}

// A temp file created after cleanup (by a goroutine the process abandoned)
// fails instead of landing in the inherited temp directory.
func TestUsePrivateTempDir_NoTempFileAfterCleanup(t *testing.T) {
	parent := isolatedTempEnv(t)

	cleanup := usePrivateTempDir()
	cleanup()
	if f, err := os.CreateTemp("", "late-*"); err == nil {
		_ = f.Close()
		t.Errorf("temp file %q created after cleanup, want an error", f.Name())
	}
	assertDirEmpty(t, parent)
}
