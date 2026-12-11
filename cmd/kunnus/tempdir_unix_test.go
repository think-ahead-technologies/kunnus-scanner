// ABOUTME: Tests that the private temp directory is removed while an abandoned goroutine still writes into it.
// ABOUTME: Unix-only: Windows refuses to delete a file that is still open.

//go:build unix

package main

import (
	"os"
	"testing"
)

// The planner abandoned by --timeout or Ctrl-C may still hold its temp file
// open and be writing to it when the process cleans up.
func TestUsePrivateTempDir_RemovesFileStillOpen(t *testing.T) {
	parent := isolatedTempEnv(t)

	cleanup := usePrivateTempDir()
	f, err := os.CreateTemp("", "image-blob-*")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(make([]byte, 4096)); err != nil {
		t.Fatal(err)
	}

	cleanup()
	assertDirEmpty(t, parent)
}
