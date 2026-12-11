// ABOUTME: Tests that the private temp directory is removed while an abandoned goroutine still writes into it.
// ABOUTME: Unix-only: Windows refuses to delete a file that is still open.

//go:build unix

package main

import (
	"os"
	"sync"
	"testing"
	"time"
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

// The abandoned planner may still be creating temp files while cleanup runs.
// os.RemoveAll lists and deletes the entries, then removes the directory: a
// file created in between makes that last step fail and leaves the directory
// behind, and a writer that keeps creating files keeps it from finishing at
// all. The writers here create files as fast as they can for the whole cleanup.
func TestUsePrivateTempDir_RemovedWhileAWriterKeepsCreatingFiles(t *testing.T) {
	for i := 0; i < 50; i++ {
		parent := isolatedTempEnv(t)
		cleanup := usePrivateTempDir()

		// Several writers, so that creates are in flight at the moment of the
		// rename: one that looked the directory up before the rename lands in
		// the renamed directory after it.
		const writers = 8
		var started, stopped sync.WaitGroup
		started.Add(writers)
		stopped.Add(writers)
		for w := 0; w < writers; w++ {
			go func() {
				defer stopped.Done()
				for n := 0; ; n++ {
					f, err := os.CreateTemp("", "image-blob-*")
					if n == 0 {
						started.Done()
					}
					if err != nil {
						return // the directory is gone: nothing more can land in it
					}
					_ = f.Close()
				}
			}()
		}
		started.Wait()
		done := make(chan struct{})
		go func() { cleanup(); stopped.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			// os.RemoveAll keeps finding the writer's new entries and never
			// finishes; without the guard the test would hang.
			t.Fatalf("iteration %d: cleanup did not finish while a writer kept creating files", i)
		}

		assertDirEmpty(t, parent)
		if t.Failed() {
			t.Fatalf("iteration %d: private temp directory left behind", i)
		}
	}
}
