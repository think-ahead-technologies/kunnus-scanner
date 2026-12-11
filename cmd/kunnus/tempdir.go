// ABOUTME: Gives each kunnus process a private temp directory and removes it, contents and all, on exit.
// ABOUTME: Catches temp files of work the process abandons: a planner cut off by --timeout or Ctrl-C.

package main

import (
	"log/slog"
	"os"
)

// tempDirEnv names the variables os.TempDir reads: TMPDIR on Unix, TMP then
// TEMP on Windows. Setting all three is harmless on each platform.
var tempDirEnv = []string{"TMPDIR", "TMP", "TEMP"}

// usePrivateTempDir creates a directory inside the current temp directory,
// points os.TempDir at it for the rest of the process, and returns the
// function that removes it.
//
// Every temp file a scan creates — scalibr's image-blob-*, a docker-save
// tarball, the materialised rpm database — goes through os.TempDir, so the
// removal covers them all. That matters because --timeout and Ctrl-C abandon
// the planning goroutine rather than wait for it: the process exits while it
// may still be writing, before any cleanup of its own can run. Removing the
// directory is the one cleanup that does not depend on that goroutine.
//
// That goroutine may still be creating files during the removal. Deleting the
// directory in place would race it: os.RemoveAll lists and deletes entries and
// then removes the directory, so a file created in between leaves the
// directory behind, and a steady stream of new files keeps it from finishing.
// Cleanup therefore first renames the directory to a name no one else knows.
// The rename is atomic: a file created before it moves along and is deleted
// with the rest, and any create after it fails, because the path os.TempDir
// names no longer exists. Nothing can then be added to the renamed directory,
// so removing it terminates and leaves nothing behind.
//
// On Windows a directory holding an open file can be neither renamed nor fully
// deleted, so a file the abandoned goroutine holds open survives there; the
// in-place removal still deletes everything else.
//
// If the directory cannot be created, the process keeps the inherited temp
// directory and cleanup does nothing.
func usePrivateTempDir() (cleanup func()) {
	dir, err := os.MkdirTemp("", "kunnus-*")
	if err != nil {
		slog.Warn("no private temp directory; an aborted scan may leave temp files behind", "err", err)
		return func() {}
	}
	for _, k := range tempDirEnv {
		if err := os.Setenv(k, dir); err != nil {
			slog.Warn("temp directory not redirected", "var", k, "err", err)
		}
	}
	return func() {
		doomed := dir + ".removing"
		if err := os.Rename(dir, doomed); err != nil {
			// Windows refuses to rename a directory with an open file inside;
			// remove what can be removed in place.
			doomed = dir
		}
		if err := os.RemoveAll(doomed); err != nil {
			slog.Warn("temp directory not fully removed", "path", doomed, "err", err)
		}
	}
}
