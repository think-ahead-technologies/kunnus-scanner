// ABOUTME: Gives each kunnus process a private temp directory and removes it, contents and all, on exit.
// ABOUTME: Catches temp files of work the process abandons: a planner cut off by --timeout or Ctrl-C.

package main

import (
	"log/slog"
	"os"
	"time"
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
// with the rest, and any create that starts after it fails, because the path
// os.TempDir names no longer exists.
//
// A create already under way at the rename can still land in the renamed
// directory: it looked the directory up by its old path before the rename and
// adds its entry after. Such a late file can arrive after os.RemoveAll listed
// the directory, so that removal fails. Each writer has at most one create
// under way, and its next one fails, so the late files are few and arrive
// within moments; removal is retried briefly until the directory is gone.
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
		removeTree(doomed)
	}
}

// removeAttempts and removeRetryDelay bound how long cleanup waits for
// creates that were under way at the rename (see usePrivateTempDir).
const (
	removeAttempts   = 20
	removeRetryDelay = 10 * time.Millisecond
)

// removeTree removes dir and everything in it, retrying while files that were
// being created at the rename still arrive.
func removeTree(dir string) {
	var err error
	for attempt := 1; attempt <= removeAttempts; attempt++ {
		if err = os.RemoveAll(dir); err == nil {
			return
		}
		time.Sleep(removeRetryDelay)
	}
	slog.Warn("temp directory not fully removed", "path", dir, "err", err)
}
