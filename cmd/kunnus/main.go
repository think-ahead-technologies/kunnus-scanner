// ABOUTME: Entry point for the kunnus CLI binary.
// ABOUTME: Wires signal handling and the private temp directory, and delegates everything else to internal/command.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/think-ahead/kunnus-scanner/internal/command"
)

// Populated by goreleaser at build time.
var (
	commit = "n/a"
	date   = "n/a"
)

func main() {
	os.Exit(run())
}

func run() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// The first Ctrl-C / SIGTERM cancels ctx so the scan winds down and
	// removes its temp files. Stop catching signals right after, so a second
	// Ctrl-C terminates the process the default way instead of being
	// swallowed — otherwise an impatient user's only way out is kill -9.
	go func() {
		<-ctx.Done()
		stop()
	}()
	// A timed-out or interrupted scan abandons its planning goroutine, which
	// may still be writing temp files when the process exits; removing the
	// whole private directory is what cleans those up.
	defer usePrivateTempDir()()
	return command.Run(ctx, os.Args, commit, date)
}
