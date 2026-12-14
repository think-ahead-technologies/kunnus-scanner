// ABOUTME: Tests that a .gitmodules past its read bound is reported, never parsed from a cut-off prefix.
// ABOUTME: A cut document can end mid-value, so it yields no components, a WARN naming its path, and a plugin failure.
package gitsubmodule

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem"

	"github.com/think-ahead/kunnus-scanner/internal/safeio"
)

// padding returns comment lines totalling more than n bytes, so a document
// built around it crosses its read bound between its first and last entries.
func padding(n int) string {
	line := "# " + strings.Repeat("x", 78) + "\n"
	return strings.Repeat(line, n/len(line)+1)
}

// captureSlog installs a buffer-backed slog.Default for one test and restores
// the previous logger when the test ends.
func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return buf
}

// oversizedGitmodules is cut off at the bound with an entry before and after the cut. Parsing
// the prefix would list the early entry and silently drop the late one.
func oversizedGitmodules() string {
	return "[submodule \"early\"]\n\tpath = early\n\turl = https://github.com/acme/early\n" +
		padding(maxManifestBytes) +
		"[submodule \"late\"]\n\tpath = late\n\turl = https://github.com/acme/late\n"
}

func TestParseGitmodules_OversizedIsTooLarge(t *testing.T) {
	got, err := parseGitmodules(strings.NewReader(oversizedGitmodules()))
	if !errors.Is(err, safeio.ErrTooLarge) {
		t.Fatalf("err = %v, want safeio.ErrTooLarge", err)
	}
	if len(got) != 0 {
		t.Errorf("got %d entries from a cut-off document, want none: %+v", len(got), got)
	}
}

func TestExtract_OversizedFailsThePlugin(t *testing.T) {
	logs := captureSlog(t)
	inv, err := New().Extract(context.Background(), &filesystem.ScanInput{Path: ".gitmodules", Reader: strings.NewReader(oversizedGitmodules())})
	if !errors.Is(err, safeio.ErrTooLarge) || !strings.Contains(err.Error(), ".gitmodules") {
		t.Fatalf("Extract: err = %v, want safeio.ErrTooLarge naming .gitmodules (an unread manifest is a plugin failure)", err)
	}
	if len(inv.Packages) != 0 {
		t.Errorf("Extract returned %d packages from a cut-off document, want 0", len(inv.Packages))
	}
	if out := logs.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "path=.gitmodules") {
		t.Errorf("want a WARN naming path=.gitmodules, got log output:\n%s", out)
	}
}
