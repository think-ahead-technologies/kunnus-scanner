// ABOUTME: Tests that the CMake extractor fails the plugin for a source file past its read bound, naming the path.
// ABOUTME: Declares before the cut are still emitted alongside the error.
package cmake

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

func TestExtract_OversizedFailsThePluginAndKeepsCompleteDeclares(t *testing.T) {
	line := "# " + strings.Repeat("x", 78) + "\n"
	src := "FetchContent_Declare(early GIT_REPOSITORY https://github.com/acme/early GIT_TAG v1)\n" +
		strings.Repeat(line, (4<<20)/len(line)+1) +
		"FetchContent_Declare(late GIT_REPOSITORY https://github.com/acme/late GIT_TAG v2)\n"

	buf := &bytes.Buffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	inv, err := New().Extract(context.Background(), &filesystem.ScanInput{Path: "CMakeLists.txt", Reader: strings.NewReader(src)})
	if !errors.Is(err, safeio.ErrTooLarge) || !strings.Contains(err.Error(), "CMakeLists.txt") {
		t.Fatalf("Extract: err = %v, want safeio.ErrTooLarge naming CMakeLists.txt (a partly read file is a plugin failure)", err)
	}
	if len(inv.Packages) != 1 || inv.Packages[0].Name != "acme/early" {
		t.Errorf("packages = %+v, want only acme/early", inv.Packages)
	}
	if out := buf.String(); !strings.Contains(out, "level=WARN") || !strings.Contains(out, "path=CMakeLists.txt") {
		t.Errorf("want a WARN naming path=CMakeLists.txt, got log output:\n%s", out)
	}
}
