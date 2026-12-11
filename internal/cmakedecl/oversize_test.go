// ABOUTME: Tests that CMake source past the read bound is reported instead of ending the parse silently.
// ABOUTME: Declares complete before the cut are kept; the error tells the caller the rest is missing.
package cmakedecl

import (
	"errors"
	"strings"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/safeio"
)

// oversizedCMake returns CMake source with one declare before the read bound
// and one after it.
func oversizedCMake() string {
	line := "# " + strings.Repeat("x", 78) + "\n"
	return "FetchContent_Declare(early GIT_REPOSITORY https://github.com/acme/early GIT_TAG v1)\n" +
		strings.Repeat(line, maxSourceBytes/len(line)+1) +
		"FetchContent_Declare(late GIT_REPOSITORY https://github.com/acme/late GIT_TAG v2)\n"
}

// A cut-off command is unterminated and dropped by the scanner, so every declare
// returned is complete: they are kept (a partial list beats none) and the error
// says the list is partial.
func TestParse_OversizedKeepsCompleteDeclaresAndReportsTooLarge(t *testing.T) {
	decls, err := Parse(strings.NewReader(oversizedCMake()))
	if !errors.Is(err, safeio.ErrTooLarge) {
		t.Fatalf("err = %v, want safeio.ErrTooLarge", err)
	}
	var got []string
	for _, d := range decls {
		got = append(got, declKey(d))
	}
	if want := []string{"github acme/early@v1"}; strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("decls = %v, want %v", got, want)
	}
}
