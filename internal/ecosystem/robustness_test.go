// ABOUTME: Untrusted-input robustness of the planning-time Survey: parser panics, oversized files, crafted YAML.
// ABOUTME: Each case must end in a per-file error while the walk carries on.
package ecosystem

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/extractor/filesystem/language/lua/luarocks"
	"github.com/google/osv-scalibr/extractor/filesystem/language/ruby/gemspec"
	"github.com/think-ahead/kunnus-scanner/internal/guard"
	"github.com/think-ahead/kunnus-scanner/internal/safeio"
)

// mergeKeyCrasher is the nightly-fuzz reproducer for the yaml.v3 merge-key
// panic (see internal/yamlx).
const mergeKeyCrasher = "<< :\n <<:\n? </(:on:!  << : 4B\n/< : 4B\n"

func TestYAMLParsers_MergeKeyCrasherIsAnError(t *testing.T) {
	parsers := map[string]func(io.Reader) (any, error){
		"pnpm-lock.yaml":  func(r io.Reader) (any, error) { return parsePNPMLock(r) },
		"stack.yaml.lock": func(r io.Reader) (any, error) { return parseStackYamlLock(r) },
		"pnpm-lock.yaml nested": func(r io.Reader) (any, error) {
			return parsePNPMLock(io.MultiReader(strings.NewReader("lockfileVersion: '6.0'\npackages:\n"), r))
		},
	}
	for name, parse := range parsers {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(strings.NewReader(mergeKeyCrasher)); err == nil {
				t.Fatal("want an error for the merge-key reproducer, got nil")
			}
		})
	}
}

func TestRunParser_PanicBecomesError(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "pnpm-lock.yaml", "x")
	_, err := runParser(os.DirFS(root), "pnpm-lock.yaml", func(io.Reader) (int, error) {
		m := map[any]bool{}
		m[map[string]any{}] = true // the yaml.v3 failure mode: an unhashable map key
		return 0, nil
	})
	if !errors.Is(err, guard.ErrPanic) {
		t.Fatalf("got %v, want an ErrPanic-wrapped error", err)
	}
}

func TestRunParser_OversizedFileIsAnExplicitError(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "package-lock.json")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	// Sparse: one byte over the bound without writing 64 MiB.
	if err := f.Truncate(safeio.MaxManifestBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	// A parser that swallows read errors (like a line scanner whose Err() is
	// never checked) must still not get its cut-off result accepted.
	swallow := func(r io.Reader) (int, error) {
		_, _ = io.Copy(io.Discard, r)
		return 42, nil
	}
	got, err := runParser(os.DirFS(root), "package-lock.json", swallow)
	if !errors.Is(err, safeio.ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	if got != 0 {
		t.Errorf("result %d from a truncated read leaked through", got)
	}

	// Exactly at the bound is fine.
	if err := os.Truncate(path, safeio.MaxManifestBytes); err != nil {
		t.Fatal(err)
	}
	if got, err := runParser(os.DirFS(root), "package-lock.json", swallow); err != nil || got != 42 {
		t.Fatalf("at the bound: got %d, %v", got, err)
	}
}

func TestSurvey_CrashingLockfileDoesNotStopTheWalk(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "pnpm-lock.yaml", mergeKeyCrasher)
	writeAt(t, root, "Cargo.lock", `
[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ddc6f9cc94d67c0e21aaf7eda3a010fd3af78ebf6e096aa6e2e13c79749cce4f"
`)
	ecos, digests, _, _, _ := Survey(os.DirFS(root))
	if !slices.Contains(ecos, "npm") || !slices.Contains(ecos, "cargo") {
		t.Errorf("ecosystems = %v, want npm and cargo detected", ecos)
	}
	if _, ok := firstHash(t, digests, "pkg:cargo/serde@1.0.0"); !ok {
		t.Errorf("Cargo.lock beside a crashing pnpm-lock.yaml was not mined: %v", digests)
	}
}

func TestManifestLicenseParser_BoundedAndPanicSafe(t *testing.T) {
	parse, ok := ManifestLicenseParser("javascript/packagejson")
	if !ok {
		t.Fatal("no parser for javascript/packagejson")
	}
	lics, err := parse(strings.NewReader(`{"license":"MIT"}`))
	if err != nil || !slices.Equal(lics, []string{"MIT"}) {
		t.Fatalf("got %v, %v", lics, err)
	}
	// One byte past the bound, streamed — nothing is held in memory but the
	// parser's own buffer.
	big := io.MultiReader(strings.NewReader(`{"license":"MIT","x":"`), endlessA{}, strings.NewReader(`"}`))
	if _, err := parse(io.LimitReader(big, safeio.MaxManifestBytes+1)); !errors.Is(err, safeio.ErrTooLarge) {
		t.Fatalf("oversized manifest: got %v, want ErrTooLarge", err)
	}
}

// endlessA yields an endless stream of 'a' bytes.
type endlessA struct{}

func (endlessA) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

// The rockspec and gemspec parsers are bounded by the ManifestLicenseParser
// wrapper alone. A bound of their own would end the read first, so the wrapper
// could never see the file was larger and a licence past the cut would vanish
// without an error.
func TestManifestLicenseParser_SourceManifestsUseTheWrapperBound(t *testing.T) {
	for name, src := range map[string][2]string{
		luarocks.Name: {"package = \"x\"\n", "license = \"MIT\"\n"},
		gemspec.Name:  {"Gem::Specification.new do |s|\n", "  s.license = \"MIT\"\nend\n"},
	} {
		parse, ok := ManifestLicenseParser(name)
		if !ok {
			t.Fatalf("no parser for %s", name)
		}
		// Well past any per-format cap but within the wrapper's bound: found.
		padding := strings.Repeat("-- "+strings.Repeat("x", 77)+"\n", (2<<20)/80)
		lics, err := parse(strings.NewReader(src[0] + padding + src[1]))
		if err != nil || !slices.Equal(lics, []string{"MIT"}) {
			t.Errorf("%s: licence after 2 MiB: got %v, %v; want [MIT], nil", name, lics, err)
		}
		// Past the wrapper's bound: an explicit error, not a silent nothing.
		big := io.MultiReader(strings.NewReader(src[0]), endlessA{})
		if _, err := parse(io.LimitReader(big, safeio.MaxManifestBytes+1)); !errors.Is(err, safeio.ErrTooLarge) {
			t.Errorf("%s: oversized manifest: got %v, want ErrTooLarge", name, err)
		}
	}
}
