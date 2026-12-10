// ABOUTME: Tests for Survey — detects C/C++ vendored dirs (third_party/, libs/, …)
// ABOUTME: Walks into directories the global fswalk.SkipDir blocks, so it has its own coverage.
package vendored

import (
	"crypto/md5" //nolint:gosec // fingerprint, not security
	"encoding/hex"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/think-ahead/kunnus-scanner/internal/hashes"
)

// md5Hex returns the lowercase hex MD5 of s — fixture helper, keeps test
// assertions side-by-side with the bytes that produced them.
func md5Hex(s string) string {
	h := md5.Sum([]byte(s)) //nolint:gosec
	return hex.EncodeToString(h[:])
}

// writeAt writes content under root at the given relative path, creating any
// parent directories. Keeps fixture setup readable across the multi-file
// scenarios these tests build.
func writeAt(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
}

// TestSurvey_BasicCppTree checks that a vendored C/C++ library yields its path-qualified
// PURL and per-file MD5 fingerprints.
func TestSurvey_BasicCppTree(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, "third_party/zlib/deflate.c", "// deflate impl\n")
	writeAt(t, root, "third_party/zlib/inflate.c", "// inflate impl\n")
	writeAt(t, root, "third_party/zlib/zlib.h", "// header\n")

	hits, hashMap := Survey(os.DirFS(root), filepath.Base(root))

	if len(hits) != 1 {
		t.Fatalf("expected 1 vendored hit, got %d: %+v", len(hits), hits)
	}
	h := hits[0]
	if h.Name != "zlib" {
		t.Errorf("Name = %q, want %q", h.Name, "zlib")
	}
	wantRel := "third_party/zlib"
	if h.RelPath != wantRel {
		t.Errorf("RelPath = %q, want %q", h.RelPath, wantRel)
	}
	wantPURL := "pkg:generic/zlib?vendored_path=" + wantRel
	if h.PURL != wantPURL {
		t.Errorf("PURL = %q, want %q", h.PURL, wantPURL)
	}

	hs := hashMap[wantPURL]
	if len(hs) != 3 {
		t.Fatalf("expected 3 file hashes, got %d: %+v", len(hs), hs)
	}
	// Spot-check one — algorithm MD5, hex matches the literal file contents.
	var deflate hashes.Hash
	for _, e := range hs {
		if e.Path == "deflate.c" {
			deflate = e
		}
	}
	if deflate.Algorithm != hashes.AlgMD5 {
		t.Errorf("deflate algorithm = %q, want MD5", deflate.Algorithm)
	}
	if deflate.Hex != md5Hex("// deflate impl\n") {
		t.Errorf("deflate hex = %q, want %q", deflate.Hex, md5Hex("// deflate impl\n"))
	}
}

// TestSurvey_NoCppFilesSkipsDir checks that a vendor tree without C/C++ sources produces
// no components or hashes.
func TestSurvey_NoCppFilesSkipsDir(t *testing.T) {
	// "vendor" directory exists but contains only non-C/C++ files. This is the
	// common Go / Python case and must NOT produce a vendored component.
	root := t.TempDir()
	writeAt(t, root, "vendor/golang.org/x/sys/unix/syscall.go", "package unix\n")
	writeAt(t, root, "vendor/modules.txt", "# explicit\n")

	hits, hashMap := Survey(os.DirFS(root), filepath.Base(root))

	if len(hits) != 0 {
		t.Errorf("expected 0 hits for non-C/C++ vendor dir, got %d: %+v", len(hits), hits)
	}
	if len(hashMap) != 0 {
		t.Errorf("expected empty hashMap, got %d entries", len(hashMap))
	}
}

// TestSurvey_NestedVendoredCollapses checks that a nested vendored library is counted only
// within its enclosing library.
func TestSurvey_NestedVendoredCollapses(t *testing.T) {
	// A vendored lib that itself ships a vendored sub-tree must not produce a
	// second component — duplicate matches across layered scanning is a known
	// source of false positives (mirrors v1 vendored.go:165).
	root := t.TempDir()
	writeAt(t, root, "third_party/libfoo/foo.c", "// outer\n")
	writeAt(t, root, "third_party/libfoo/external/libbar/bar.c", "// nested\n")

	hits, _ := Survey(os.DirFS(root), filepath.Base(root))

	if len(hits) != 1 {
		t.Fatalf("expected 1 hit (outer only), got %d: %+v", len(hits), hits)
	}
	if hits[0].Name != "libfoo" {
		t.Errorf("Name = %q, want %q (outer dir wins)", hits[0].Name, "libfoo")
	}
}

// TestSurvey_GitInsideVendoredLibSkipped checks that Git metadata does not appear in
// library fingerprints.
func TestSurvey_GitInsideVendoredLibSkipped(t *testing.T) {
	// Vendored libs sometimes ship a .git/ pseudo-checkout. We skip them to
	// avoid double-counting against any future git scanning we ever do, and to
	// keep BOM size sane (.git can contain thousands of packed objects).
	root := t.TempDir()
	writeAt(t, root, "third_party/libfoo/foo.c", "// real source\n")
	writeAt(t, root, "third_party/libfoo/.git/objects/00/aa", "junk binary\n")
	writeAt(t, root, "third_party/libfoo/.git/HEAD", "ref: refs/heads/main\n")

	_, hashMap := Survey(os.DirFS(root), filepath.Base(root))

	for purl, hs := range hashMap {
		for _, h := range hs {
			if path.Dir(h.Path) == ".git" || strings.HasPrefix(h.Path, ".git/") {
				t.Errorf("hash for .git-internal file leaked: purl=%s path=%s", purl, h.Path)
			}
		}
	}
}

// TestSurvey_NonCppFilesIgnored checks that non-C/C++ files in a vendored library are
// excluded from its fingerprints.
func TestSurvey_NonCppFilesIgnored(t *testing.T) {
	// .py / .go / .md inside an otherwise valid C++ vendored lib are skipped —
	// only the C/C++ source counts toward the fingerprint.
	root := t.TempDir()
	writeAt(t, root, "third_party/zlib/zlib.c", "// keep\n")
	writeAt(t, root, "third_party/zlib/README.md", "# skip\n")
	writeAt(t, root, "third_party/zlib/build.py", "# skip\n")

	_, hashMap := Survey(os.DirFS(root), filepath.Base(root))

	wantPURL := "pkg:generic/zlib?vendored_path=third_party/zlib"
	hs := hashMap[wantPURL]
	if len(hs) != 1 {
		t.Fatalf("expected 1 file hash (zlib.c only), got %d: %+v", len(hs), hs)
	}
	if hs[0].Path != "zlib.c" {
		t.Errorf("path = %q, want %q", hs[0].Path, "zlib.c")
	}
}

// TestSurvey_AllDirNameVariants checks that all supported vendored directory names produce
// library hits.
func TestSurvey_AllDirNameVariants(t *testing.T) {
	// Every vendored-family name in fswalk must trigger the scan. Drift here
	// silently shrinks coverage, so we lock the full list in one test.
	root := t.TempDir()
	names := []string{
		"3rdparty", "dep", "deps", "thirdparty", "third-party", "third_party",
		"libs", "external", "externals", "vendor", "vendored",
	}
	for _, n := range names {
		writeAt(t, root, filepath.Join(n, "libfoo", "foo.c"), "// src\n")
	}

	hits, _ := Survey(os.DirFS(root), filepath.Base(root))

	gotDirs := make([]string, 0, len(hits))
	for _, h := range hits {
		gotDirs = append(gotDirs, path.Dir(h.RelPath))
	}
	sort.Strings(gotDirs)
	sort.Strings(names)
	if len(gotDirs) != len(names) {
		t.Errorf("got %d hits, want %d (one per vendored name variant)\ngot: %v\nwant: %v",
			len(gotDirs), len(names), gotDirs, names)
	}
}

// TestSurvey_AllExtVariants checks that every supported C/C++ extension contributes a file
// hash.
func TestSurvey_AllExtVariants(t *testing.T) {
	// Lock the file-extension list. Same drift concern as TestAllDirNameVariants.
	root := t.TempDir()
	exts := []string{".c", ".cc", ".cpp", ".h", ".hh", ".hpp"}
	for i, e := range exts {
		writeAt(t, root, filepath.Join("third_party", "lib1", "f"+string(rune('a'+i))+e), "// src\n")
	}

	_, hashMap := Survey(os.DirFS(root), filepath.Base(root))
	wantPURL := "pkg:generic/lib1?vendored_path=third_party/lib1"
	hs := hashMap[wantPURL]
	if len(hs) != len(exts) {
		t.Errorf("expected %d hashes (one per extension), got %d: %+v", len(exts), len(hs), hs)
	}
}

// TestSurvey_WorksOnAnyFSNotJustDisk checks that an in-memory filesystem produces library
// hits and file hashes.
func TestSurvey_WorksOnAnyFSNotJustDisk(t *testing.T) {
	// The parameter is an fs.FS, so an in-memory tree must survey exactly like
	// a real directory. That is what lets a caller hand Survey the scan root it
	// has already opened instead of a second path for Survey to re-resolve.
	fsys := fstest.MapFS{
		"third_party/zlib/deflate.c": &fstest.MapFile{Data: []byte("// deflate impl\n")},
		"third_party/zlib/zlib.h":    &fstest.MapFile{Data: []byte("// header\n")},
	}

	hits, hashMap := Survey(fsys, "")

	if len(hits) != 1 {
		t.Fatalf("expected 1 vendored hit, got %d: %+v", len(hits), hits)
	}
	if hits[0].RelPath != "third_party/zlib" {
		t.Errorf("RelPath = %q, want %q", hits[0].RelPath, "third_party/zlib")
	}
	if got := len(hashMap[hits[0].PURL]); got != 2 {
		t.Errorf("got %d file hashes, want 2", got)
	}
}

// TestSurvey_RelPathIsAlwaysSlashSeparated checks that library paths use stable slash
// separators across platforms.
func TestSurvey_RelPathIsAlwaysSlashSeparated(t *testing.T) {
	// RelPath feeds the vendored_path PURL qualifier and the component's
	// bom-ref, so it has to read the same on every platform.
	root := t.TempDir()
	writeAt(t, root, filepath.Join("third_party", "libfoo", "src", "foo.c"), "// src\n")

	hits, _ := Survey(os.DirFS(root), filepath.Base(root))

	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d: %+v", len(hits), hits)
	}
	if strings.ContainsRune(hits[0].RelPath, '\\') {
		t.Errorf("RelPath = %q, want posix separators only", hits[0].RelPath)
	}
	if hits[0].RelPath != "third_party/libfoo" {
		t.Errorf("RelPath = %q, want %q", hits[0].RelPath, "third_party/libfoo")
	}
}
