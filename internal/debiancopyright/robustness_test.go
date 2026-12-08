// ABOUTME: Untrusted-input robustness of the Debian copyright enricher: root-confined links, size bound.
// ABOUTME: Uses fstest.MapFS symlinks so it runs on every platform (CRA A1-03/A1-04).
package debiancopyright

import (
	"bytes"
	"io/fs"
	"reflect"
	"testing"
	"testing/fstest"

	"github.com/google/osv-scalibr/extractor"
)

func TestEnrich_DocDirSymlinkResolvesInsideRoot(t *testing.T) {
	// Debian links related packages' doc directories to one another, both
	// relatively and absolutely; either must resolve inside the scan root.
	fsys := fstest.MapFS{
		"usr/share/doc/libfoo1/copyright": {Data: []byte("Files: *\nLicense: MIT\n")},
		"usr/share/doc/libfoo-dev":        {Mode: fs.ModeSymlink, Data: []byte("libfoo1")},
		"usr/share/doc/libfoo-bin":        {Mode: fs.ModeSymlink, Data: []byte("/usr/share/doc/libfoo1")},
	}
	for _, name := range []string{"libfoo-dev", "libfoo-bin"} {
		pkg := &extractor.Package{Name: name, PURLType: "deb"}
		enrich(t, fsys, pkg)
		if !reflect.DeepEqual(pkg.Licenses, []string{"MIT"}) {
			t.Errorf("%s: Licenses = %v, want [MIT]", name, pkg.Licenses)
		}
	}
}

func TestEnrich_SymlinkToDeviceIsNotRead(t *testing.T) {
	fsys := fstest.MapFS{
		"usr/share/doc/evil/copyright": {Mode: fs.ModeSymlink, Data: []byte("/dev/zero")},
		"dev/zero":                     {Mode: fs.ModeDevice | fs.ModeCharDevice},
	}
	pkg := &extractor.Package{Name: "evil", PURLType: "deb"}
	enrich(t, fsys, pkg)
	if pkg.Licenses != nil {
		t.Errorf("Licenses = %v, want nil: a device must never be read", pkg.Licenses)
	}
}

func TestEnrich_OversizedCopyrightIsSkipped(t *testing.T) {
	// A DEP-5 header followed by padding past the bound: classifying the cut-off
	// prefix would report MIT for a file that may say otherwise further down.
	data := append([]byte("Files: *\nLicense: MIT\n\n"), bytes.Repeat([]byte("x"), maxCopyrightBytes)...)
	fsys := fstest.MapFS{"usr/share/doc/big/copyright": {Data: data}}
	pkg := &extractor.Package{Name: "big", PURLType: "deb"}
	enrich(t, fsys, pkg)
	if pkg.Licenses != nil {
		t.Errorf("Licenses = %v, want nil for a copyright file over the size bound", pkg.Licenses)
	}
}
