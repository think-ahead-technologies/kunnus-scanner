// ABOUTME: Fuzz target for symlink resolution over a small generated link graph.
// ABOUTME: Invariant: Resolve never yields a path outside the root, never a link, and always terminates.
package safeio

import (
	"io/fs"
	"path"
	"strings"
	"testing"
	"testing/fstest"
)

// FuzzResolve builds a small fs.FS from spec: each line "name=target" is a
// symlink, any other line a regular file. Resolving every entry must either
// fail or yield a valid, link-free path that exists inside the FS — never one
// that climbs above the root.
func FuzzResolve(f *testing.F) {
	f.Add("a=b\nb")
	f.Add("etc/os-release=/usr/lib/os-release\nusr/lib/os-release")
	f.Add("a=../../../etc/passwd")
	f.Add("a=/\nb=a/../../x")
	f.Add("a=b\nb=a")
	f.Add("d/l=..\nd/x=l/l/l/d/x")
	f.Add("e=")
	f.Fuzz(func(t *testing.T, spec string) {
		m := fstest.MapFS{}
		var names []string
		for _, line := range strings.Split(spec, "\n") {
			name, target, isLink := strings.Cut(line, "=")
			name = path.Clean(strings.TrimPrefix(name, "/"))
			if !fs.ValidPath(name) || name == "." || len(names) >= 16 {
				continue
			}
			if isLink {
				m[name] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte(target)}
			} else {
				m[name] = &fstest.MapFile{Data: []byte("x")}
			}
			names = append(names, name)
		}
		for _, name := range names {
			got, err := Resolve(m, name)
			if err != nil {
				continue // refusing is always safe; only a success must hold up
			}
			if !fs.ValidPath(got) || got == ".." || strings.HasPrefix(got, "../") {
				t.Fatalf("Resolve(%q) = %q: outside the root", name, got)
			}
			fi, err := fs.Lstat(m, got)
			if err != nil {
				t.Fatalf("Resolve(%q) = %q, which does not exist: %v", name, got, err)
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				t.Fatalf("Resolve(%q) = %q, still a symlink", name, got)
			}
		}
	})
}
