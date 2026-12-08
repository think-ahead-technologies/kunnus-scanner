// ABOUTME: RootFS, the confined scan-root filesystem every mode hands to scalibr and to kunnus's own readers.
// ABOUTME: os.Root confines every file-content open to the scan root; Resolve gives absolute links chroot meaning inside it.
package safeio

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
)

// RootFS is a read-only fs.FS over a directory on disk that behaves like a
// chroot at that directory:
//
//   - Symlinks resolve inside the root (see Resolve): an absolute target names
//     a path under the root, never on the scanning host, and ".." stops at the
//     root. A mounted firmware image whose etc/os-release links to
//     /usr/lib/os-release reads the image's own file.
//   - Every regular-file open goes through an os.Root, so the operating system
//     refuses to read content from outside the root even if the tree changes
//     between resolution and open. Resolution, Stat, ReadDir and directory opens
//     use plain path lookups on the already link-free path: os.Root walks each
//     path component by component, and doing that for every metadata call made
//     full OS scans several times slower. A tree mutated during the scan could
//     therefore make those return host metadata or directory listings, but
//     never host file content.
//   - Open serves directories and regular files only. A FIFO, socket or device
//     is refused from its metadata, before any open call, so it cannot block or
//     stream forever.
//
// It implements fs.ReadDirFS and fs.StatFS (scalibr's FS interface) and
// fs.ReadLinkFS, so safeio.Open, ReadFile and Exists keep resolving links over
// it. Opened files are *os.File and implement io.ReaderAt.
type RootFS struct {
	dir    string   // canonical root: absolute, symlinks evaluated
	root   *os.Root // opened on dir
	opener fs.FS    // root.FS(): every content open
	fsys   fs.FS    // os.DirFS(dir): resolution and metadata
}

// OpenRoot opens dir as a RootFS. dir is made absolute and its own symlinks
// are evaluated once, so the os.Root handle, the metadata lookups and Dir()
// (which modes pass to scalibr as ScanRoot.Path) all name one directory even
// when dir is itself a link. The returned RootFS holds an open directory
// handle until Close, or until the garbage collector finalizes it once it is
// unreachable; modes hand it to a one-shot scan and never close it themselves.
func OpenRoot(dir string) (*RootFS, error) {
	canon, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, err
	}
	canon, err = filepath.Abs(canon)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(canon)
	if err != nil {
		return nil, err
	}
	return &RootFS{dir: canon, root: root, opener: root.FS(), fsys: os.DirFS(canon)}, nil
}

// Dir returns the canonical root directory: absolute, with its symlinks
// evaluated. It is the path to give scalibr as ScanRoot.Path, and the base for
// any absolute skip path, so that both match what the scan walks.
func (r *RootFS) Dir() string { return r.dir }

// Close releases the root directory handle.
func (r *RootFS) Close() error { return r.root.Close() }

// Open opens name after resolving it inside the root. Directories and regular
// files are served; anything else is an ErrNotRegular error.
func (r *RootFS) Open(name string) (fs.File, error) {
	p, err := r.resolve("open", name)
	if err != nil {
		return nil, err
	}
	fi, err := fs.Lstat(r.fsys, p) // p is link-free
	if err != nil {
		return nil, err
	}
	switch {
	case fi.Mode().IsRegular():
		return r.opener.Open(p)
	case fi.IsDir():
		// A directory handle yields entry names, never file content; scanners
		// open one per directory they walk, so it skips os.Root's per-component
		// walk like the other metadata calls.
		return r.fsys.Open(p)
	default:
		return nil, &fs.PathError{Op: "open", Path: name, Err: ErrNotRegular}
	}
}

// Stat describes name after resolving it inside the root.
func (r *RootFS) Stat(name string) (fs.FileInfo, error) {
	p, err := r.resolve("stat", name)
	if err != nil {
		return nil, err
	}
	return fs.Stat(r.fsys, p)
}

// ReadDir lists the directory name resolves to inside the root.
func (r *RootFS) ReadDir(name string) ([]fs.DirEntry, error) {
	p, err := r.resolve("readdir", name)
	if err != nil {
		return nil, err
	}
	return fs.ReadDir(r.fsys, p)
}

// Lstat describes name itself without following a final symlink. Links in the
// leading components still resolve inside the root.
func (r *RootFS) Lstat(name string) (fs.FileInfo, error) {
	p, err := r.resolveParent("lstat", name)
	if err != nil {
		return nil, err
	}
	return fs.Lstat(r.fsys, p)
}

// ReadLink returns the target of the symlink name, verbatim. Links in the
// leading components resolve inside the root.
func (r *RootFS) ReadLink(name string) (string, error) {
	p, err := r.resolveParent("readlink", name)
	if err != nil {
		return "", err
	}
	return fs.ReadLink(r.fsys, p)
}

// resolve validates name and resolves every component inside the root.
func (r *RootFS) resolve(op, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	return Resolve(r.fsys, name)
}

// resolveParent validates name and resolves every component but the last.
func (r *RootFS) resolveParent(op, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: op, Path: name, Err: fs.ErrInvalid}
	}
	if name == "." {
		return name, nil
	}
	dir, err := Resolve(r.fsys, path.Dir(name))
	if err != nil {
		return "", err
	}
	return path.Join(dir, path.Base(name)), nil
}
