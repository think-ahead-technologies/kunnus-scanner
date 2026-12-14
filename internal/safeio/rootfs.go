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
//     never host file content: a directory open re-checks the opened handle
//     and refuses anything that is no longer a directory.
//   - Open serves directories and regular files only. A FIFO, socket or device
//     is refused from its metadata, so it cannot block or stream forever. On a
//     tree mutated during the scan, a regular file swapped for a FIFO between
//     that check and the open can still block the open.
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

// OpenRoot opens dir as a RootFS. The os.Root handle is opened on dir as
// given, so the kernel follows any link in it, kernel magic links such as
// /proc/<pid>/root included. dir's symlinks are then evaluated once, and the
// evaluated path is kept only if it names the directory the handle holds. That
// way the os.Root handle, the metadata lookups and Dir() (which modes pass to
// scalibr as ScanRoot.Path) all name one directory even when dir is itself a
// link. The returned RootFS holds an open directory handle until Close; modes
// release it through mode.Plan.Close.
func OpenRoot(dir string) (*RootFS, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	canon := canonicalRoot(abs, root)
	return &RootFS{dir: canon, root: root, opener: root.FS(), fsys: os.DirFS(canon)}, nil
}

// canonicalRoot returns abs with its symlinks evaluated if that path names the
// directory root holds, and abs itself otherwise. Evaluation reads each link's
// text, and a magic link's text is not its target: /proc/<pid>/root reads as
// "/" from another mount namespace, which would put the scan on the host.
func canonicalRoot(abs string, root *os.Root) string {
	canon, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs
	}
	held, err := root.Stat(".")
	if err != nil {
		return abs
	}
	named, err := os.Stat(canon)
	if err != nil || !os.SameFile(held, named) {
		return abs
	}
	return canon
}

// Dir returns the root directory: absolute, and with its symlinks evaluated
// unless that would name a different directory than the one opened (a kernel
// magic link). It is the path to give scalibr as ScanRoot.Path, and the base
// for any absolute skip path, so that both match what the scan walks.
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
		// walk like the other metadata calls. os.DirFS follows links, so the
		// handle is re-checked: a directory swapped for a link to a file after the
		// Lstat above must not come back as readable content.
		f, err := r.fsys.Open(p)
		if err != nil {
			return nil, err
		}
		return requireDir(f, name)
	default:
		return nil, &fs.PathError{Op: "open", Path: name, Err: ErrNotRegular}
	}
}

// requireDir returns f if the opened object is a directory. Otherwise it closes
// f and returns an ErrNotRegular error, so no file content leaks through a
// directory open.
func requireDir(f fs.File, name string) (fs.File, error) {
	fi, err := f.Stat()
	if err == nil && fi.IsDir() {
		return f, nil
	}
	_ = f.Close()
	if err == nil {
		err = ErrNotRegular
	}
	return nil, &fs.PathError{Op: "open", Path: name, Err: err}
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
