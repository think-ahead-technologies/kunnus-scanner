// ABOUTME: Root-confined, regular-file-only opens over an fs.FS.
// ABOUTME: Symlinks resolve inside the scan root — an absolute target means "from the root", never the host.
package safeio

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"runtime"
	"strings"

	scalibrimage "github.com/google/osv-scalibr/artifact/image/layerscanning/image"
)

// maxSymlinkHops bounds symlink resolution, matching the Linux kernel's
// MAXSYMLINKS, so a link loop fails instead of spinning.
const maxSymlinkHops = 40

// ErrNotRegular is returned for a path that resolves to anything other than a
// regular file: a directory, FIFO, socket or device. Opening a FIFO blocks
// forever and reading a character device such as /dev/zero never ends, so
// neither is ever opened.
var ErrNotRegular = errors.New("not a regular file")

// ErrSymlinkLoop is returned when resolving a path takes more than
// maxSymlinkHops symlinks.
var ErrSymlinkLoop = errors.New("too many levels of symbolic links")

// ErrNoLinkInfo is returned for an fs.FS that neither reports symlinks (it
// does not implement fs.ReadLinkFS) nor is known to resolve them itself.
// Confinement cannot be checked on such an FS, so nothing is read from it:
// wrapping os.DirFS in a type that drops ReadLink must fail loudly, not
// silently follow links out of the scan root.
var ErrNoLinkInfo = errors.New("filesystem reports no symlinks; cannot confine reads to the scan root")

// resolvesLinksItself is the one, explicit list of fs.FS implementations that
// report no symlinks because they resolve them internally, inside their own
// tree: scalibr's container-image FS, whose links point within the image and
// never reach the host. Every other FS must implement fs.ReadLinkFS.
func resolvesLinksItself(fsys fs.FS) bool {
	_, ok := fsys.(*scalibrimage.FS)
	return ok
}

// Resolve returns name with every symlink along it resolved inside fsys, the
// way a chroot at the scan root would: an absolute link target restarts at the
// root of fsys, and ".." never climbs above it. A mounted firmware image whose
// etc/os-release is a link to /usr/lib/os-release therefore resolves to the
// image's own file, not to the scanning host's.
//
// A container image's FS (see resolvesLinksItself) resolves links inside the
// image itself, so name is returned unchanged for it. Any other fsys that does
// not implement fs.ReadLinkFS fails with ErrNoLinkInfo.
func Resolve(fsys fs.FS, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "resolve", Path: name, Err: fs.ErrInvalid}
	}
	if _, ok := fsys.(fs.ReadLinkFS); !ok {
		if resolvesLinksItself(fsys) {
			return name, nil
		}
		return "", &fs.PathError{Op: "resolve", Path: name, Err: ErrNoLinkInfo}
	}

	pending := strings.Split(name, "/")
	resolved := "." // always a link-free, valid path inside fsys
	hops := 0
	for len(pending) > 0 {
		comp := pending[0]
		pending = pending[1:]
		switch comp {
		case "", ".":
			continue
		case "..":
			resolved = path.Dir(resolved) // path.Dir(".") is ".": clamped at the root
			continue
		}
		next := path.Join(resolved, comp)
		fi, err := fs.Lstat(fsys, next)
		if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			resolved = next
			continue
		}
		hops++
		if hops > maxSymlinkHops {
			return "", &fs.PathError{Op: "resolve", Path: name, Err: ErrSymlinkLoop}
		}
		target, err := fs.ReadLink(fsys, next)
		if err != nil {
			return "", err
		}
		if target == "" {
			// Linux resolves an empty link target to ENOENT; treating it as
			// "." would make the link's own directory appear to exist.
			return "", &fs.PathError{Op: "resolve", Path: name, Err: fs.ErrNotExist}
		}
		absolute, components := splitLinkTarget(target, runtime.GOOS == "windows")
		if absolute {
			resolved = "." // absolute: re-anchor at the scan root, not the host root
		}
		pending = append(components, pending...)
	}
	return resolved, nil
}

// Open opens name in fsys after resolving it inside the root (see Resolve),
// and only if it is a regular file. Special files are rejected from their
// metadata, before any open call, so a FIFO cannot block the scan.
func Open(fsys fs.FS, name string) (fs.File, error) {
	p, err := Resolve(fsys, name)
	if err != nil {
		return nil, err
	}
	// p is link-free (Resolve), so Lstat is Stat. On a container image FS
	// (resolvesLinksItself) fs.Lstat falls back to Stat, which resolves links
	// inside the image.
	fi, err := fs.Lstat(fsys, p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: name, Err: ErrNotRegular}
	}
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	// Re-check on the open handle. This only narrows a race with a concurrent
	// writer in the scan root, it does not close it: an entry swapped for a
	// FIFO between the check and the open still blocks in open(2), and one
	// swapped for a symlink to a regular file outside the root is followed by
	// os.DirFS and passes this check. Only a swap to a directory or device is
	// caught here. The threat model is a crafted but static scan root; a root
	// someone mutates during the scan needs an os.Root-backed FS (tracked as a
	// follow-up).
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = &fs.PathError{Op: "open", Path: name, Err: ErrNotRegular}
		}
		return nil, err
	}
	return f, nil
}

// ReadFile reads name from fsys through Open, failing with *TooLargeError when
// the file holds more than limit bytes.
func ReadFile(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := Open(fsys, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if err := checkSize(f, limit); err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	data, err := ReadAll(f, limit)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", name, err)
	}
	return data, nil
}

// CopyFile streams name from fsys into w through Open, failing with
// *TooLargeError when the file holds more than limit bytes. For inputs that
// must be materialised on disk rather than held in memory.
func CopyFile(w io.Writer, fsys fs.FS, name string, limit int64) error {
	f, err := Open(fsys, name)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := checkSize(f, limit); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	if _, err := io.Copy(w, LimitReader(f, limit)); err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	return nil
}

// Exists reports whether name resolves inside fsys (see Resolve) to an
// existing entry of any type.
func Exists(fsys fs.FS, name string) bool {
	p, err := Resolve(fsys, name)
	if err != nil {
		return false
	}
	_, err = fs.Lstat(fsys, p)
	return err == nil
}

// checkSize rejects a file whose reported size already exceeds limit, before
// reading any of it. The bounded read stays the authority: /proc-style files
// report size 0 and a file can grow after the stat.
func checkSize(f fs.File, limit int64) error {
	st, err := f.Stat()
	if err != nil {
		return nil // the bounded read decides
	}
	if st.Size() > limit {
		return &TooLargeError{Limit: limit}
	}
	return nil
}
