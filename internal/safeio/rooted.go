// ABOUTME: Root-confined, regular-file-only opens over an fs.FS (CRA Annex I (2)(e),(f),(h),(j)).
// ABOUTME: Symlinks resolve inside the scan root — an absolute target means "from the root", never the host.
package safeio

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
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

// Resolve returns name with every symlink along it resolved inside fsys, the
// way a chroot at the scan root would: an absolute link target restarts at the
// root of fsys, and ".." never climbs above it. A mounted firmware image whose
// etc/os-release is a link to /usr/lib/os-release therefore resolves to the
// image's own file, not to the scanning host's.
//
// When fsys cannot report symlinks (it does not implement fs.ReadLinkFS — a
// container image's chain-layer FS, which resolves links inside the image
// itself), name is returned unchanged.
func Resolve(fsys fs.FS, name string) (string, error) {
	if !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "resolve", Path: name, Err: fs.ErrInvalid}
	}
	if _, ok := fsys.(fs.ReadLinkFS); !ok {
		return name, nil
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
		if strings.HasPrefix(target, "/") {
			resolved = "." // absolute: re-anchor at the scan root, not the host root
		}
		pending = append(strings.Split(target, "/"), pending...)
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
	fi, err := fs.Lstat(fsys, p) // p is link-free when fsys reports links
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
	// Re-check on the open handle: the entry could have been swapped between
	// the metadata check and the open.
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
	_, err = fs.Stat(fsys, p)
	return err == nil
}
