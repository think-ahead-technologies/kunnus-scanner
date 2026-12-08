// ABOUTME: Tests for RootFS, the confined scan-root filesystem every mode hands to scalibr and kunnus's readers.
// ABOUTME: Unix-only: builds real symlinks and FIFOs to pin chroot-style link resolution and special-file refusal.

//go:build unix

package safeio

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// decoyRoot builds a scan root whose etc/os-release is an absolute symlink to
// a path that exists on the host too, with different content at each end. The
// host file is the decoy; the root holds the genuine file at the same path.
// Reading "ID=rootfs" proves the link resolved inside the root, "ID=decoy" that
// it escaped to the host.
func decoyRoot(t *testing.T) (root, hostTarget string) {
	t.Helper()
	hostDir := t.TempDir()
	hostTarget = filepath.Join(hostDir, "os-release")
	mustWrite(t, hostTarget, "ID=decoy\n")

	root = t.TempDir()
	mustWrite(t, filepath.Join(root, hostTarget), "ID=rootfs\n")
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, hostTarget, filepath.Join(root, "etc/os-release"))
	return root, hostTarget
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func openRootFS(t *testing.T, dir string) *RootFS {
	t.Helper()
	r, err := OpenRoot(dir)
	if err != nil {
		t.Fatalf("OpenRoot(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestRootFS_AbsoluteSymlinkResolvesInsideRoot(t *testing.T) {
	root, _ := decoyRoot(t)
	r := openRootFS(t, root)

	got, err := fs.ReadFile(r, "etc/os-release")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(got) != "ID=rootfs\n" {
		t.Errorf("etc/os-release = %q; the absolute link must resolve inside the scan root, not on the host", got)
	}

	fi, err := fs.Stat(r, "etc/os-release")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if fi.Size() != int64(len("ID=rootfs\n")) {
		t.Errorf("Stat size = %d; Stat must describe the in-root target", fi.Size())
	}
}

func TestRootFS_DirectorySymlinkResolvesInsideRoot(t *testing.T) {
	hostDir := t.TempDir()
	mustWrite(t, filepath.Join(hostDir, "secret"), "HOST")

	root := t.TempDir()
	mustWrite(t, filepath.Join(root, hostDir, "inroot"), "ROOT")
	mustSymlink(t, hostDir, filepath.Join(root, "linkdir"))
	r := openRootFS(t, root)

	entries, err := fs.ReadDir(r, "linkdir")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, ",") != "inroot" {
		t.Errorf("ReadDir(linkdir) = %v; want the in-root directory's entries [inroot]", names)
	}
	if _, err := fs.ReadFile(r, "linkdir/secret"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadFile(linkdir/secret) err = %v; want fs.ErrNotExist (host file must be unreachable)", err)
	}
}

func TestRootFS_RelativeEscapeIsClampedAtRoot(t *testing.T) {
	hostDir := t.TempDir()
	mustWrite(t, filepath.Join(hostDir, "secret"), "HOST")
	root := t.TempDir()
	rel, err := filepath.Rel(root, filepath.Join(hostDir, "secret"))
	if err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, rel, filepath.Join(root, "escape"))
	mustSymlink(t, strings.Repeat("../", 40)+"etc/passwd", filepath.Join(root, "dotdot"))
	r := openRootFS(t, root)

	for _, name := range []string{"escape", "dotdot"} {
		if b, err := fs.ReadFile(r, name); err == nil {
			t.Errorf("ReadFile(%s) = %q; want an error, the target lies outside the root", name, b)
		}
	}
}

func TestRootFS_DirectoriesOpenAndList(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "a/b.txt"), "x")
	r := openRootFS(t, root)

	f, err := r.Open("a")
	if err != nil {
		t.Fatalf("Open(dir): %v", err)
	}
	defer func() { _ = f.Close() }()
	rd, ok := f.(fs.ReadDirFile)
	if !ok {
		t.Fatalf("Open(dir) returned %T, which is not an fs.ReadDirFile; fs.WalkDir needs it", f)
	}
	entries, err := rd.ReadDir(-1)
	if err != nil || len(entries) != 1 || entries[0].Name() != "b.txt" {
		t.Errorf("ReadDir via handle = %v, %v; want [b.txt]", entries, err)
	}
}

func TestRootFS_OpenedFilesSupportReaderAt(t *testing.T) {
	// scalibr's FS contract: opened files MUST implement io.ReaderAt.
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "f"), "hello")
	r := openRootFS(t, root)

	f, err := r.Open("f")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ra, ok := f.(io.ReaderAt)
	if !ok {
		t.Fatalf("opened file %T does not implement io.ReaderAt", f)
	}
	buf := make([]byte, 3)
	if _, err := ra.ReadAt(buf, 2); err != nil || string(buf) != "llo" {
		t.Errorf("ReadAt = %q, %v", buf, err)
	}
}

func TestRootFS_FIFOIsRefusedWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	r := openRootFS(t, root)

	done := make(chan error, 1)
	go func() {
		f, err := r.Open("fifo")
		if err == nil {
			_ = f.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Errorf("Open(fifo) err = %v; want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open(fifo) blocked")
	}
}

func TestRootFS_DeviceSymlinkIsRefused(t *testing.T) {
	root := t.TempDir()
	mustSymlink(t, "/dev/zero", filepath.Join(root, "zero"))
	r := openRootFS(t, root)

	// /dev/zero resolves inside the root, where it does not exist.
	if _, err := r.Open("zero"); err == nil {
		t.Error("Open(zero) succeeded; a link to /dev/zero must not reach the host device")
	}
}

func TestRootFS_LstatAndReadLinkSeeTheLinkItself(t *testing.T) {
	root, hostTarget := decoyRoot(t)
	r := openRootFS(t, root)

	fi, err := r.Lstat("etc/os-release")
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if fi.Mode()&fs.ModeSymlink == 0 {
		t.Errorf("Lstat mode = %v; want a symlink", fi.Mode())
	}
	target, err := r.ReadLink("etc/os-release")
	if err != nil || target != hostTarget {
		t.Errorf("ReadLink = %q, %v; want %q", target, err, hostTarget)
	}
}

func TestRootFS_IntermediateAbsoluteLinkResolvesForLstat(t *testing.T) {
	// usr -> /realusr: Lstat("usr/lib/x") must look at <root>/realusr/lib/x.
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "realusr/lib/x"), "x")
	mustSymlink(t, "/realusr", filepath.Join(root, "usr"))
	r := openRootFS(t, root)

	if _, err := r.Lstat("usr/lib/x"); err != nil {
		t.Errorf("Lstat through an absolute directory link: %v", err)
	}
	if _, err := r.ReadLink("usr/lib/x"); err == nil {
		t.Error("ReadLink of a regular file must fail")
	}
}

func TestRootFS_ComposesWithSafeioOpen(t *testing.T) {
	// kunnus's own readers keep calling safeio.Open/ReadFile/Exists on the scan
	// root; over a RootFS that must stay correct (Resolve is idempotent on an
	// already-confined FS).
	root, _ := decoyRoot(t)
	r := openRootFS(t, root)

	got, err := ReadFile(r, "etc/os-release", 1<<10)
	if err != nil || string(got) != "ID=rootfs\n" {
		t.Errorf("safeio.ReadFile over RootFS = %q, %v", got, err)
	}
	if !Exists(r, "etc/os-release") {
		t.Error("safeio.Exists over RootFS = false")
	}
}

func TestRootFS_InvalidPaths(t *testing.T) {
	r := openRootFS(t, t.TempDir())
	for _, name := range []string{"/etc/passwd", "../x", "a/../b", ""} {
		if _, err := r.Open(name); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("Open(%q) err = %v; want fs.ErrInvalid", name, err)
		}
	}
}

func TestRootFS_ImplementsTheInterfacesScannersRelyOn(t *testing.T) {
	var r any = openRootFS(t, t.TempDir())
	if _, ok := r.(fs.ReadDirFS); !ok {
		t.Error("RootFS must implement fs.ReadDirFS (scalibr's FS interface)")
	}
	if _, ok := r.(fs.StatFS); !ok {
		t.Error("RootFS must implement fs.StatFS (scalibr's FS interface)")
	}
	if _, ok := r.(fs.ReadLinkFS); !ok {
		t.Error("RootFS must implement fs.ReadLinkFS so safeio's own resolution stays active over it")
	}
}

func TestRootFS_SymlinkedRootIsCanonicalisedOnce(t *testing.T) {
	// The root directory, its os.Root handle, the metadata FS and the
	// ScanRoot.Path scalibr receives must all name one directory, even when
	// the path given is itself a symlink.
	target := t.TempDir()
	mustWrite(t, filepath.Join(target, "etc/os-release"), "ID=real\n")
	link := filepath.Join(t.TempDir(), "rootlink")
	mustSymlink(t, target, link)

	r := openRootFS(t, link)
	want, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	if r.Dir() != want {
		t.Errorf("Dir() = %q; want the canonical root %q", r.Dir(), want)
	}
	if got, err := fs.ReadFile(r, "etc/os-release"); err != nil || string(got) != "ID=real\n" {
		t.Errorf("ReadFile through a symlinked root = %q, %v", got, err)
	}
}

func TestRootFS_RelativeRootBecomesAbsolute(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("sub", 0o755); err != nil {
		t.Fatal(err)
	}
	r := openRootFS(t, "sub")
	if !filepath.IsAbs(r.Dir()) {
		t.Errorf("Dir() = %q; want an absolute path", r.Dir())
	}
}
