// ABOUTME: Root-confinement tests that need real symlinks, FIFOs and /dev/zero (unix only).
// ABOUTME: Each case is one way a crafted scan root could break out or hang: host files via absolute links, FIFO hangs, device reads.

//go:build unix

package safeio

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestOpen_AbsoluteSymlinkResolvesInsideRoot(t *testing.T) {
	root, fsys := rootfs(t)
	// On a real system /usr/lib/os-release is the HOST's file. Inside a
	// mounted rootfs the link must mean the rootfs's own file.
	if err := os.Symlink("/usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	data, err := ReadFile(fsys, "etc/os-release", 1<<10)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(data) != "ID=rootfs\n" {
		t.Fatalf("got %q: the absolute link was resolved against the host, not the scan root", data)
	}
}

func TestOpen_RelativeAndDirectorySymlinksStayInsideRoot(t *testing.T) {
	root, fsys := rootfs(t)
	// Debian's own layout: etc/os-release -> ../usr/lib/os-release.
	if err := os.Symlink("../usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	// A directory link with an absolute target, plus ".." that tries to climb
	// above the root.
	if err := os.Symlink("/usr/lib", filepath.Join(root, "lib")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"etc/os-release", "lib/os-release"} {
		data, err := ReadFile(fsys, name, 1<<10)
		if err != nil || string(data) != "ID=rootfs\n" {
			t.Errorf("%s: got %q, %v", name, data, err)
		}
	}
	if err := os.Symlink("../../../../../../usr/lib/os-release", filepath.Join(root, "etc/climb")); err != nil {
		t.Fatal(err)
	}
	data, err := ReadFile(fsys, "etc/climb", 1<<10)
	if err != nil || string(data) != "ID=rootfs\n" {
		t.Errorf("'..' past the root must clamp at the root: got %q, %v", data, err)
	}
}

func TestOpen_SymlinkToDeviceIsRefused(t *testing.T) {
	root := t.TempDir()
	// A committed package-lock.json -> /dev/zero must not be read: resolved
	// inside the root, /dev/zero does not exist there.
	if err := os.Symlink("/dev/zero", filepath.Join(root, "package-lock.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(os.DirFS(root), "package-lock.json", 1<<20); err == nil {
		t.Fatal("want an error for a symlink to /dev/zero")
	}
	// A relative link that reaches a device inside the root is refused as a
	// non-regular file. Build a dev/zero inside the root as a symlink to the
	// host device: resolving stays in the root and ends at a symlink to an
	// absolute path, which re-anchors at the root and does not exist.
	if err := os.Mkdir(filepath.Join(root, "dev"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(root, "dev/zero")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(os.DirFS(root), "dev/zero", 1<<20); err == nil {
		t.Fatal("want an error for dev/zero inside the root")
	}
}

func TestOpen_FIFOIsRefusedWithoutBlocking(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "etc/os-release"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadFile(os.DirFS(root), "etc/os-release", 1<<10)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegular) {
			t.Fatalf("got %v, want ErrNotRegular", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFile blocked on a FIFO")
	}
}

func TestOpen_DirectoryAndLoop(t *testing.T) {
	root, fsys := rootfs(t)
	if _, err := Open(fsys, "etc"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: got %v, want ErrNotRegular", err)
	}
	if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a", filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(fsys, "a"); !errors.Is(err, ErrSymlinkLoop) {
		t.Errorf("loop: got %v, want ErrSymlinkLoop", err)
	}
	if _, err := Open(fsys, "/etc/passwd"); err == nil {
		t.Error("an invalid (absolute) fs path must be rejected")
	}
}

func TestExists(t *testing.T) {
	root, fsys := rootfs(t)
	if err := os.Symlink("/usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	if !Exists(fsys, "etc/os-release") || !Exists(fsys, "usr/lib") {
		t.Error("Exists must see entries reachable inside the root")
	}
	// The host has /etc/hostname or similar; the root does not.
	if err := os.Symlink("/etc", filepath.Join(root, "hostetc")); err != nil {
		t.Fatal(err)
	}
	if Exists(fsys, "hostetc/passwd") {
		t.Error("an absolute link must not reach the host's /etc")
	}
}
