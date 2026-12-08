// ABOUTME: ownership.Scan over a mounted rootfs: links resolve inside the root, FIFOs and devices are never opened.
// ABOUTME: Unix-only because it builds real symlinks and FIFOs (CRA A1-03).

//go:build unix

package ownership

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestScan_AbsoluteSymlinkResolvesInsideRoot(t *testing.T) {
	root := t.TempDir()
	// The real database lives elsewhere in the image; lib/apk/db is an
	// absolute link to it, as some images lay out their state directories.
	write(t, filepath.Join(root, "usr/lib/apk/db/installed"), "P:busybox\nF:bin\nR:busybox\n")
	if err := os.MkdirAll(filepath.Join(root, "lib/apk"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/lib/apk/db", filepath.Join(root, "lib/apk/db")); err != nil {
		t.Fatal(err)
	}
	if got := Scan(os.DirFS(root)); !got.Owns("bin/busybox") {
		t.Error("an absolute link inside the rootfs must resolve against the rootfs, not the host")
	}
}

func TestScan_SpecialFilesAreNotOpened(t *testing.T) {
	root := t.TempDir()
	info := filepath.Join(root, "var/lib/dpkg/info")
	write(t, filepath.Join(info, "bash.list"), "/usr/bin/bash\n")
	// A FIFO .list would block the scan forever if opened.
	if err := syscall.Mkfifo(filepath.Join(info, "evil.list"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}
	// A device behind the apk database path would never reach EOF.
	if err := os.MkdirAll(filepath.Join(root, "lib/apk/db"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", filepath.Join(root, "lib/apk/db/installed")); err != nil {
		t.Fatal(err)
	}
	// A link to a host file outside the root.
	host := filepath.Join(t.TempDir(), "host.list")
	write(t, host, "/host/secret/path\n")
	if err := os.Symlink(host, filepath.Join(info, "host.list")); err != nil {
		t.Fatal(err)
	}

	done := make(chan Set, 1)
	go func() { done <- Scan(os.DirFS(root)) }()
	select {
	case got := <-done:
		if !got.Owns("usr/bin/bash") {
			t.Error("the regular .list beside the special files must still be read")
		}
		if got.Owns("host/secret/path") {
			t.Error("a .list symlinked to a host file was read")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Scan blocked on a FIFO or device")
	}
}
