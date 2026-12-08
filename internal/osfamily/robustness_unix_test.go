// ABOUTME: Distro detection over a mounted rootfs: links resolve inside the root, a FIFO os-release cannot hang the scan.
// ABOUTME: Unix-only because it builds real symlinks and FIFOs (CRA A1-03).

//go:build unix

package osfamily

import (
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"
)

func writeRootFile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestLinuxOSRelease_AbsoluteSymlinkStaysInRootfs: `sbom os /mnt/rootfs` on a
// rootfs whose etc/os-release is the absolute link /usr/lib/os-release must
// report the rootfs's distro, never the scanning host's.
func TestLinuxOSRelease_AbsoluteSymlinkStaysInRootfs(t *testing.T) {
	root := t.TempDir()
	writeRootFile(t, root, "usr/lib/os-release", "ID=alpine\nVERSION_ID=3.20.1\n")
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/lib/os-release", filepath.Join(root, "etc/os-release")); err != nil {
		t.Fatal(err)
	}
	id, version, ok := LinuxOSRelease(os.DirFS(root))
	if !ok || id != "alpine" || version != "3.20.1" {
		t.Fatalf("LinuxOSRelease = %q %q %v, want the rootfs's alpine 3.20.1", id, version, ok)
	}
	if fams := LinuxDistroFamilies(os.DirFS(root)); !slices.Contains(fams, "alpine") {
		t.Errorf("LinuxDistroFamilies = %v, want alpine", fams)
	}
}

func TestLinuxOSRelease_FIFODoesNotBlock(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "etc/os-release"), 0o644); err != nil {
		t.Skipf("mkfifo unsupported here: %v", err)
	}
	done := make(chan bool, 1)
	go func() {
		_, _, ok := LinuxOSRelease(os.DirFS(root))
		done <- ok
	}()
	select {
	case ok := <-done:
		if ok {
			t.Error("a FIFO os-release must not yield a distro")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("LinuxOSRelease blocked on a FIFO")
	}
}

// TestLinuxDistroFamilies_FingerprintLinkCannotReachHost: a package-DB
// fingerprint path linked to an absolute location is checked inside the root.
func TestLinuxDistroFamilies_FingerprintLinkCannotReachHost(t *testing.T) {
	root := t.TempDir()
	host := t.TempDir()
	writeRootFile(t, host, "installed", "P:x\n")
	if err := os.MkdirAll(filepath.Join(root, "lib/apk"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The link target is an absolute host path; inside the root it does not exist.
	if err := os.Symlink(host, filepath.Join(root, "lib/apk/db")); err != nil {
		t.Fatal(err)
	}
	if fams := LinuxDistroFamilies(os.DirFS(root)); slices.Contains(fams, "alpine") {
		t.Errorf("LinuxDistroFamilies = %v: a host path satisfied an in-root fingerprint", fams)
	}
}
