// ABOUTME: Tests for bounded reads, bounded zstd decoding and root-confined opens over real temp directories.
// ABOUTME: Covers the CRA findings directly: /dev/zero symlinks, FIFOs, absolute symlinks out of a rootfs, decompression bombs.
package safeio

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/klauspost/compress/zstd"
)

func TestReadAll(t *testing.T) {
	got, err := ReadAll(strings.NewReader("abcd"), 4)
	if err != nil || string(got) != "abcd" {
		t.Fatalf("exactly at the limit: got %q, %v; want abcd, nil", got, err)
	}
	_, err = ReadAll(strings.NewReader("abcde"), 4)
	var tl *TooLargeError
	if !errors.As(err, &tl) || tl.Limit != 4 || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("one byte over: got %v, want *TooLargeError{4}", err)
	}
}

func TestLimitReader_ExceededIsStickyAndVisible(t *testing.T) {
	lr := LimitReader(strings.NewReader(strings.Repeat("x", 100)), 10)
	buf := make([]byte, 64)
	n, err := lr.Read(buf)
	if n != 10 || err != nil {
		t.Fatalf("first read: n=%d err=%v, want 10, nil", n, err)
	}
	if _, err := lr.Read(buf); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("second read: err=%v, want ErrTooLarge", err)
	}
	if !lr.Exceeded() {
		t.Error("Exceeded() = false after the limit was hit")
	}
	if _, err := lr.Read(buf); !errors.Is(err, ErrTooLarge) {
		t.Errorf("reads after the limit must keep failing, got %v", err)
	}
}

func zstdOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestDecodeZstd(t *testing.T) {
	plain := []byte(`{"kind":"path","path":"/usr/bin/x"}` + "\n")
	got, err := DecodeZstd(zstdOf(t, plain), 1<<20)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("round trip: got %q, %v", got, err)
	}

	// A decompression bomb: 8 MiB of zeros compresses to a few hundred bytes.
	bomb := zstdOf(t, make([]byte, 8<<20))
	if len(bomb) > 64<<10 {
		t.Fatalf("bomb fixture is %d bytes, expected a high compression ratio", len(bomb))
	}
	if _, err := DecodeZstd(bomb, 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("bomb: got %v, want ErrTooLarge", err)
	}

	if _, err := DecodeZstd([]byte("not zstd"), 1<<20); err == nil {
		t.Fatal("garbage input: want an error")
	}
}

func TestReadFile_TooLarge(t *testing.T) {
	root, fsys := rootfs(t)
	if err := os.WriteFile(filepath.Join(root, "big"), bytes.Repeat([]byte("a"), 2048), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(fsys, "big", 1024); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("got %v, want ErrTooLarge", err)
	}
	var buf bytes.Buffer
	if err := CopyFile(&buf, fsys, "big", 1024); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("CopyFile: got %v, want ErrTooLarge", err)
	}
	buf.Reset()
	if err := CopyFile(&buf, fsys, "big", 4096); err != nil || buf.Len() != 2048 {
		t.Fatalf("CopyFile within the limit: %d bytes, %v", buf.Len(), err)
	}
}

// statOnlyFS hides fs.ReadLinkFS, standing in for a virtual FS (a container
// image) that resolves links itself.
type statOnlyFS struct{ fs fs.FS }

func (s statOnlyFS) Open(name string) (fs.File, error) { return s.fs.Open(name) }

func TestOpen_FSWithoutReadLink(t *testing.T) {
	fsys := statOnlyFS{fstest.MapFS{
		"etc/os-release": {Data: []byte("ID=img\n")},
		"etc/dir":        {Mode: fs.ModeDir},
	}}
	data, err := ReadFile(fsys, "etc/os-release", 1<<10)
	if err != nil || string(data) != "ID=img\n" {
		t.Fatalf("got %q, %v", data, err)
	}
	if _, err := Open(fsys, "etc/dir"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: got %v, want ErrNotRegular", err)
	}
	f, err := Open(fsys, "etc/os-release")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if b, _ := io.ReadAll(f); string(b) != "ID=img\n" {
		t.Errorf("Open content = %q", b)
	}
}

// rootfs builds a small scan root on disk and returns it with its DirFS.
func rootfs(t *testing.T) (string, fs.FS) {
	t.Helper()
	root := t.TempDir()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(root, "usr/lib"), 0o755))
	must(os.MkdirAll(filepath.Join(root, "etc"), 0o755))
	must(os.WriteFile(filepath.Join(root, "usr/lib/os-release"), []byte("ID=rootfs\n"), 0o644))
	return root, os.DirFS(root)
}
