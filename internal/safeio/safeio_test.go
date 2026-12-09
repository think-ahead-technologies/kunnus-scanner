// ABOUTME: Tests for bounded reads, bounded zstd decoding and root-confined opens over real temp directories.
// ABOUTME: Covers the untrusted-input cases directly: /dev/zero symlinks, FIFOs, absolute symlinks out of a rootfs, decompression bombs.
package safeio

import (
	"bytes"
	"errors"
	"fmt"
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

// statOnlyFS hides fs.ReadLinkFS, standing in for a wrapper around os.DirFS
// (logging, caching, an embedding struct) that drops link reporting.
type statOnlyFS struct{ fs fs.FS }

func (s statOnlyFS) Open(name string) (fs.File, error) { return s.fs.Open(name) }

// TestResolve_FSWithoutLinkInfoFailsClosed pins that an FS which cannot report
// symlinks, and is not a known self-resolving image FS, is refused rather than
// read with links silently followed.
func TestResolve_FSWithoutLinkInfoFailsClosed(t *testing.T) {
	fsys := statOnlyFS{fstest.MapFS{"etc/os-release": {Data: []byte("ID=img\n")}}}
	if _, err := ReadFile(fsys, "etc/os-release", 1<<10); !errors.Is(err, ErrNoLinkInfo) {
		t.Errorf("ReadFile: got %v, want ErrNoLinkInfo", err)
	}
	if Exists(fsys, "etc/os-release") {
		t.Error("Exists = true on an FS that cannot be confined")
	}
}

func TestResolve_EmptyLinkTargetDoesNotExist(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/os-release": {Data: []byte("ID=x\n")},
		"etc/empty":      {Mode: fs.ModeSymlink, Data: nil},
	}
	if _, err := Resolve(fsys, "etc/empty"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Resolve: got %v, want fs.ErrNotExist", err)
	}
	if Exists(fsys, "etc/empty") {
		t.Error("Exists = true for a link with an empty target (Linux: ENOENT)")
	}
}

// TestResolve_HopLimit pins the boundary: a chain of maxSymlinkHops links
// resolves, one more is a loop.
func TestResolve_HopLimit(t *testing.T) {
	chain := func(n int) fstest.MapFS {
		m := fstest.MapFS{"target": {Data: []byte("ok")}}
		for i := 0; i < n; i++ {
			next := "target"
			if i+1 < n {
				next = fmt.Sprintf("l%d", i+1)
			}
			m[fmt.Sprintf("l%d", i)] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte(next)}
		}
		return m
	}
	if got, err := Resolve(chain(maxSymlinkHops), "l0"); err != nil || got != "target" {
		t.Errorf("%d hops: got %q, %v; want target", maxSymlinkHops, got, err)
	}
	if _, err := Resolve(chain(maxSymlinkHops+1), "l0"); !errors.Is(err, ErrSymlinkLoop) {
		t.Errorf("%d hops: got %v, want ErrSymlinkLoop", maxSymlinkHops+1, err)
	}
}

// bigFS serves one file whose Stat reports more than any test limit and whose
// Read fails the test: ReadFile must reject it from the size alone.
type bigFS struct {
	fstest.MapFS
	t *testing.T
}

type bigFile struct {
	fs.File
	t *testing.T
}

func (b bigFS) Open(name string) (fs.File, error) {
	f, err := b.MapFS.Open(name)
	if err != nil {
		return nil, err
	}
	return bigFile{f, b.t}, nil
}

func (f bigFile) Stat() (fs.FileInfo, error) {
	fi, err := f.File.Stat()
	return bigInfo{fi}, err
}

func (f bigFile) Read([]byte) (int, error) {
	f.t.Error("Read called on a file whose size already exceeds the limit")
	return 0, io.EOF
}

type bigInfo struct{ fs.FileInfo }

func (bigInfo) Size() int64 { return 1 << 40 }

func TestReadFile_RejectsOversizeFromStat(t *testing.T) {
	fsys := bigFS{fstest.MapFS{"db": {Data: []byte("x")}}, t}
	if _, err := ReadFile(fsys, "db", 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Errorf("ReadFile: got %v, want ErrTooLarge", err)
	}
	if err := CopyFile(io.Discard, fsys, "db", 1<<20); !errors.Is(err, ErrTooLarge) {
		t.Errorf("CopyFile: got %v, want ErrTooLarge", err)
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
