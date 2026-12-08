// ABOUTME: Tests that safeio reads a real scalibr container-image FS, the one FS allowed to report no symlinks.
// ABOUTME: Guards the explicit opt-out in resolvesLinksItself against a scalibr upgrade changing the image FS type.
package safeio

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	scalibrimage "github.com/google/osv-scalibr/artifact/image/layerscanning/image"
)

func TestOpen_ContainerImageFS(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, h := range []*tar.Header{
		{Name: "etc/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "usr/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "usr/lib/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "etc/os-release", Typeflag: tar.TypeSymlink, Linkname: "/usr/lib/os-release"},
	} {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	content := []byte("ID=img\n")
	if err := tw.WriteHeader(&tar.Header{Name: "usr/lib/os-release", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	v1img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	img, err := scalibrimage.FromV1Image(v1img, &scalibrimage.Config{MaxFileBytes: 1 << 20, MaxSymlinkDepth: 5})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = img.CleanUp() }()
	fsys := img.FS()

	if !resolvesLinksItself(fsys) {
		t.Fatalf("scalibr image FS %T is no longer recognised by resolvesLinksItself; container scans would read nothing", fsys)
	}
	data, err := ReadFile(fsys, "etc/os-release", 1<<10)
	if err != nil || string(data) != "ID=img\n" {
		t.Errorf("ReadFile through an in-image link: got %q, %v", data, err)
	}
	if _, err := Open(fsys, "usr/lib"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: got %v, want ErrNotRegular", err)
	}
	if !Exists(fsys, "etc/os-release") {
		t.Error("Exists(etc/os-release) = false")
	}
}
