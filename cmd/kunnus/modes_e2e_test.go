// ABOUTME: Binary e2e for container mode's operational guarantees: deterministic
// ABOUTME: image-blob cleanup, https-only registry pulls, and a tarball root component
// ABOUTME: named by base name only (no local path).
package main_test

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// runKunnusEnv is runKunnus with extra environment variables (KEY=VALUE).
func runKunnusEnv(t *testing.T, env []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, kunnusBin, args...)
	cmd.Env = append(os.Environ(), env...)
	withCoverEnv(cmd)
	var out, errBuf strings.Builder
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return out.String(), errBuf.String(), err
}

// tempDirEnv points the child's os.TempDir at dir on every OS (TMPDIR on
// Unix, TMP/TEMP on Windows).
func tempDirEnv(dir string) []string {
	return []string{"TMPDIR=" + dir, "TMP=" + dir, "TEMP=" + dir}
}

func imageBlobsIn(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "image-blob-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// TestCLI_SBOM_Container_RemovesImageBlob: the unpacked image content
// scalibr stages as $TMPDIR/image-blob-* can be as large as the whole image
// and must not pile up in the temp directory. It must be gone when kunnus
// exits — after a successful scan and after scans that fail at planning or at
// output — removed by kunnus's own CleanUp call, never by scalibr's GC
// fallback (which logs "removed through cleanup function").
func TestCLI_SBOM_Container_RemovesImageBlob(t *testing.T) {
	tarPath := writeImageTarball(t, layerFromFiles(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.18.4\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.4-r2\nA:x86_64\no:musl\n",
	}))

	cases := []struct {
		name    string
		args    func(outDir string) []string
		wantErr bool
	}{
		{"success", func(outDir string) []string {
			return []string{"--output", filepath.Join(outDir, "sbom.json")}
		}, false},
		{"failure after the image is opened (planning)", func(outDir string) []string {
			return []string{"--enable", "no/such-plugin", "--output", filepath.Join(outDir, "sbom.json")}
		}, true},
		{"failure after the scan (output)", func(outDir string) []string {
			return []string{"--output", filepath.Join(outDir, "missing-dir", "sbom.json")}
		}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tmp := t.TempDir()
			args := append([]string{"--verbosity", "debug", "sbom", "container", "--source", "tarball"}, tc.args(t.TempDir())...)
			args = append(args, tarPath)
			stdout, stderr, err := runKunnusEnv(t, tempDirEnv(tmp), args...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v\nstdout:\n%s\nstderr:\n%s", err, tc.wantErr, stdout, stderr)
			}
			if got := imageBlobsIn(t, tmp); len(got) != 0 {
				t.Errorf("image blobs left in TMPDIR after exit: %v", got)
			}
			if strings.Contains(stderr, "removed through cleanup function") {
				t.Errorf("image blob was removed by scalibr's GC fallback, not by kunnus:\n%s", stderr)
			}
		})
	}
}

// TestCLI_SBOM_Container_RegistryTransport guards the registry transport
// policy through the real binary: a registry on a loopback address speaking
// plain http is refused by default (go-containerregistry alone would use
// cleartext for it), accepted with --insecure-registry, and --require-digest
// refuses a mutable tag while accepting a digest reference.
func TestCLI_SBOM_Container_RegistryTransport(t *testing.T) {
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")

	img, err := mutate.AppendLayers(empty.Image, layerFromFiles(t, map[string]string{
		"etc/os-release":       "ID=alpine\nVERSION_ID=3.18.4\n",
		"lib/apk/db/installed": "P:musl\nV:1.2.4-r2\nA:x86_64\no:musl\n",
	}))
	if err != nil {
		t.Fatal(err)
	}
	tagRef := host + "/kunnus/fixture:v1"
	ref, err := name.ParseReference(tagRef, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatalf("push fixture: %v", err)
	}
	digest, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	digestRef := host + "/kunnus/fixture@" + digest.String()

	scan := func(t *testing.T, flags ...string) (string, string, error) {
		t.Helper()
		outPath := filepath.Join(t.TempDir(), "sbom.json")
		args := append([]string{"sbom", "container", "--source", "remote", "--output", outPath}, flags...)
		_, stderr, err := runKunnusEnv(t, tempDirEnv(t.TempDir()), args...)
		return outPath, stderr, err
	}

	t.Run("plaintext refused by default", func(t *testing.T) {
		_, stderr, err := scan(t, tagRef)
		if err == nil {
			t.Fatal("pull from a plaintext registry succeeded without --insecure-registry")
		}
		if !strings.Contains(stderr, "--insecure-registry") {
			t.Errorf("error should point at --insecure-registry:\n%s", stderr)
		}
	})
	t.Run("insecure-registry opt-in", func(t *testing.T) {
		outPath, stderr, err := scan(t, "--insecure-registry", tagRef)
		if err != nil {
			t.Fatalf("pull with --insecure-registry: %v\n%s", err, stderr)
		}
		assertFixtureSBOM(t, outPath)
	})
	t.Run("require-digest refuses a tag", func(t *testing.T) {
		_, stderr, err := scan(t, "--insecure-registry", "--require-digest", tagRef)
		if err == nil || !strings.Contains(stderr, "--require-digest") {
			t.Fatalf("want a --require-digest refusal, got err=%v\n%s", err, stderr)
		}
	})
	t.Run("require-digest accepts a digest", func(t *testing.T) {
		outPath, stderr, err := scan(t, "--insecure-registry", "--require-digest", digestRef)
		if err != nil {
			t.Fatalf("digest reference with --require-digest: %v\n%s", err, stderr)
		}
		assertFixtureSBOM(t, outPath)
	})
}

// assertFixtureSBOM checks the SBOM the registry-transport fixture must
// produce: the apk package from the fixture layer's installed database, with
// its CPE and its layer attribution — the same assertions the tarball-based
// container e2e tests make, so a remote-path regression that writes an empty
// or incomplete SBOM cannot pass on exit status alone.
func assertFixtureSBOM(t *testing.T, outPath string) {
	t.Helper()
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read sbom: %v", err)
	}
	var doc struct {
		Components []struct {
			PURL       string `json:"purl"`
			CPE        string `json:"cpe"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("sbom is not valid JSON: %v", err)
	}
	found := false
	for _, c := range doc.Components {
		if !strings.Contains(c.PURL, "pkg:apk/alpine/musl@1.2.4-r2") {
			continue
		}
		found = true
		if !strings.Contains(c.CPE, "musl") {
			t.Errorf("musl component cpe = %q, want one naming musl", c.CPE)
		}
		idx := ""
		for _, p := range c.Properties {
			if p.Name == "kunnus:layer:index" {
				idx = p.Value
			}
		}
		if idx != "0" {
			t.Errorf("musl kunnus:layer:index = %q, want %q", idx, "0")
		}
	}
	if !found {
		t.Error("component pkg:apk/alpine/musl@1.2.4-r2 missing from the pulled image's SBOM")
	}
}

// TestCLI_SBOM_Container_TarballRootNameIsBaseName guards audit finding A1-18
// for container mode: the root component of a tarball scan must not carry the
// local path the operator typed (which leaks directory layout and user names).
func TestCLI_SBOM_Container_TarballRootNameIsBaseName(t *testing.T) {
	tarPath := writeImageTarball(t, layerFromFiles(t, map[string]string{
		"etc/os-release": "ID=alpine\nVERSION_ID=3.18.4\n",
	}))
	outPath := filepath.Join(t.TempDir(), "sbom.json")
	stdout, stderr, err := runKunnus(t, "sbom", "container", "--source", "tarball", "--output", outPath, tarPath)
	if err != nil {
		t.Fatalf("sbom container failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Metadata struct {
			Component struct {
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Metadata.Component.Name != "image.tar" {
		t.Errorf("root component name = %q, want image.tar", doc.Metadata.Component.Name)
	}
	if strings.Contains(string(data), filepath.Dir(tarPath)) {
		t.Errorf("SBOM contains the tarball's local directory %q", filepath.Dir(tarPath))
	}
}
