// ABOUTME: Binary e2e for os and container mode: language components in OS
// ABOUTME: SBOMs, os-release and tarball root component naming, deterministic image-blob cleanup, and https-only registry pulls.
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
	"runtime"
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

// buildLinuxGoBinary compiles a tiny standalone Go program for linux/amd64 and
// returns its bytes. Built from source in the test rather than checked in, so
// the fixture is a genuine Go binary carrying real build info.
func buildLinuxGoBinary(t *testing.T) []byte {
	t.Helper()
	src := t.TempDir()
	writeFile(t, filepath.Join(src, "go.mod"), "module example.com/kunnushello\n\ngo 1.21\n")
	writeFile(t, filepath.Join(src, "main.go"), "package main\n\nimport \"fmt\"\n\nfunc main() { fmt.Println(\"hello\") }\n")
	out := filepath.Join(t.TempDir(), "hello")
	cmd := exec.Command("go", "build", "-trimpath", "-o", out, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0", "GOWORK=off", "GOFLAGS=")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build Go fixture binary: %v\n%s", err, b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestCLI_SBOM_OS_GoBinaryAndOSReleaseRoot: a Go binary installed outside the
// package manager (usr/local/bin) must appear in the OS SBOM by default,
// without --enable go/binary; running only package-DB extractors would
// silently miss it with exit 0. It also covers the root operating-system
// component: the distro from etc/os-release (alpine@3.18.4), not the scan
// directory name.
func TestCLI_SBOM_OS_GoBinaryAndOSReleaseRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scanroot")
	alpine := filepath.Join(moduleRoot(t), "testdata", "osfamilies", "alpine")
	copyFixture(t, filepath.Join(alpine, "etc", "os-release"), filepath.Join(root, "etc", "os-release"))
	copyFixture(t, filepath.Join(alpine, "lib", "apk", "db", "installed"), filepath.Join(root, "lib", "apk", "db", "installed"))
	// scalibr picks executables by the x bit, which Windows file modes never
	// carry; there it relies on the extension, as for any real .exe.
	binName := "kunnushello"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	bin := filepath.Join(root, "usr", "local", "bin", binName)
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, buildLinuxGoBinary(t), 0o755); err != nil {
		t.Fatal(err)
	}

	outPath := filepath.Join(t.TempDir(), "sbom.json")
	stdout, stderr, err := runKunnus(t, "sbom", "os", "--target-os", "linux", "--output", outPath, root)
	if err != nil {
		t.Fatalf("sbom os failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read sbom: %v", err)
	}
	var doc struct {
		Metadata struct {
			Component struct {
				Type    string `json:"type"`
				Name    string `json:"name"`
				Version string `json:"version"`
			} `json:"component"`
		} `json:"metadata"`
		Components []struct {
			PURL string `json:"purl"`
		} `json:"components"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("sbom is not valid JSON: %v", err)
	}

	var golang []string
	apk := false
	for _, c := range doc.Components {
		if strings.HasPrefix(c.PURL, "pkg:golang/") {
			golang = append(golang, c.PURL)
		}
		if strings.HasPrefix(c.PURL, "pkg:apk/") {
			apk = true
		}
	}
	if !hasPrefix(golang, "pkg:golang/example.com/kunnushello") {
		t.Errorf("Go binary's main module missing from OS SBOM; pkg:golang components: %v", golang)
	}
	if !hasPrefix(golang, "pkg:golang/go@") {
		t.Errorf("Go binary toolchain (stdlib) component missing from OS SBOM; pkg:golang components: %v", golang)
	}
	if !apk {
		t.Error("apk packages missing: language extractors must add to the OS set, not replace it")
	}

	c := doc.Metadata.Component
	if c.Type != "operating-system" || c.Name != "alpine" || c.Version != "3.18.4" {
		t.Errorf("root component = %s %q@%q, want operating-system alpine@3.18.4 (from os-release, not the dir name)", c.Type, c.Name, c.Version)
	}
}

func hasPrefix(list []string, prefix string) bool {
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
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

// TestCLI_SBOM_Container_TarballRootNameIsBaseName: the root component of a
// tarball scan must not carry the local path the operator typed (which leaks
// directory layout and user names).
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
