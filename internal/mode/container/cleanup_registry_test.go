// ABOUTME: Tests the container planner's resource and transport guarantees against real images:
// ABOUTME: deterministic $TMPDIR blob cleanup, https-only registry pulls, and --require-digest.
package container

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/think-ahead/kunnus-scanner/internal/mode"
)

// isolatedTempDir points os.TempDir (and so scalibr's image-blob staging) at
// a fresh directory for the test, so blob counts are not polluted by anything
// else on the machine.
func isolatedTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir) // Unix
	t.Setenv("TMP", dir)    // Windows
	t.Setenv("TEMP", dir)
	return dir
}

func imageBlobs(t *testing.T, dir string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "image-blob-*"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func randomImage(t *testing.T) v1.Image {
	t.Helper()
	img, err := random.Image(256, 2)
	if err != nil {
		t.Fatalf("random.Image: %v", err)
	}
	return img
}

// writeTarball saves img as a docker-save tarball in its own directory
// (outside the isolated TMPDIR) and returns the path.
func writeTarball(t *testing.T, img v1.Image) string {
	t.Helper()
	ref, err := name.ParseReference("kunnus-fixture:latest")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(p, ref, img); err != nil {
		t.Fatalf("WriteToFile: %v", err)
	}
	return p
}

// startPlaintextRegistry runs go-containerregistry's in-memory registry over
// plain http on 127.0.0.1 — exactly the kind of host (loopback, like RFC 1918
// and localhost) that go-containerregistry would talk cleartext to by default —
// pushes img to it, and returns the tag reference and the digest reference.
func startPlaintextRegistry(t *testing.T, img v1.Image) (tagRef, digestRef string) {
	t.Helper()
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")

	tagRef = host + "/kunnus/fixture:v1"
	ref, err := name.ParseReference(tagRef, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(ref, img); err != nil {
		t.Fatalf("push fixture image: %v", err)
	}
	d, err := img.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return tagRef, host + "/kunnus/fixture@" + d.String()
}

// TestPlan_CloseRemovesImageBlob guards that the unpacked image blob scalibr
// stages in $TMPDIR is released by the plan's Close hook, not left to a
// garbage-collection finaliser.
func TestPlan_CloseRemovesImageBlob(t *testing.T) {
	tarPath := writeTarball(t, randomImage(t))
	tmp := isolatedTempDir(t)

	plan, err := New().Plan(context.Background(), tarPath, mode.Overrides{Source: string(SourceTarball)})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if got := imageBlobs(t, tmp); len(got) != 1 {
		t.Fatalf("after Plan: image blobs in TMPDIR = %v, want exactly one", got)
	}
	if plan.Close == nil {
		t.Fatal("container Plan.Close is nil; the image blob would only be removed by GC")
	}
	if err := plan.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := imageBlobs(t, tmp); len(got) != 0 {
		t.Errorf("after Close: image blobs left in TMPDIR: %v", got)
	}
}

// TestPlan_ConfigErrorReleasesImageBlob covers the failure path after the
// image is opened: no Plan reaches the runner, so Plan itself must clean up.
func TestPlan_ConfigErrorReleasesImageBlob(t *testing.T) {
	tarPath := writeTarball(t, randomImage(t))
	tmp := isolatedTempDir(t)

	_, err := New().Plan(context.Background(), tarPath, mode.Overrides{
		Source:        string(SourceTarball),
		EnablePlugins: []string{"no/such-plugin"},
	})
	if err == nil {
		t.Fatal("want an error for an unknown plugin")
	}
	if got := imageBlobs(t, tmp); len(got) != 0 {
		t.Errorf("after failed Plan: image blobs left in TMPDIR: %v", got)
	}
}

func TestRootComponentName(t *testing.T) {
	cases := []struct {
		target string
		src    Source
		want   string
	}{
		// A tarball path is local: only its base name may reach the SBOM.
		{filepath.Join("home", "alice", "builds", "app.tar"), SourceTarball, "app.tar"},
		{"app.tar", SourceTarball, "app.tar"},
		// A registry or docker reference is a public identity and stays whole.
		{"ghcr.io/acme/app:v1.2.3", SourceRemote, "ghcr.io/acme/app:v1.2.3"},
		{"myimage:dev", SourceDocker, "myimage:dev"},
	}
	for _, tc := range cases {
		if got := rootComponentName(tc.target, tc.src); got != tc.want {
			t.Errorf("rootComponentName(%q, %q) = %q, want %q", tc.target, tc.src, got, tc.want)
		}
	}
}

func TestPlan_TarballRootComponentIsBaseName(t *testing.T) {
	tarPath := writeTarball(t, randomImage(t))
	isolatedTempDir(t)

	plan, err := New().Plan(context.Background(), tarPath, mode.Overrides{Source: string(SourceTarball)})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	t.Cleanup(func() { _ = plan.Close() })
	if plan.Component.Name != "image.tar" {
		t.Errorf("root component name = %q, want the tarball's base name image.tar (not %q)", plan.Component.Name, tarPath)
	}
}

// TestPlan_RegistryHTTPSOnlyByDefault guards that a loopback registry
// (go-containerregistry would use plain http for it) is not pulled over
// cleartext unless the operator opts in.
func TestPlan_RegistryHTTPSOnlyByDefault(t *testing.T) {
	tagRef, _ := startPlaintextRegistry(t, randomImage(t))
	tmp := isolatedTempDir(t)

	_, err := New().Plan(context.Background(), tagRef, mode.Overrides{Source: string(SourceRemote)})
	if err == nil {
		t.Fatal("pull from a plaintext-only registry succeeded without --insecure-registry")
	}
	if !strings.Contains(err.Error(), "--insecure-registry") {
		t.Errorf("error should point at --insecure-registry, got: %v", err)
	}
	if got := imageBlobs(t, tmp); len(got) != 0 {
		t.Errorf("image blobs left in TMPDIR after a refused pull: %v", got)
	}
}

func TestPlan_InsecureRegistryOptIn(t *testing.T) {
	tagRef, _ := startPlaintextRegistry(t, randomImage(t))
	tmp := isolatedTempDir(t)

	plan, err := New().Plan(context.Background(), tagRef, mode.Overrides{
		Source:           string(SourceRemote),
		InsecureRegistry: true,
	})
	if err != nil {
		t.Fatalf("Plan with InsecureRegistry: %v", err)
	}
	if plan.Image == nil {
		t.Fatal("Plan.Image is nil after a successful pull")
	}
	// The registry reference stays the root component's name verbatim.
	if plan.Component.Name != tagRef {
		t.Errorf("root component name = %q, want %q", plan.Component.Name, tagRef)
	}
	if err := plan.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if got := imageBlobs(t, tmp); len(got) != 0 {
		t.Errorf("after Close: image blobs left in TMPDIR: %v", got)
	}
}

func TestPlan_RequireDigest(t *testing.T) {
	tagRef, digestRef := startPlaintextRegistry(t, randomImage(t))
	isolatedTempDir(t)

	// A tag is mutable: refused before any network access.
	_, err := New().Plan(context.Background(), tagRef, mode.Overrides{
		Source:           string(SourceRemote),
		InsecureRegistry: true,
		RequireDigest:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "--require-digest") {
		t.Fatalf("tag reference with RequireDigest: err = %v, want a --require-digest refusal", err)
	}

	// A digest reference is pinned and pulls.
	plan, err := New().Plan(context.Background(), digestRef, mode.Overrides{
		Source:           string(SourceRemote),
		InsecureRegistry: true,
		RequireDigest:    true,
	})
	if err != nil {
		t.Fatalf("digest reference with RequireDigest: %v", err)
	}
	_ = plan.Close()
}

func TestRequireDigest_IgnoresLocalSources(t *testing.T) {
	// A tarball is a local file; --require-digest governs registry pulls only.
	tarPath := writeTarball(t, randomImage(t))
	isolatedTempDir(t)

	plan, err := New().Plan(context.Background(), tarPath, mode.Overrides{RequireDigest: true})
	if err != nil {
		t.Fatalf("tarball with RequireDigest: %v", err)
	}
	_ = plan.Close()
}

func TestHTTPSOnlyRefusesOtherSchemes(t *testing.T) {
	req := httptest.NewRequest("GET", "ftp://example.com/x", nil)
	if _, err := (httpsOnly{next: nil}).RoundTrip(req); err == nil {
		t.Error("httpsOnly must refuse a non-http(s) scheme")
	}
}

// TestPlan_HTTPSPrefixReference guards that a URL-style https:// image
// reference is accepted again: the scheme is stripped before parsing, and the
// normalized reference is what the --require-digest check and the pull see.
// http:// stays a parse error so plain HTTP still needs --insecure-registry.
func TestPlan_HTTPSPrefixReference(t *testing.T) {
	tagRef, digestRef := startPlaintextRegistry(t, randomImage(t))
	isolatedTempDir(t)

	// https:// tag: pulls with the insecure opt-in.
	plan, err := New().Plan(context.Background(), "https://"+tagRef, mode.Overrides{
		Source:           string(SourceRemote),
		InsecureRegistry: true,
	})
	if err != nil {
		t.Fatalf("https:// tag reference with InsecureRegistry: %v", err)
	}
	if plan.Component.Name != tagRef {
		t.Errorf("root component name = %q, want the normalized reference %q", plan.Component.Name, tagRef)
	}
	_ = plan.Close()

	// https:// tag with --require-digest: refused by the digest check, not by
	// the parser.
	_, err = New().Plan(context.Background(), "https://"+tagRef, mode.Overrides{
		Source:           string(SourceRemote),
		InsecureRegistry: true,
		RequireDigest:    true,
	})
	if err == nil || !strings.Contains(err.Error(), "--require-digest") {
		t.Fatalf("https:// tag with RequireDigest: err = %v, want a --require-digest refusal", err)
	}

	// https:// digest: accepted.
	plan, err = New().Plan(context.Background(), "https://"+digestRef, mode.Overrides{
		Source:           string(SourceRemote),
		InsecureRegistry: true,
		RequireDigest:    true,
	})
	if err != nil {
		t.Fatalf("https:// digest reference with RequireDigest: %v", err)
	}
	_ = plan.Close()

	// http:// is not stripped: still a parse error even with the opt-in.
	_, err = New().Plan(context.Background(), "http://"+tagRef, mode.Overrides{
		Source:           string(SourceRemote),
		InsecureRegistry: true,
	})
	if err == nil {
		t.Fatal("http:// reference must stay a parse error; plain HTTP requires dropping the scheme and passing --insecure-registry")
	}
}

// stubImage/stubLayer are minimal v1.Image/v1.Layer fakes for verifyLayers.
type stubLayer struct {
	openErr error
	readErr error
}

func (l stubLayer) Digest() (v1.Hash, error)            { return v1.Hash{}, nil }
func (l stubLayer) DiffID() (v1.Hash, error)            { return v1.Hash{}, nil }
func (l stubLayer) Size() (int64, error)                { return 0, nil }
func (l stubLayer) MediaType() (types.MediaType, error) { return "", nil }
func (l stubLayer) Uncompressed() (io.ReadCloser, error) {
	return nil, errors.New("unimplemented")
}
func (l stubLayer) Compressed() (io.ReadCloser, error) {
	if l.openErr != nil {
		return nil, l.openErr
	}
	return &stubBlob{readErr: l.readErr}, nil
}

type stubBlob struct{ readErr error }

func (b *stubBlob) Read(p []byte) (int, error) {
	if b.readErr != nil {
		return 0, b.readErr
	}
	return 0, io.EOF
}
func (b *stubBlob) Close() error { return nil }

type stubImage struct{ layers []v1.Layer }

func (s stubImage) Layers() ([]v1.Layer, error)             { return s.layers, nil }
func (s stubImage) MediaType() (types.MediaType, error)     { return "", nil }
func (s stubImage) Size() (int64, error)                    { return 0, nil }
func (s stubImage) ConfigName() (v1.Hash, error)            { return v1.Hash{}, nil }
func (s stubImage) ConfigFile() (*v1.ConfigFile, error)     { return nil, nil }
func (s stubImage) RawConfigFile() ([]byte, error)          { return nil, nil }
func (s stubImage) Digest() (v1.Hash, error)                { return v1.Hash{}, nil }
func (s stubImage) Manifest() (*v1.Manifest, error)         { return nil, nil }
func (s stubImage) RawManifest() ([]byte, error)            { return nil, nil }
func (s stubImage) LayerByDigest(v1.Hash) (v1.Layer, error) { return nil, nil }
func (s stubImage) LayerByDiffID(v1.Hash) (v1.Layer, error) { return nil, nil }

// TestVerifyLayers guards the --require-digest layer guarantee: every layer's
// blob stream is drained to EOF through the verifying reader, so a blob that
// fails to open or whose stream errors mid-read fails the plan.
func TestVerifyLayers(t *testing.T) {
	if err := verifyLayers(stubImage{layers: []v1.Layer{stubLayer{}}}); err != nil {
		t.Errorf("verifyLayers on a readable blob: %v", err)
	}
	if err := verifyLayers(stubImage{layers: []v1.Layer{stubLayer{openErr: errors.New("blob gone")}}}); err == nil {
		t.Error("verifyLayers must fail when a layer blob cannot be opened")
	}
	if err := verifyLayers(stubImage{layers: []v1.Layer{stubLayer{readErr: errors.New("checksum mismatch")}}}); err == nil {
		t.Error("verifyLayers must fail when a layer stream errors before EOF (digest check never ran)")
	}
}
