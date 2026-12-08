// ABOUTME: Tests the container planner's resource and transport guarantees against real images:
// ABOUTME: deterministic $TMPDIR blob cleanup, https-only registry pulls, and --require-digest.
package container

import (
	"context"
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

// TestPlan_CloseRemovesImageBlob guards CRA Annex I audit finding A1-06: the
// unpacked image blob scalibr stages in $TMPDIR must be released by the
// plan's Close hook, not left to a garbage-collection finaliser.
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

// TestPlan_RegistryHTTPSOnlyByDefault guards audit finding A1-19: a loopback
// registry (go-containerregistry would use plain http for it) must not be
// pulled over cleartext unless the operator opts in.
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
