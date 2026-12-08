// ABOUTME: Tests the container planner's resource guarantees against real images:
// ABOUTME: deterministic $TMPDIR blob cleanup on success and on planning failure.
package container

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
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
