// ABOUTME: Binary e2e: a scan aborted mid-planning (--timeout, Ctrl-C) leaves nothing behind in $TMPDIR.
// ABOUTME: Unix-only: the planner still holds its temp file open at exit, which Windows refuses to delete.

//go:build unix

package main_test

import (
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// stallingRegistry serves go-containerregistry's in-memory registry over
// plain http on loopback with one image pushed, except that a pull of the
// image's layer sends the first bytes and then hangs. A scan of the returned
// reference is therefore stuck mid-way through staging the image in $TMPDIR
// for as long as the test wants.
func stallingRegistry(t *testing.T) string {
	t.Helper()
	img, err := random.Image(1<<20, 1)
	if err != nil {
		t.Fatalf("random.Image: %v", err)
	}
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	layerDigest, err := layers[0].Digest()
	if err != nil {
		t.Fatal(err)
	}
	layerSize, err := layers[0].Size()
	if err != nil {
		t.Fatal(err)
	}
	// The first bytes of the real layer: a tar header and the start of its
	// file, so the reader is mid-entry when the stream stops. (Zero bytes
	// would read as the tar end-of-archive marker and end the layer cleanly.)
	rc, err := layers[0].Compressed()
	if err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 64<<10)
	if _, err := io.ReadFull(rc, head); err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()

	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	stall := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/blobs/"+layerDigest.String()) {
			w.Header().Set("Content-Length", strconv.FormatInt(layerSize, 10))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(head)
			w.(http.Flusher).Flush()
			select {
			case <-stall:
			case <-r.Context().Done():
			}
			return
		}
		reg.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(stall) }) // runs first: release hung handlers so Close returns

	ref := strings.TrimPrefix(srv.URL, "http://") + "/kunnus/stall:v1"
	parsed, err := name.ParseReference(ref, name.Insecure)
	if err != nil {
		t.Fatal(err)
	}
	if err := remote.Write(parsed, img); err != nil {
		t.Fatalf("push fixture image: %v", err)
	}
	return ref
}

// privateTMPDIR points the kunnus subprocess's $TMPDIR at a fresh directory
// and returns it, so anything the run leaves behind is visible.
func privateTMPDIR(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	return dir
}

func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if len(names) != 0 {
		t.Errorf("left behind in $TMPDIR after the run: %v", names)
	}
}

// A --timeout that fires while the image is being staged abandons the
// planning goroutine, and the process exits without waiting for it. Whatever
// it had written to $TMPDIR must still be gone.
func TestCLI_SBOM_Container_TimeoutDuringPullLeavesNoTempFiles(t *testing.T) {
	ref := stallingRegistry(t)
	tmp := privateTMPDIR(t)

	out := filepath.Join(t.TempDir(), "sbom.json")
	_, stderr, err := runKunnus(t, "sbom", "container", ref, "--insecure-registry", "--timeout", "2s", "-o", out)
	if err == nil {
		t.Fatalf("want the scan to time out; stderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, "--timeout") && !strings.Contains(stderr, "timed out") {
		t.Errorf("want a timeout error, got stderr:\n%s", stderr)
	}
	assertEmptyDir(t, tmp)
}

// The first Ctrl-C (SIGINT) cancels the scan the same way.
func TestCLI_SBOM_Container_InterruptDuringPullLeavesNoTempFiles(t *testing.T) {
	ref := stallingRegistry(t)
	tmp := privateTMPDIR(t)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out := filepath.Join(t.TempDir(), "sbom.json")
	cmd := exec.CommandContext(ctx, kunnusBin, "sbom", "container", ref, "--insecure-registry", "-o", out)
	withCoverEnv(cmd)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	// Interrupt once the pull is under way: the stalled layer request means
	// the image blob is being staged.
	time.Sleep(2 * time.Second)
	if err := cmd.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatalf("want a non-zero exit after SIGINT; stderr:\n%s", stderr.String())
	}
	assertEmptyDir(t, tmp)
}
