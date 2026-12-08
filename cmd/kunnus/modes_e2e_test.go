// ABOUTME: Binary e2e for container mode's temp files: the unpacked image blob in $TMPDIR is
// ABOUTME: removed by kunnus itself on success and on failure, never by scalibr's GC fallback.
package main_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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
// and must not pile up in the temp directory. It must be gone when kunnus exits — after a successful scan and after scans
// that fail at planning or at output — removed by kunnus's own CleanUp call,
// never by scalibr's GC fallback (which logs "removed through cleanup
// function").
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
