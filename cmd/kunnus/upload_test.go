// ABOUTME: End-to-end tests for `kunnus upload`: the real binary against a local httptest server.
// ABOUTME: Pins the Kunnus API contract on the wire, the release-pipeline invocation, and secret hygiene.
package main_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const e2eComponentID = "3f2b8c1e-5d4a-4f6b-9c0e-1a2b3c4d5e6f"

// clearedUploadEnv empties the upload variables first so a developer's shell
// cannot leak into a test, and the CI markers so the detected upload source
// is the same on a laptop and on a CI runner. KUNNUS_VERBOSITY is pinned to
// warn: an inherited info/debug would make the default-verbosity test log
// response bodies and fail its marker assertion (the explicit --verbosity
// flags below still win).
var clearedUploadEnv = []string{
	"KUNNUS_API_KEY=", "KUNNUS_UPLOAD_URL=", "KUNNUS_COMPONENT_ID=", "KUNNUS_PRODUCT_ID=",
	"KUNNUS_COMPONENT_VERSION=", "KUNNUS_UPLOAD_SOURCE=", "KUNNUS_UPLOAD_TIMEOUT=",
	"GITHUB_ACTIONS=", "GITLAB_CI=", "JENKINS_URL=", "CI=",
	"KUNNUS_VERBOSITY=warn",
}

// runUploadEnv runs the binary with the upload variables cleared plus extra
// environment variables.
func runUploadEnv(t *testing.T, env []string, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	return runKunnusEnv(t, append(clearedUploadEnv, env...), args...)
}

// uploadCapture is what the fake platform saw: the multipart fields by name.
type uploadCapture struct {
	mu       sync.Mutex
	hits     atomic.Int32
	auth     string
	fields   map[string]string
	filename string
}

func newUploadServer(t *testing.T, status int, respBody string) (*httptest.Server, *uploadCapture) {
	t.Helper()
	c := &uploadCapture{fields: map[string]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		c.mu.Lock()
		defer c.mu.Unlock()
		c.auth = r.Header.Get("Authorization")
		mr, err := r.MultipartReader()
		if err != nil {
			t.Errorf("MultipartReader: %v", err)
		} else {
			for {
				p, err := mr.NextPart()
				if errors.Is(err, io.EOF) {
					break
				}
				if err != nil {
					t.Errorf("NextPart: %v", err)
					break
				}
				b, _ := io.ReadAll(p)
				c.fields[p.FormName()] = string(b)
				if p.FormName() == "file" {
					c.filename = p.FileName()
				}
			}
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}))
	t.Cleanup(srv.Close)
	return srv, c
}

// generateSBOM produces a real kunnus SBOM over the go fixture. It goes
// through the same cleared environment as the upload runs, so an inherited
// KUNNUS_COMPONENT_VERSION cannot leak a version into the "unversioned"
// fixture; explicit extra args still apply on top.
func generateSBOM(t *testing.T, extra ...string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), "kunnus_sbom.cdx.json")
	args := append([]string{"sbom", "repo", filepath.Join(corpusDir(t), "go"), "-o", out}, extra...)
	if _, stderr, err := runKunnusEnv(t, clearedUploadEnv, args...); err != nil {
		t.Fatalf("sbom repo: %v\nstderr:\n%s", err, stderr)
	}
	return out
}

// TestCLI_Upload_ReleasePipelineInvocation drives exactly what the release
// workflow does: generate an SBOM with KUNNUS_COMPONENT_VERSION set, then
// `upload --component-id <platform-uuid> <file>` with the key in the env and
// no version flag. The version must come out of the SBOM, and the source is
// detected from the GitHub Actions environment.
func TestCLI_Upload_ReleasePipelineInvocation(t *testing.T) {
	sbom := generateSBOM(t, "--component-id", "github.com/acme/widget", "--component-version", "v1.2.3")
	want, err := os.ReadFile(sbom)
	if err != nil {
		t.Fatal(err)
	}
	srv, c := newUploadServer(t, http.StatusCreated, `{"isNew":true}`)

	stdout, stderr, err := runUploadEnv(t,
		[]string{"KUNNUS_API_KEY=e2e-key", "KUNNUS_UPLOAD_URL=" + srv.URL + "/api/sboms/upload", "GITHUB_ACTIONS=true"},
		"upload", "--component-id", e2eComponentID, sbom,
	)
	if err != nil {
		t.Fatalf("upload: %v\nstderr:\n%s", err, stderr)
	}
	if !strings.Contains(stdout, `"isNew":true`) {
		t.Errorf("stdout missing server response: %s", stdout)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.auth != "Bearer e2e-key" {
		t.Errorf("Authorization = %q", c.auth)
	}
	wantFields := map[string]string{
		"file":        string(want),
		"version":     "v1.2.3",
		"componentId": e2eComponentID,
		"source":      "github_action",
	}
	if len(c.fields) != len(wantFields) {
		names := make([]string, 0, len(c.fields))
		for k := range c.fields {
			names = append(names, k)
		}
		t.Errorf("multipart fields = %v, want exactly file, version, componentId, source", names)
	}
	for k, v := range wantFields {
		if c.fields[k] != v {
			t.Errorf("field %q = %.80q, want %.80q", k, c.fields[k], v)
		}
	}
	if c.filename != "kunnus_sbom.cdx.json" {
		t.Errorf("file part filename = %q", c.filename)
	}
}

func TestCLI_Upload_FlagsOverrideAndProduct(t *testing.T) {
	sbom := generateSBOM(t, "--component-version", "1.0.0")
	srv, c := newUploadServer(t, http.StatusOK, `{"isNew":false}`)

	productID := "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	_, stderr, err := runUploadEnv(t, []string{"KUNNUS_API_KEY=k", "KUNNUS_PRODUCT_ID=" + productID},
		"upload", "--url", srv.URL, "--component-version", "2.0.0-rc1", "--source", "github_action", sbom,
	)
	if err != nil {
		t.Fatalf("upload: %v\nstderr:\n%s", err, stderr)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range map[string]string{"version": "2.0.0-rc1", "productId": productID, "source": "github_action"} {
		if c.fields[k] != v {
			t.Errorf("field %q = %q, want %q", k, c.fields[k], v)
		}
	}
	if _, ok := c.fields["componentId"]; ok {
		t.Error("componentId sent alongside productId")
	}
}

// TestCLI_Upload_RejectedLocally covers the failures that must exit non-zero
// without the platform seeing a request.
func TestCLI_Upload_RejectedLocally(t *testing.T) {
	srv, c := newUploadServer(t, http.StatusCreated, "{}")
	versioned := generateSBOM(t, "--component-version", "1.0.0")
	unversioned := generateSBOM(t)
	notSBOM := filepath.Join(t.TempDir(), "notes.json")
	writeFile(t, notSBOM, `{"format":"spdx"}`)

	tests := []struct {
		name    string
		env     []string
		args    []string
		wantErr string
	}{
		{
			name:    "missing api key",
			args:    []string{"upload", "--url", srv.URL, versioned},
			wantErr: "api key is required",
		},
		{
			name:    "no version",
			env:     []string{"KUNNUS_API_KEY=k"},
			args:    []string{"upload", "--url", srv.URL, unversioned},
			wantErr: "--component-version",
		},
		{
			name:    "not an sbom",
			env:     []string{"KUNNUS_API_KEY=k"},
			args:    []string{"upload", "--url", srv.URL, notSBOM},
			wantErr: "not a CycloneDX or SPDX JSON SBOM",
		},
		{
			name:    "both ids",
			env:     []string{"KUNNUS_API_KEY=k", "KUNNUS_PRODUCT_ID=a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"},
			args:    []string{"upload", "--url", srv.URL, "--component-id", e2eComponentID, versioned},
			wantErr: "mutually exclusive",
		},
		{
			name:    "component id is not the platform uuid",
			env:     []string{"KUNNUS_API_KEY=k", "KUNNUS_COMPONENT_ID=github.com/acme/widget"},
			args:    []string{"upload", "--url", srv.URL, versioned},
			wantErr: "--component-id must be a platform UUID",
		},
		{
			name:    "unknown source",
			env:     []string{"KUNNUS_API_KEY=k"},
			args:    []string{"upload", "--url", srv.URL, "--source", "ci", versioned},
			wantErr: "invalid source",
		},
		{
			name:    "plain http to a remote host",
			env:     []string{"KUNNUS_API_KEY=k"},
			args:    []string{"upload", "--url", "http://app.kunnus.invalid/api/sboms/upload", versioned},
			wantErr: "plain http",
		},
		{
			name:    "non-positive timeout",
			env:     []string{"KUNNUS_API_KEY=k"},
			args:    []string{"upload", "--url", srv.URL, "--timeout", "0s", versioned},
			wantErr: "--timeout",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, stderr, err := runUploadEnv(t, tt.env, tt.args...)
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("want exit code 1, got %v\nstderr:\n%s", err, stderr)
			}
			if !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr missing %q:\n%s", tt.wantErr, stderr)
			}
		})
	}
	if n := c.hits.Load(); n != 0 {
		t.Errorf("platform received %d requests, want 0", n)
	}
}

func TestCLI_Upload_InsecureHTTPWarnsLoudly(t *testing.T) {
	// --insecure-http is accepted but never silently: the warning reaches
	// stderr at the default verbosity. The target is a reserved .invalid
	// name that never resolves, so the run still fails after the warning.
	sbom := generateSBOM(t, "--component-version", "1.0.0")
	_, stderr, err := runUploadEnv(t, []string{"KUNNUS_API_KEY=k"},
		"upload", "--insecure-http", "--timeout", "5s", "--url", "http://app.kunnus.invalid/api/sboms/upload", sbom,
	)
	if err == nil {
		t.Fatal("want failure: the host does not resolve")
	}
	if !strings.Contains(stderr, "INSECURE") {
		t.Errorf("stderr missing the insecure-http warning:\n%s", stderr)
	}
	if strings.Contains(stderr, "plain http to") {
		t.Errorf("--insecure-http should have lifted the https requirement:\n%s", stderr)
	}
}

func TestCLI_Upload_ServerErrorDoesNotLeakBodyByDefault(t *testing.T) {
	// On a non-2xx response, the default-verbosity stderr must carry only the
	// status line — never the server response body. Operators wanting the body
	// can re-run with --verbosity info, which is exercised by the sibling test
	// below. This is the safety net that keeps echoed headers / secrets out of
	// CI logs and monitoring scrapers.
	const sensitive = "MARKER-bearer-echo-do-not-leak"
	srv, _ := newUploadServer(t, http.StatusUnauthorized, `{"type":"about:blank","title":"Unauthorized","status":401,"detail":"`+sensitive+`"}`)
	sbom := generateSBOM(t, "--component-version", "1.0.0")

	_, stderr, err := runUploadEnv(t, []string{"KUNNUS_API_KEY=k"}, "upload", "--url", srv.URL, sbom)
	if err == nil {
		t.Fatal("want non-zero exit on 401 response")
	}
	if strings.Contains(stderr, sensitive) {
		t.Errorf("stderr must not contain server body at default verbosity\nstderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, "401 Unauthorized") {
		t.Errorf("stderr should mention the status, got:\n%s", stderr)
	}
}

func TestCLI_Upload_ServerErrorShowsBodyAtInfoVerbosity(t *testing.T) {
	// At --verbosity info the user opts in to seeing the server's response.
	const detail = "Trustify rejected the document"
	srv, _ := newUploadServer(t, http.StatusUnprocessableEntity, `{"type":"https://kunnus.tech/problems/sbom_rejected","title":"Unprocessable Entity","status":422,"detail":"`+detail+`"}`)
	sbom := generateSBOM(t, "--component-version", "1.0.0")

	_, stderr, err := runUploadEnv(t, []string{"KUNNUS_API_KEY=k"}, "--verbosity", "info", "upload", "--url", srv.URL, sbom)
	if err == nil {
		t.Fatal("want non-zero exit on 422 response")
	}
	if !strings.Contains(stderr, detail) {
		t.Errorf("stderr at --verbosity info should include server body detail %q\nstderr:\n%s", detail, stderr)
	}
}

func TestCLI_Upload_APIKeyNeverLogged(t *testing.T) {
	// Even at debug verbosity and on failure, the key itself never reaches
	// stdout or stderr.
	const key = "kunnus-e2e-SECRET-api-key-0123456789"
	srv, _ := newUploadServer(t, http.StatusForbidden, `{"type":"about:blank","title":"Forbidden","status":403,"detail":"Permission denied"}`)
	sbom := generateSBOM(t, "--component-version", "1.0.0")

	stdout, stderr, err := runUploadEnv(t, []string{"KUNNUS_API_KEY=" + key}, "--verbosity", "debug", "upload", "--url", srv.URL, sbom)
	if err == nil {
		t.Fatal("want non-zero exit on 403 response")
	}
	if strings.Contains(stdout+stderr, key) {
		t.Errorf("API key leaked into output\nstdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
}
