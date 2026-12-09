// ABOUTME: Tests for upload.Do against a local httptest.Server. Real HTTP, no mocks.
// ABOUTME: Verifies bearer auth, the multipart fields the platform reads, and error paths.
package upload

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSBOM(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbom.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write sbom: %v", err)
	}
	return path
}

type capturedRequest struct {
	auth        string
	contentType string
	componentID string
	productID   string
	version     string
	source      string
	sboms       []byte
}

func newCaptureServer(t *testing.T, respondStatus int, respondBody string) (*httptest.Server, *capturedRequest) {
	t.Helper()
	cap := &capturedRequest{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.auth = r.Header.Get("Authorization")
		cap.contentType = r.Header.Get("Content-Type")

		if err := r.ParseMultipartForm(10 << 20); err != nil {
			t.Errorf("ParseMultipartForm: %v", err)
		}
		cap.componentID = r.FormValue("componentId")
		cap.productID = r.FormValue("productId")
		cap.version = r.FormValue("version")
		cap.source = r.FormValue("source")

		f, _, err := r.FormFile("file")
		if err != nil {
			t.Errorf("FormFile file: %v", err)
		} else {
			defer func() { _ = f.Close() }()
			b, _ := io.ReadAll(f)
			cap.sboms = b
		}

		w.WriteHeader(respondStatus)
		_, _ = w.Write([]byte(respondBody))
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func TestDo_HappyPath(t *testing.T) {
	srv, cap := newCaptureServer(t, http.StatusOK, `{"id":"sbom-123"}`)

	sbomContent := `{"format":"spdx"}`
	sbomFile := writeSBOM(t, sbomContent)

	body, err := Do(context.Background(), Options{
		URL:         srv.URL,
		APIKey:      "secret-key",
		ComponentID: "comp-42",
		ProductID:   "prod-7",
		Version:     "v1.4.0",
		Source:      "github_action",
		File:        sbomFile,
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if string(body) != `{"id":"sbom-123"}` {
		t.Errorf("response body = %q, want sbom-123 envelope", body)
	}
	if cap.auth != "Bearer secret-key" {
		t.Errorf("Authorization = %q, want Bearer secret-key", cap.auth)
	}
	if !strings.HasPrefix(cap.contentType, "multipart/form-data") {
		t.Errorf("Content-Type = %q, want multipart prefix", cap.contentType)
	}
	if cap.componentID != "comp-42" {
		t.Errorf("componentId = %q, want comp-42", cap.componentID)
	}
	if cap.productID != "prod-7" {
		t.Errorf("productId = %q, want prod-7", cap.productID)
	}
	if cap.version != "v1.4.0" {
		t.Errorf("version = %q, want v1.4.0", cap.version)
	}
	if cap.source != "github_action" {
		t.Errorf("source = %q, want github_action", cap.source)
	}
	if !bytes.Equal(cap.sboms, []byte(sbomContent)) {
		t.Errorf("sbom file body = %q, want %q", cap.sboms, sbomContent)
	}
}

func TestDo_WithoutComponentID(t *testing.T) {
	srv, cap := newCaptureServer(t, http.StatusCreated, "ok")
	sbomFile := writeSBOM(t, "{}")

	if _, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "1.0.0",
		File:    sbomFile,
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if cap.componentID != "" {
		t.Errorf("componentId = %q, want empty when not provided", cap.componentID)
	}
	if cap.productID != "" || cap.source != "" {
		t.Errorf("productId/source = %q/%q, want both empty when not provided", cap.productID, cap.source)
	}
}

func TestDo_MissingFileErrors(t *testing.T) {
	_, err := Do(context.Background(), Options{
		URL:     "http://example.invalid",
		APIKey:  "k",
		Version: "1.0.0",
		File:    "",
	})
	if err == nil {
		t.Fatal("want error for missing file")
	}
}

func TestDo_MissingAPIKeyErrors(t *testing.T) {
	_, err := Do(context.Background(), Options{
		URL:    "http://example.invalid",
		APIKey: "",
		File:   writeSBOM(t, "{}"),
	})
	if err == nil {
		t.Fatal("want error for missing api key")
	}
}

func TestDo_ServerError(t *testing.T) {
	srv, _ := newCaptureServer(t, http.StatusInternalServerError, `{"error":"boom"}`)
	body, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "1.0.0",
		File:    writeSBOM(t, "{}"),
	})
	if err == nil {
		t.Fatal("want error for 500 response")
	}
	if !strings.Contains(string(body), "boom") {
		t.Errorf("returned body should contain server error detail, got %q", body)
	}
}

func TestDo_NonexistentFile(t *testing.T) {
	_, err := Do(context.Background(), Options{
		URL:     "http://example.invalid",
		APIKey:  "k",
		Version: "1.0.0",
		File:    filepath.Join(t.TempDir(), "does-not-exist.json"),
	})
	if err == nil {
		t.Fatal("want error for nonexistent file")
	}
}

func TestDo_ErrorMessageDoesNotEmbedResponseBody(t *testing.T) {
	// Server response bodies may contain anything — including, in a misbehaving
	// reverse proxy, an echo of the Authorization header. Keep them out of the
	// error chain so log aggregators that scrape stderr don't pick them up.
	// The body is still returned to the caller via the first return value.
	const secret = "leaked-bearer-token-DO-NOT-EMBED"
	srv, _ := newCaptureServer(t, http.StatusUnauthorized, `{"echo":"`+secret+`"}`)

	body, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "1.0.0",
		File:    writeSBOM(t, "{}"),
	})
	if err == nil {
		t.Fatal("want error for 401 response")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error message must not embed response body, but contains %q\nerr: %s", secret, err.Error())
	}
	if !strings.Contains(string(body), secret) {
		t.Errorf("body return value should preserve server response for caller inspection, got %q", body)
	}
}

func TestDo_LimitsResponseBodySize(t *testing.T) {
	// A pathological server returning a giant body must not OOM us.
	// We accept up to MaxResponseBytes; bytes beyond that are dropped.
	huge := bytes.Repeat([]byte("A"), int(MaxResponseBytes)+1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(huge)
	}))
	defer srv.Close()

	body, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "1.0.0",
		File:    writeSBOM(t, "{}"),
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if int64(len(body)) > MaxResponseBytes {
		t.Errorf("response body len = %d, want <= %d (MaxResponseBytes)", len(body), MaxResponseBytes)
	}
}

func TestDo_RespectsContextDeadline(t *testing.T) {
	// The caller's context must be the sole deadline source — no hidden
	// http.Client.Timeout fallback that ignores ctx. The handler blocks until
	// the test releases it (or hits a long backstop), so a Do that honors ctx
	// returns at the 50ms deadline while one that ignored ctx would block to the
	// backstop. release is closed before srv.Close() so the handler unblocks
	// promptly — the server's own request-context cancellation on client
	// disconnect is not prompt enough to rely on here.
	const serverBackstop = 10 * time.Second
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		case <-time.After(serverBackstop):
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := Do(ctx, Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "1.0.0",
		File:    writeSBOM(t, "{}"),
	})
	if err == nil {
		t.Fatal("want context-deadline error")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("want errors.Is(err, context.DeadlineExceeded), got %v", err)
	}
	// The call must return far short of the server backstop, proving ctx cut it
	// off. The wide gap (50ms deadline vs a 5s ceiling) absorbs scheduler jitter
	// when the full suite runs many CPU-heavy packages in parallel.
	if elapsed := time.Since(start); elapsed >= serverBackstop/2 {
		t.Errorf("Do took %v; the 50ms ctx deadline should have cut it off well before the %v server backstop", elapsed, serverBackstop)
	}
}

func TestDo_MissingVersionErrors(t *testing.T) {
	// The platform rejects an upload without a version; fail before the
	// network round-trip so CI logs name the missing flag, not a 400.
	_, err := Do(context.Background(), Options{
		URL:    "http://example.invalid",
		APIKey: "k",
		File:   writeSBOM(t, "{}"),
	})
	if err == nil {
		t.Fatal("want error for missing version")
	}
	if !strings.Contains(err.Error(), "version") {
		t.Errorf("error should name the missing version, got %q", err)
	}
}
