// ABOUTME: Tests for upload.Do against local httptest servers. Real HTTP, no mocks.
// ABOUTME: Pins the Kunnus API multipart contract, HTTPS/redirect policy, timeouts and error paths.
package upload

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testComponentID = "3f2b8c1e-5d4a-4f6b-9c0e-1a2b3c4d5e6f"
	testProductID   = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
)

// cdxWithVersion is a minimal CycloneDX document whose root component carries
// a version, the shape `kunnus sbom` emits with --component-version.
func cdxWithVersion(v string) string {
	return `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"widget","version":"` + v + `"}},"components":[]}`
}

const cdxNoVersion = `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"application","name":"widget"}}}`

func writeSBOM(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sbom.cdx.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write sbom: %v", err)
	}
	return path
}

// fixture copies a testdata file into a temp dir and returns its path.
func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return writeSBOM(t, string(data))
}

// part is one multipart part as the server received it.
type part struct {
	name     string
	filename string
	body     []byte
}

type capturedRequest struct {
	hits        atomic.Int32
	method      string
	path        string
	auth        string
	contentType string
	parts       []part
}

// field returns the text value of the named part, and whether it was present.
func (c *capturedRequest) field(name string) (string, bool) {
	for _, p := range c.parts {
		if p.name == name {
			return string(p.body), true
		}
	}
	return "", false
}

func (c *capturedRequest) partNames() []string {
	names := make([]string, 0, len(c.parts))
	for _, p := range c.parts {
		names = append(names, p.name)
	}
	slices.Sort(names)
	return names
}

// captureHandler records the request with the raw multipart reader — every
// part in order, names exactly as sent — so the assertions see the wire
// contract rather than Go's form-parsing view of it.
func captureHandler(t *testing.T, c *capturedRequest, status int, respBody string) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		c.hits.Add(1)
		c.method = r.Method
		c.path = r.URL.Path
		c.auth = r.Header.Get("Authorization")
		c.contentType = r.Header.Get("Content-Type")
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
				c.parts = append(c.parts, part{name: p.FormName(), filename: p.FileName(), body: b})
			}
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(respBody))
	}
}

func newCaptureServer(t *testing.T, status int, respBody string) (*httptest.Server, *capturedRequest) {
	t.Helper()
	c := &capturedRequest{}
	srv := httptest.NewServer(captureHandler(t, c, status, respBody))
	t.Cleanup(srv.Close)
	return srv, c
}

func TestDo_SendsKunnusAPIContract(t *testing.T) {
	// The backend (kunnus-backend-rs, POST /api/sboms/upload) reads exactly
	// these case-sensitive parts: file, version, componentId, productId,
	// source. Anything else is silently ignored — which is how the old
	// `sbom`/`component_id`/`size` names produced "No file provided".
	srv, c := newCaptureServer(t, http.StatusCreated, `{"isNew":true}`)
	content := cdxWithVersion("1.4.2")
	file := writeSBOM(t, content)

	body, err := Do(context.Background(), Options{
		URL:         srv.URL + "/api/sboms/upload",
		APIKey:      "secret-key",
		ComponentID: testComponentID,
		File:        file,
	})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if string(body) != `{"isNew":true}` {
		t.Errorf("response body = %q", body)
	}
	if c.method != http.MethodPost || c.path != "/api/sboms/upload" {
		t.Errorf("request = %s %s, want POST /api/sboms/upload", c.method, c.path)
	}
	if c.auth != "Bearer secret-key" {
		t.Errorf("Authorization = %q, want Bearer secret-key", c.auth)
	}
	if !strings.HasPrefix(c.contentType, "multipart/form-data; boundary=") {
		t.Errorf("Content-Type = %q, want multipart/form-data", c.contentType)
	}
	if got, want := c.partNames(), []string{"componentId", "file", "source", "version"}; !slices.Equal(got, want) {
		t.Errorf("multipart parts = %v, want exactly %v", got, want)
	}
	for _, p := range c.parts {
		if p.name == "file" {
			if p.filename != "sbom.cdx.json" {
				t.Errorf("file part filename = %q, want sbom.cdx.json", p.filename)
			}
			if !bytes.Equal(p.body, []byte(content)) {
				t.Errorf("file part body = %q, want the SBOM bytes unchanged", p.body)
			}
		} else if p.filename != "" {
			t.Errorf("part %q sent as a file (filename %q), want a plain text field", p.name, p.filename)
		}
	}
	if v, _ := c.field("version"); v != "1.4.2" {
		t.Errorf("version = %q, want 1.4.2 (from metadata.component.version)", v)
	}
	if v, _ := c.field("componentId"); v != testComponentID {
		t.Errorf("componentId = %q, want %s", v, testComponentID)
	}
	if v, _ := c.field("source"); v != "api" {
		t.Errorf("source = %q, want the default api", v)
	}
}

func TestDo_ProductIDInsteadOfComponentID(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	if _, err := Do(context.Background(), Options{
		URL:       srv.URL,
		APIKey:    "k",
		ProductID: testProductID,
		File:      writeSBOM(t, cdxWithVersion("2.0.0")),
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if v, _ := c.field("productId"); v != testProductID {
		t.Errorf("productId = %q, want %s", v, testProductID)
	}
	if _, ok := c.field("componentId"); ok {
		t.Error("componentId must not be sent when only a product id is given")
	}
}

func TestDo_NoIDSendsNeitherIDField(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	if _, err := Do(context.Background(), Options{
		URL:    srv.URL,
		APIKey: "k",
		File:   writeSBOM(t, cdxWithVersion("1.0.0")),
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if got, want := c.partNames(), []string{"file", "source", "version"}; !slices.Equal(got, want) {
		t.Errorf("multipart parts = %v, want %v", got, want)
	}
}

func TestDo_ExplicitVersionWinsOverSBOM(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	if _, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "v9.9.9",
		File:    writeSBOM(t, cdxWithVersion("1.0.0")),
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if v, _ := c.field("version"); v != "v9.9.9" {
		t.Errorf("version = %q, want the explicit v9.9.9", v)
	}
}

func TestDo_ExplicitVersionCoversSBOMWithoutOne(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	if _, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "3.1.0",
		File:    writeSBOM(t, cdxNoVersion),
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if v, _ := c.field("version"); v != "3.1.0" {
		t.Errorf("version = %q, want 3.1.0", v)
	}
}

func TestDo_ExplicitVersionCoversKunnusPlaceholder(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	if _, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		Version: "4.0.0",
		File:    fixture(t, "kunnus-no-version.cdx.json"),
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if v, _ := c.field("version"); v != "4.0.0" {
		t.Errorf("version = %q, want 4.0.0", v)
	}
}

func TestDo_SPDXVersionDerived(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	data, err := os.ReadFile(filepath.Join("testdata", "relationship.spdx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Do(context.Background(), Options{
		URL:    srv.URL,
		APIKey: "k",
		File:   writeSBOM(t, string(data)),
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if v, _ := c.field("version"); v != "3.2.1" {
		t.Errorf("version = %q, want 3.2.1", v)
	}
}

func TestDo_AllBackendSourcesAccepted(t *testing.T) {
	for _, src := range Sources() {
		t.Run(src, func(t *testing.T) {
			srv, c := newCaptureServer(t, http.StatusCreated, "{}")
			if _, err := Do(context.Background(), Options{
				URL:    srv.URL,
				APIKey: "k",
				Source: src,
				File:   writeSBOM(t, cdxWithVersion("1.0.0")),
			}); err != nil {
				t.Fatalf("Do: %v", err)
			}
			if v, _ := c.field("source"); v != src {
				t.Errorf("source = %q, want %q", v, src)
			}
		})
	}
}

func TestSources_MatchBackendEnum(t *testing.T) {
	// Mirrors SbomSource in kunnus-backend-rs crates/kunnus-entities
	// (component_sbom_versions.rs). The backend silently drops an unknown
	// value, so a drift here would mislabel uploads without any error.
	want := []string{"manual_upload", "api", "github_action", "gitlab_ci", "jenkins", "other_ci"}
	if got := Sources(); !slices.Equal(got, want) {
		t.Errorf("Sources() = %v, want %v", got, want)
	}
}

// TestDo_RejectedBeforeAnyRequest covers every client-side validation: each
// case must fail without the server seeing a single request, so nothing (in
// particular not the API key) leaves the machine for an upload that cannot
// succeed.
func TestDo_RejectedBeforeAnyRequest(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	valid := writeSBOM(t, cdxWithVersion("1.0.0"))

	tests := []struct {
		name    string
		opts    Options
		wantErr error
	}{
		{name: "missing file", opts: Options{URL: srv.URL, APIKey: "k"}},
		{name: "missing api key", opts: Options{URL: srv.URL, File: valid}},
		{name: "nonexistent file", opts: Options{URL: srv.URL, APIKey: "k", File: filepath.Join(t.TempDir(), "nope.json")}},
		{
			name:    "both component and product id",
			opts:    Options{URL: srv.URL, APIKey: "k", File: valid, ComponentID: testComponentID, ProductID: testProductID},
			wantErr: ErrConflictingIDs,
		},
		{
			name:    "component id not a uuid",
			opts:    Options{URL: srv.URL, APIKey: "k", File: valid, ComponentID: "github.com/acme/widget"},
			wantErr: ErrInvalidID,
		},
		{
			name:    "product id not a uuid",
			opts:    Options{URL: srv.URL, APIKey: "k", File: valid, ProductID: "widget"},
			wantErr: ErrInvalidID,
		},
		{
			name:    "unknown source",
			opts:    Options{URL: srv.URL, APIKey: "k", File: valid, Source: "github-actions"},
			wantErr: ErrInvalidSource,
		},
		{
			name:    "not an sbom",
			opts:    Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, `{"hello":"world"}`)},
			wantErr: ErrNotSBOM,
		},
		{
			name:    "no version anywhere",
			opts:    Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, cdxNoVersion)},
			wantErr: ErrNoVersion,
		},
		{
			name:    "blank explicit version and none in sbom",
			opts:    Options{URL: srv.URL, APIKey: "k", Version: "   ", File: writeSBOM(t, cdxNoVersion)},
			wantErr: ErrNoVersion,
		},
		{
			name:    "only the kunnus placeholder version in the sbom",
			opts:    Options{URL: srv.URL, APIKey: "k", File: fixture(t, "kunnus-no-version.cdx.json")},
			wantErr: ErrNoVersion,
		},
		{
			name:    "plain http to a remote host",
			opts:    Options{URL: "http://app.kunnus.example/api/sboms/upload", APIKey: "k", File: valid},
			wantErr: ErrInsecureURL,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Do(context.Background(), tt.opts)
			if err == nil {
				t.Fatal("want error")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Errorf("err = %v, want errors.Is %v", err, tt.wantErr)
			}
		})
	}
	if n := c.hits.Load(); n != 0 {
		t.Errorf("server received %d requests, want 0 — validation must run before any network I/O", n)
	}
}

func TestDo_RejectsOversizedFile(t *testing.T) {
	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	path := writeSBOM(t, cdxWithVersion("1.0.0"))
	// Grow the file past the cap without writing the bytes (sparse on every
	// filesystem the suite runs on); the size check must fire before a read.
	if err := os.Truncate(path, MaxSBOMBytes+1); err != nil {
		t.Fatal(err)
	}
	_, err := Do(context.Background(), Options{URL: srv.URL, APIKey: "k", File: path})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
	if c.hits.Load() != 0 {
		t.Error("an oversized file must not be uploaded")
	}
}

func TestCheckURL(t *testing.T) {
	tests := []struct {
		raw      string
		insecure bool
		wantErr  bool
	}{
		{raw: "https://app.kunnus.tech/api/sboms/upload"},
		{raw: "https://127.0.0.1:8443/upload"},
		// Plain http is accepted on loopback only (localhost, 127.0.0.0/8,
		// ::1): the request never leaves the machine, so local testing needs
		// no --insecure-http. Every plain-http host further down is
		// off-loopback and must be refused unless insecure is set.
		{raw: "http://127.0.0.1:8080/upload"},
		{raw: "http://localhost:8080/upload"},
		{raw: "http://[::1]:8080/upload"},
		{raw: "http://127.8.9.10/upload"},
		{raw: "HTTPS://APP.KUNNUS.TECH/api/sboms/upload"},
		{raw: "http://app.kunnus.tech/api/sboms/upload", wantErr: true},
		{raw: "http://localhost.evil.example/upload", wantErr: true},
		{raw: "http://10.0.0.5/upload", wantErr: true},
		{raw: "http://app.kunnus.tech/api/sboms/upload", insecure: true},
		{raw: "ftp://app.kunnus.tech/upload", wantErr: true},
		{raw: "ftp://app.kunnus.tech/upload", insecure: true, wantErr: true},
		{raw: "file:///etc/passwd", wantErr: true},
		{raw: "https:///no-host", wantErr: true},
		{raw: "app.kunnus.tech/api/sboms/upload", wantErr: true},
		{raw: "://bad", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			_, err := checkURL(tt.raw, tt.insecure)
			if (err != nil) != tt.wantErr {
				t.Errorf("checkURL(%q, insecure=%v) err = %v, wantErr %v", tt.raw, tt.insecure, err, tt.wantErr)
			}
		})
	}
}

func TestIsInsecure(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://app.kunnus.tech/x": false,
		"http://127.0.0.1:1/x":      false,
		"http://app.kunnus.tech/x":  true,
	} {
		if got := IsInsecure(raw); got != want {
			t.Errorf("IsInsecure(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestDo_HTTPS(t *testing.T) {
	c := &capturedRequest{}
	srv := httptest.NewTLSServer(captureHandler(t, c, http.StatusCreated, `{"isNew":true}`))
	t.Cleanup(srv.Close)

	if _, err := Do(context.Background(), Options{
		URL:    srv.URL,
		APIKey: "k",
		File:   writeSBOM(t, cdxWithVersion("1.0.0")),
		Client: srv.Client(), // trusts the test server's self-signed certificate
	}); err != nil {
		t.Fatalf("Do over https: %v", err)
	}
	if c.auth != "Bearer k" {
		t.Errorf("Authorization = %q", c.auth)
	}
}

func TestDo_DeduplicatedUploadIsSuccess(t *testing.T) {
	// 200 + isNew:false is the backend's "already have this exact SBOM".
	srv, _ := newCaptureServer(t, http.StatusOK, `{"isNew":false}`)
	body, err := Do(context.Background(), Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, cdxWithVersion("1.0.0"))})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if string(body) != `{"isNew":false}` {
		t.Errorf("body = %q", body)
	}
}

func TestDo_RedirectToOtherHostRefused(t *testing.T) {
	// Go strips Authorization on a redirect to a different *domain*, but it
	// compares hostnames without the port and keeps the header for
	// subdomains — 127.0.0.1:A → 127.0.0.1:B would carry the key along. The
	// client therefore refuses any redirect that leaves the original
	// scheme+host+port, and the other host never sees a request.
	other, otherCap := newCaptureServer(t, http.StatusCreated, "{}")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/api/sboms/upload", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(origin.Close)

	_, err := Do(context.Background(), Options{URL: origin.URL, APIKey: "must-not-travel", File: writeSBOM(t, cdxWithVersion("1.0.0"))})
	if !errors.Is(err, ErrRedirect) {
		t.Fatalf("err = %v, want ErrRedirect", err)
	}
	if n := otherCap.hits.Load(); n != 0 {
		t.Errorf("redirect target received %d requests, want 0", n)
	}
}

func TestDo_SameOriginRedirectFollowed(t *testing.T) {
	// A 307/308 within the same origin (path normalisation behind a proxy)
	// is followed with the body and Authorization intact.
	c := &capturedRequest{}
	mux := http.NewServeMux()
	mux.HandleFunc("/old", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/new", http.StatusPermanentRedirect)
	})
	mux.HandleFunc("/new", captureHandler(t, c, http.StatusCreated, "{}"))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	if _, err := Do(context.Background(), Options{URL: srv.URL + "/old", APIKey: "k", File: writeSBOM(t, cdxWithVersion("1.0.0"))}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if c.auth != "Bearer k" {
		t.Errorf("Authorization after same-origin redirect = %q", c.auth)
	}
	if _, ok := c.field("file"); !ok {
		t.Error("file part lost across the redirect")
	}
}

func TestCheckRedirect(t *testing.T) {
	mustReq := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	via := []*http.Request{mustReq("https://app.kunnus.tech/api/sboms/upload")}
	tests := map[string]bool{ // target → want error
		"https://app.kunnus.tech/api/sboms/upload/":    false,
		"http://app.kunnus.tech/api/sboms/upload":      true, // downgrade, same host
		"https://app.kunnus.tech:8443/api/sboms":       true, // other port
		"https://evil.app.kunnus.tech/api/sboms":       true, // subdomain: Go would keep the header
		"https://attacker.example/api/sboms/upload":    true,
		"https://APP.KUNNUS.TECH/api/sboms/upload/new": false,
	}
	for target, wantErr := range tests {
		err := checkRedirect(mustReq(target), via)
		if (err != nil) != wantErr {
			t.Errorf("checkRedirect(%s) err = %v, wantErr %v", target, err, wantErr)
		}
	}
	long := make([]*http.Request, maxRedirects)
	for i := range long {
		long[i] = via[0]
	}
	if err := checkRedirect(mustReq("https://app.kunnus.tech/x"), long); err == nil {
		t.Error("want error after maxRedirects hops")
	}
}

func TestDo_ServerErrorKeepsBodyOutOfErrorChain(t *testing.T) {
	// Server response bodies may contain anything — including, in a misbehaving
	// reverse proxy, an echo of the Authorization header. Keep them out of the
	// error chain so log aggregators that scrape stderr don't pick them up.
	// The body is still returned to the caller via the first return value.
	const secret = "leaked-bearer-token-DO-NOT-EMBED"
	srv, _ := newCaptureServer(t, http.StatusUnauthorized, `{"echo":"`+secret+`"}`)

	body, err := Do(context.Background(), Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, cdxWithVersion("1.0.0"))})
	if err == nil {
		t.Fatal("want error for 401 response")
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("error message must not embed response body, but contains %q\nerr: %s", secret, err.Error())
	}
	if !strings.Contains(string(body), secret) {
		t.Errorf("body return value should preserve server response for caller inspection, got %q", body)
	}
	var se *StatusError
	if !errors.As(err, &se) || se.StatusCode != http.StatusUnauthorized {
		t.Errorf("err = %v, want *StatusError with 401", err)
	}
}

func TestDo_ErrorCodeSurfacedWhenWellFormed(t *testing.T) {
	// The backend's stable error codes (sbom_parse_failed, trustify_unavailable,
	// …) are what an operator needs to act on, and they are a closed set of
	// short identifiers — safe to put in the error. Free text is not.
	tests := []struct {
		body     string
		wantCode string
	}{
		{body: `{"type":"https://kunnus.tech/problems/sbom_parse_failed","title":"Unprocessable Entity","status":422,"detail":"line 3: unexpected EOF"}`, wantCode: "sbom_parse_failed"},
		{body: `{"type":"about:blank","title":"Unprocessable Entity","status":422,"detail":"line 3: unexpected EOF"}`, wantCode: ""},
		{body: `{"type":"https://kunnus.tech/problems/Bearer abc.def","detail":"x"}`, wantCode: ""},
		{body: `{"type":"https://evil.example/problems/sbom_parse_failed"}`, wantCode: ""},
		{body: `{"type":"about:blank","error":"sbom_parse_failed"}`, wantCode: ""},
		// error is just an extension member next to a type; its shape does not matter.
		{body: `{"type":"https://kunnus.tech/problems/sbom_parse_failed","error":{"reason":"x"}}`, wantCode: "sbom_parse_failed"},
		{body: `{"error":{"reason":"x"}}`, wantCode: ""},
		// A platform from before problem details sent the code in `error`.
		{body: `{"error":"sbom_parse_failed","message":"line 3: unexpected EOF"}`, wantCode: "sbom_parse_failed"},
		{body: `{"error":"Bearer abc.def","message":"x"}`, wantCode: ""},
		{body: `<html>bad gateway</html>`, wantCode: ""},
		{body: `{"type":"https://kunnus.tech/problems/` + strings.Repeat("a", 100) + `"}`, wantCode: ""},
	}
	for _, tt := range tests {
		srv, _ := newCaptureServer(t, http.StatusUnprocessableEntity, tt.body)
		_, err := Do(context.Background(), Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, cdxWithVersion("1.0.0"))})
		var se *StatusError
		if !errors.As(err, &se) {
			t.Fatalf("err = %v, want *StatusError", err)
		}
		if se.Code != tt.wantCode {
			t.Errorf("body %q: Code = %q, want %q", tt.body, se.Code, tt.wantCode)
		}
		if strings.Contains(err.Error(), "line 3") || strings.Contains(err.Error(), "Bearer") {
			t.Errorf("error leaks free text from the body: %v", err)
		}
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

	body, err := Do(context.Background(), Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, cdxWithVersion("1.0.0"))})
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	if int64(len(body)) > MaxResponseBytes {
		t.Errorf("response body len = %d, want <= %d (MaxResponseBytes)", len(body), MaxResponseBytes)
	}
}

// blockingServer holds every request until the test ends (or a long
// backstop), so only a client-side deadline can end the call early.
func blockingServer(t *testing.T) *httptest.Server {
	t.Helper()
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
	// release is closed before srv.Close() so the handler unblocks promptly —
	// the server's own request-context cancellation on client disconnect is
	// not prompt enough to rely on here. Cleanups run last-in-first-out.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	return srv
}

func TestDo_RespectsContextDeadline(t *testing.T) {
	srv := blockingServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err := Do(ctx, Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, cdxWithVersion("1.0.0"))})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want errors.Is(err, context.DeadlineExceeded), got %v", err)
	}
	// The wide gap (50ms deadline vs a 5s ceiling) absorbs scheduler jitter
	// when the full suite runs many CPU-heavy packages in parallel.
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Errorf("Do took %v; the 50ms ctx deadline should have cut it off", elapsed)
	}
}

func TestDo_TimeoutAppliesWithoutCallerDeadline(t *testing.T) {
	// A caller passing context.Background() must still not hang forever on a
	// stalled server: Options.Timeout (DefaultTimeout when zero) bounds the call.
	srv := blockingServer(t)

	start := time.Now()
	_, err := Do(context.Background(), Options{
		URL:     srv.URL,
		APIKey:  "k",
		File:    writeSBOM(t, cdxWithVersion("1.0.0")),
		Timeout: 50 * time.Millisecond,
	})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want errors.Is(err, context.DeadlineExceeded), got %v", err)
	}
	if elapsed := time.Since(start); elapsed >= 5*time.Second {
		t.Errorf("Do took %v; the 50ms timeout should have cut it off", elapsed)
	}
}

func TestDefaultTimeoutIsBounded(t *testing.T) {
	if DefaultTimeout <= 0 || DefaultTimeout > 10*time.Minute {
		t.Errorf("DefaultTimeout = %v, want a positive bound of at most 10m", DefaultTimeout)
	}
}

func TestDo_UsesCallerClientWithoutMutatingIt(t *testing.T) {
	// Do applies its redirect policy to a copy; the caller's client is left
	// as it was handed over.
	srv, _ := newCaptureServer(t, http.StatusCreated, "{}")
	client := &http.Client{}
	if _, err := Do(context.Background(), Options{URL: srv.URL, APIKey: "k", File: writeSBOM(t, cdxWithVersion("1.0.0")), Client: client}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if client.CheckRedirect != nil {
		t.Error("Do mutated the caller's http.Client")
	}
}

func TestProxyForUpload_BypassesLoopback(t *testing.T) {
	// A loopback destination must never be proxied, whatever the environment:
	// a plain-http upload to 127.0.0.1/::1/localhost carries the API key and
	// must stay on the machine.
	for _, raw := range []string{
		"http://127.0.0.1:8080/upload",
		"http://localhost:8080/upload",
		"http://[::1]:8080/upload",
		"http://127.8.9.10/upload",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		got, err := proxyForUpload(&http.Request{URL: u})
		if got != nil || err != nil {
			t.Errorf("proxyForUpload(%s) = %v, %v; want nil, nil", raw, got, err)
		}
	}
	// Non-loopback destinations delegate to the environment proxy config.
	u, _ := url.Parse("http://app.kunnus.tech/upload")
	want, wantErr := http.ProxyFromEnvironment(&http.Request{URL: u})
	got, gotErr := proxyForUpload(&http.Request{URL: u})
	if (got == nil) != (want == nil) || (gotErr == nil) != (wantErr == nil) {
		t.Errorf("proxyForUpload(non-loopback) = %v, %v; want same as ProxyFromEnvironment = %v, %v", got, gotErr, want, wantErr)
	}
}

func TestDo_LoopbackHTTPNeverProxied(t *testing.T) {
	// Even a caller-supplied fixed proxy (http.ProxyURL proxies loopback IPs,
	// unlike ProxyFromEnvironment) must not see a loopback upload.
	var proxyHits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	srv, c := newCaptureServer(t, http.StatusCreated, "{}")
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
	if _, err := Do(context.Background(), Options{
		URL:    srv.URL, // http://127.0.0.1:<port>
		APIKey: "must-not-leak",
		File:   writeSBOM(t, cdxWithVersion("1.0.0")),
		Client: client,
	}); err != nil {
		t.Fatalf("Do: %v", err)
	}
	if n := proxyHits.Load(); n != 0 {
		t.Errorf("loopback upload hit the proxy %d times, want 0", n)
	}
	if c.auth != "Bearer must-not-leak" {
		t.Errorf("Authorization = %q", c.auth)
	}
}
