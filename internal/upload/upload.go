// ABOUTME: Uploads an SBOM file to the Kunnus platform (POST /api/sboms/upload, multipart/form-data).
// ABOUTME: Validates file, ids and endpoint before any network I/O; HTTPS-only, bounded, same-origin redirects.
package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// DefaultURL is the production upload endpoint. Override via the upload command flag/env.
const DefaultURL = "https://app.kunnus.tech/api/sboms/upload"

// DefaultSource is the `source` value sent when the caller names none.
const DefaultSource = "api"

// DefaultTimeout bounds a whole upload (connect, TLS, request, response) when
// the caller sets no Options.Timeout. The caller's context deadline still
// applies; whichever is earlier wins.
const DefaultTimeout = 5 * time.Minute

// MaxResponseBytes caps how much of the server response body we read into
// memory. A well-behaved Kunnus API returns small JSON envelopes; this cap
// only matters as a guard against a runaway upstream sending megabytes of
// error HTML. Bytes beyond the cap are dropped silently.
const MaxResponseBytes int64 = 1 << 20 // 1 MiB

// MaxSBOMBytes caps the SBOM file size. The platform's request body limit is
// 55 MiB; refusing larger files locally saves uploading bytes the server will
// reject, and bounds the memory the pre-upload check and request body use.
const MaxSBOMBytes int64 = 50 << 20 // 50 MiB

// maxRedirects bounds the same-origin redirect chain Do will follow.
const maxRedirects = 5

// sources mirrors the backend's SbomSource enum (kunnus-backend-rs,
// crates/kunnus-entities/src/component_sbom_versions.rs). The backend drops
// an unknown value without an error, so it is validated here instead.
var sources = []string{"manual_upload", "api", "github_action", "gitlab_ci", "jenkins", "other_ci"}

// Sources returns the accepted values for Options.Source.
func Sources() []string { return slices.Clone(sources) }

// Validation and policy errors. Each is returned before any network I/O.
var (
	ErrConflictingIDs = errors.New("component id and product id are mutually exclusive")
	ErrInvalidID      = errors.New("must be a platform UUID")
	ErrInvalidSource  = errors.New("invalid source")
	ErrNoVersion      = errors.New("no version given and the SBOM does not state one")
	ErrTooLarge       = errors.New("sbom file too large")
	ErrInsecureURL    = errors.New("refusing to send the API key over plain http")
	ErrRedirect       = errors.New("refusing redirect")
)

// StatusError is a non-2xx response from the platform. It carries the
// backend's stable error code when the body has one, never free text from the
// body (see Do).
type StatusError struct {
	StatusCode int
	Status     string
	// Code is the backend's machine-readable error code (e.g.
	// "sbom_parse_failed"), or "" when the body carried none.
	Code string
}

func (e *StatusError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("upload failed: %s (%s)", e.Status, e.Code)
	}
	return "upload failed: " + e.Status
}

// Options bundles everything an upload needs.
type Options struct {
	URL    string
	APIKey string
	// ComponentID / ProductID attach the SBOM to a platform component or
	// product (UUIDs, mutually exclusive). Both empty uploads an unattached SBOM.
	ComponentID string
	ProductID   string
	// Version of the component the SBOM describes. Empty derives it from the
	// SBOM (CycloneDX metadata.component.version, SPDX described package).
	Version string
	// Source labels how the SBOM reached the platform; empty means DefaultSource.
	Source string
	File   string
	// AllowInsecureHTTP permits a plain-http URL to a non-loopback host.
	AllowInsecureHTTP bool
	// Timeout bounds the whole upload; zero means DefaultTimeout.
	Timeout time.Duration
	// Client is used for the request (with Do's redirect policy applied to a
	// copy); nil means a fresh default client.
	Client *http.Client
}

// Do validates opts and the SBOM file, then uploads the file to opts.URL and
// returns the server response body. Both 201 (new) and 200 (the platform
// already had this SBOM) are success. On any other status the body is
// returned alongside a *StatusError so the caller can show it on request.
func Do(ctx context.Context, opts Options) ([]byte, error) {
	if opts.File == "" {
		return nil, errors.New("file path is required")
	}
	if opts.APIKey == "" {
		return nil, errors.New("api key is required")
	}
	if opts.URL == "" {
		opts.URL = DefaultURL
	}
	endpoint, err := checkURL(opts.URL, opts.AllowInsecureHTTP)
	if err != nil {
		return nil, err
	}
	if err := validatePlatformIDs(opts.ComponentID, opts.ProductID); err != nil {
		return nil, err
	}
	fields := platformIDFields(opts.ComponentID, opts.ProductID)
	source := opts.Source
	if source == "" {
		source = DefaultSource
	}
	if !slices.Contains(sources, source) {
		return nil, fmt.Errorf("%w %q: want one of %s", ErrInvalidSource, source, strings.Join(sources, ", "))
	}

	data, err := readSBOM(opts.File)
	if err != nil {
		return nil, err
	}
	info, err := InspectSBOM(data)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, filepath.Base(opts.File))
	}
	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = info.Version
	}
	if version == "" && info.PlaceholderVersion != "" {
		return nil, fmt.Errorf("%w: its root version %q is only the version of the kunnus build that generated it (no --component-version was given to `kunnus sbom`); pass --component-version (KUNNUS_COMPONENT_VERSION)", ErrNoVersion, info.PlaceholderVersion)
	}
	if version == "" {
		return nil, fmt.Errorf("%w: pass --component-version (KUNNUS_COMPONENT_VERSION), or generate the SBOM with it so metadata.component.version is set", ErrNoVersion)
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := newUploadRequest(ctx, endpoint.String(), opts.APIKey, filepath.Base(opts.File), data, version, source, fields)
	if err != nil {
		return nil, err
	}

	client := &http.Client{}
	if opts.Client != nil {
		c := *opts.Client
		client = &c
	}
	client.CheckRedirect = checkRedirect
	client.Transport = uploadTransport(client.Transport)

	resp, err := client.Do(req)
	if err != nil {
		// *url.Error names the URL but never headers, so the key stays out.
		return nil, fmt.Errorf("post sbom: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Return the body so the caller can surface it (e.g. on stderr) but
		// keep it OUT of the error chain — a misbehaving upstream could echo
		// the Authorization header into its 401 payload and leak the API key
		// into stderr / log aggregators that capture err.Error(). Only the
		// backend's error code, if it is a well-formed identifier, is kept.
		return respBody, &StatusError{StatusCode: resp.StatusCode, Status: resp.Status, Code: errorCode(respBody)}
	}
	return respBody, nil
}

// IsInsecure reports whether raw is a plain-http URL to a non-loopback host —
// one Do only accepts with AllowInsecureHTTP, and that callers should warn about.
func IsInsecure(raw string) bool {
	_, err := checkURL(raw, false)
	return errors.Is(err, ErrInsecureURL)
}

// checkURL parses the endpoint and enforces the transport policy: https
// always; plain http only to a loopback host (local testing) or when the
// caller explicitly allows it. Any other scheme is refused.
func checkURL(raw string, allowInsecure bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid upload url: %w", err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("invalid upload url: want an absolute https:// URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if allowInsecure || isLoopback(u.Hostname()) {
			return u, nil
		}
		return nil, fmt.Errorf("%w to %s: use https, or pass --insecure-http if you really mean it", ErrInsecureURL, u.Host)
	default:
		return nil, fmt.Errorf("invalid upload url scheme %q: want https", u.Scheme)
	}
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// uploadTransport returns a copy of base (defaulting to DefaultTransport)
// whose Proxy never routes a loopback destination through a remote proxy. A
// plain-http upload to 127.0.0.1/::1/localhost must stay on the machine even
// when the caller's client carries a fixed proxy (http.ProxyURL), which —
// unlike ProxyFromEnvironment — proxies loopback IPs too, and would carry
// the API key in cleartext to a third party.
func uploadTransport(base http.RoundTripper) http.RoundTripper {
	switch t := base.(type) {
	case nil:
		c := http.DefaultTransport.(*http.Transport).Clone()
		c.Proxy = proxyForUpload
		return c
	case *http.Transport:
		if t == nil {
			t = http.DefaultTransport.(*http.Transport)
		}
		c := t.Clone()
		c.Proxy = proxyForUpload
		return c
	default:
		return base // custom RoundTripper: the caller owns its proxy policy
	}
}

// proxyForUpload serves loopback destinations directly and delegates
// everything else to the environment proxy configuration.
func proxyForUpload(req *http.Request) (*url.URL, error) {
	if isLoopback(req.URL.Hostname()) {
		return nil, nil // a loopback request never leaves the machine
	}
	return http.ProxyFromEnvironment(req)
}

// checkRedirect follows a redirect only within the original origin (scheme,
// host and port all unchanged). Go itself drops Authorization only when the
// hostname leaves the original domain — it keeps it for subdomains and
// ignores the port — and it would happily follow an https→http downgrade on
// the same host. Neither is acceptable for a request carrying the API key.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxRedirects {
		return fmt.Errorf("%w: stopped after %d redirects", ErrRedirect, maxRedirects)
	}
	orig := via[0].URL
	if !strings.EqualFold(req.URL.Scheme, orig.Scheme) || !strings.EqualFold(req.URL.Host, orig.Host) {
		return fmt.Errorf("%w from %s://%s to %s://%s", ErrRedirect, orig.Scheme, orig.Host, req.URL.Scheme, req.URL.Host)
	}
	return nil
}

// validatePlatformIDs checks the optional platform ids: at most one may be
// set, and a set one must be a platform UUID.
func validatePlatformIDs(componentID, productID string) error {
	componentID, productID = strings.TrimSpace(componentID), strings.TrimSpace(productID)
	if componentID != "" && productID != "" {
		return fmt.Errorf("%w: pass one of --component-id or --product-id", ErrConflictingIDs)
	}
	for _, f := range [][2]string{{"--component-id", componentID}, {"--product-id", productID}} {
		if f[1] == "" {
			continue
		}
		if err := uuid.Validate(f[1]); err != nil {
			return fmt.Errorf("%s %w (copy it from the component or product page on the platform)", f[0], ErrInvalidID)
		}
	}
	return nil
}

// platformIDFields maps the validated ids to the multipart fields they
// become. Field names are case-sensitive on the server, which ignores any
// it doesn't know.
func platformIDFields(componentID, productID string) [][2]string {
	var fields [][2]string
	for _, f := range [][2]string{{"componentId", strings.TrimSpace(componentID)}, {"productId", strings.TrimSpace(productID)}} {
		if f[1] != "" {
			fields = append(fields, f)
		}
	}
	return fields
}

// readSBOM reads the file, refusing anything over MaxSBOMBytes before reading
// it and, for files that grow underneath us, while reading.
func readSBOM(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open sbom: %w", err)
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat sbom: %w", err)
	}
	if !stat.Mode().IsRegular() {
		return nil, fmt.Errorf("open sbom: %s is not a regular file", filepath.Base(path))
	}
	if stat.Size() > MaxSBOMBytes {
		return nil, fmt.Errorf("%w: %d bytes, limit %d", ErrTooLarge, stat.Size(), MaxSBOMBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxSBOMBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read sbom: %w", err)
	}
	if int64(len(data)) > MaxSBOMBytes {
		return nil, fmt.Errorf("%w: limit %d bytes", ErrTooLarge, MaxSBOMBytes)
	}
	return data, nil
}

// newUploadRequest builds the multipart POST request in the backend's
// contract: the SBOM file part plus the version, source and id fields. The
// Content-Type (with the random multipart boundary) comes from the writer
// and is set on the request here, so no caller ever handles it.
func newUploadRequest(ctx context.Context, url, apiKey, filename string, data []byte, version, source string, ids [][2]string) (*http.Request, error) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		return nil, fmt.Errorf("create form file: %w", err)
	}
	if _, err := part.Write(data); err != nil {
		return nil, fmt.Errorf("write sbom body: %w", err)
	}
	fields := append([][2]string{{"version", version}, {"source", source}}, ids...)
	for _, f := range fields {
		if err := w.WriteField(f[0], f[1]); err != nil {
			return nil, fmt.Errorf("write %s: %w", f[0], err)
		}
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("close multipart: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+apiKey)
	return req, nil
}

// problemTypeBase is where the platform's problem codes live: an error body
// is RFC 9457 problem details, and a coded problem's `type` is this base plus
// the code. Any other type (about:blank) carries no code.
const problemTypeBase = "https://kunnus.tech/problems/"

// errorCodePattern matches the backend's error codes (bad_request,
// sbom_parse_failed, trustify_unavailable, …). Anything else is treated as
// free text and dropped.
var errorCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// errorCode reads the code from the problem's `type`. A platform from before
// problem details sent it in `error`; that is read when `type` is absent.
func errorCode(body []byte) string {
	// error stays raw: a problem may carry an extension member of that name
	// in any shape, and it must not spoil a valid type.
	var env struct {
		Type  *string         `json:"type"`
		Error json.RawMessage `json:"error"`
	}
	if json.Unmarshal(body, &env) != nil {
		return ""
	}
	var code string
	if env.Type != nil {
		var ok bool
		if code, ok = strings.CutPrefix(*env.Type, problemTypeBase); !ok {
			return ""
		}
	} else if json.Unmarshal(env.Error, &code) != nil {
		return ""
	}
	if !errorCodePattern.MatchString(code) {
		return ""
	}
	return code
}
