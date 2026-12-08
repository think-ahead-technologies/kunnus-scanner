// ABOUTME: Uploads an SBOM file to the Kunnus platform (POST /api/sboms/upload, multipart/form-data).
// ABOUTME: Validates the SBOM file and the ids before any network I/O.
package upload

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// DefaultURL is the production upload endpoint. Override via the upload command flag/env.
const DefaultURL = "https://app.kunnus.tech/api/sboms/upload"

// DefaultSource is the `source` value sent when the caller names none.
const DefaultSource = "api"

// MaxResponseBytes caps how much of the server response body we read into
// memory. A well-behaved Kunnus API returns small JSON envelopes; this cap
// only matters as a guard against a runaway upstream sending megabytes of
// error HTML. Bytes beyond the cap are dropped silently.
const MaxResponseBytes int64 = 1 << 20 // 1 MiB

// MaxSBOMBytes caps the SBOM file size. The platform's request body limit is
// 55 MiB; refusing larger files locally saves uploading bytes the server will
// reject, and bounds the memory the pre-upload check and request body use.
const MaxSBOMBytes int64 = 50 << 20 // 50 MiB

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
	if opts.Client == nil {
		// No timeout on the default client: the request already carries the
		// caller's context, and a fixed Client.Timeout would override any
		// deadline the caller chose. Callers wanting an absolute cap should
		// supply their own *http.Client or a context.WithTimeout.
		opts.Client = &http.Client{}
	}
	fields, err := idFields(opts.ComponentID, opts.ProductID)
	if err != nil {
		return nil, err
	}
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
	info, err := Inspect(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(opts.File), err)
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

	body, contentType, err := encodeForm(filepath.Base(opts.File), data, version, source, fields)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.URL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Authorization", "Bearer "+opts.APIKey)

	resp, err := opts.Client.Do(req)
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

// idFields validates the optional platform ids and returns the multipart
// fields they become.
func idFields(componentID, productID string) ([][2]string, error) {
	componentID, productID = strings.TrimSpace(componentID), strings.TrimSpace(productID)
	if componentID != "" && productID != "" {
		return nil, fmt.Errorf("%w: pass one of --component-id or --product-id", ErrConflictingIDs)
	}
	var fields [][2]string
	for _, f := range [][2]string{{"componentId", componentID}, {"productId", productID}} {
		if f[1] == "" {
			continue
		}
		if err := uuid.Validate(f[1]); err != nil {
			flag := "--component-id"
			if f[0] == "productId" {
				flag = "--product-id"
			}
			return nil, fmt.Errorf("%s %w (copy it from the component or product page on the platform)", flag, ErrInvalidID)
		}
		fields = append(fields, f)
	}
	return fields, nil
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

// encodeForm builds the multipart body in the backend's contract. Field
// names are case-sensitive on the server, which ignores any it doesn't know.
func encodeForm(filename string, data []byte, version, source string, ids [][2]string) ([]byte, string, error) {
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	part, err := w.CreateFormFile("file", filename)
	if err != nil {
		return nil, "", fmt.Errorf("create form file: %w", err)
	}
	if _, err := part.Write(data); err != nil {
		return nil, "", fmt.Errorf("write sbom body: %w", err)
	}
	fields := append([][2]string{{"version", version}, {"source", source}}, ids...)
	for _, f := range fields {
		if err := w.WriteField(f[0], f[1]); err != nil {
			return nil, "", fmt.Errorf("write %s: %w", f[0], err)
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", fmt.Errorf("close multipart: %w", err)
	}
	return body.Bytes(), w.FormDataContentType(), nil
}

// errorCodePattern matches the backend's error codes (bad_request,
// sbom_parse_failed, trustify_unavailable, …). Anything else in the `error`
// field is treated as free text and dropped.
var errorCodePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func errorCode(body []byte) string {
	var env struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &env) != nil || !errorCodePattern.MatchString(env.Error) {
		return ""
	}
	return env.Error
}
