// ABOUTME: Uploads an SBOM file to the Kunnus platform as multipart/form-data.
// ABOUTME: No SBOM-format awareness — pushes whatever bytes are on disk.
package upload

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
)

// DefaultURL is the production upload endpoint. Override via the upload command flag/env.
const DefaultURL = "https://app.kunnus.tech/api/sboms/upload"

// MaxResponseBytes caps how much of the server response body we read into
// memory. A well-behaved Kunnus API returns small JSON envelopes; this cap
// only matters as a guard against a runaway upstream sending megabytes of
// error HTML. Bytes beyond the cap are dropped silently — callers needing a
// fuller body should provide their own http.Client.
const MaxResponseBytes int64 = 1 << 20 // 1 MiB

// Options bundles everything an upload needs. All fields except File are user-supplied.
type Options struct {
	URL    string
	APIKey string
	// Version is the product or component version the SBOM describes, e.g. a
	// release tag. The platform requires it.
	Version string
	// ComponentID and ProductID attach the SBOM to a platform component or
	// product. Both optional; with neither the SBOM is stored on its own.
	ComponentID string
	ProductID   string
	// Source tells the platform where the upload came from (api,
	// github_action, gitlab_ci, jenkins, other_ci). Optional.
	Source string
	File   string
	Client *http.Client
}

// Do uploads opts.File to opts.URL and returns the server response body on success.
func Do(ctx context.Context, opts Options) ([]byte, error) {
	if opts.File == "" {
		return nil, errors.New("file path is required")
	}
	if opts.APIKey == "" {
		return nil, errors.New("api key is required")
	}
	if opts.Version == "" {
		return nil, errors.New("sbom version is required")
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

	f, err := os.Open(opts.File)
	if err != nil {
		return nil, fmt.Errorf("open sbom: %w", err)
	}
	defer func() { _ = f.Close() }()

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	// Field names are the platform's (POST /api/sboms/upload); empty optional
	// fields are left out rather than sent blank.
	fields := []struct{ name, value string }{
		{"version", opts.Version},
		{"componentId", opts.ComponentID},
		{"productId", opts.ProductID},
		{"source", opts.Source},
	}
	for _, fld := range fields {
		if fld.value == "" {
			continue
		}
		if err := writer.WriteField(fld.name, fld.value); err != nil {
			return nil, fmt.Errorf("write %s: %w", fld.name, err)
		}
	}

	part, err := writer.CreateFormFile("file", filepath.Base(opts.File))
	if err != nil {
		return nil, fmt.Errorf("create form file: %w", err)
	}
	if _, err := io.Copy(part, f); err != nil {
		return nil, fmt.Errorf("copy sbom body: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("close multipart: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, opts.URL, &body)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+opts.APIKey)

	resp, err := opts.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("post sbom: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Return the body so the caller can surface it (e.g. on stderr) but
		// keep the body OUT of the error chain — a misbehaving upstream could
		// echo the Authorization header into its 401 payload and leak the API
		// key into stderr / log aggregators that capture err.Error().
		return respBody, fmt.Errorf("upload failed: %s", resp.Status)
	}

	return respBody, nil
}
