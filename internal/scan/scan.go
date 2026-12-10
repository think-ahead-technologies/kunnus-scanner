// ABOUTME: Thin wrapper around scalibr.New().Scan(). Owns the per-plugin status reporting.
// ABOUTME: The only package that imports the scalibr Scanner; everything else stays decoupled.
package scan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/artifact/image"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
)

// Result wraps the scalibr inventory with the per-plugin statuses so callers
// can surface partial failures without re-importing scalibr types deeper in
// the call graph.
type Result struct {
	Inventory      inventory.Inventory
	PluginStatuses []*plugin.Status
}

// Run executes the scan described by cfg. Per-plugin failures are logged at
// warn level via slog.Default() and surfaced as Result.PluginStatuses; an
// error is returned only when the scan as a whole failed (bad config, no scan
// root, etc.).
//
// Every extractor and enricher runs isolated (see isolate): a plugin that
// panics, or an extractor handed a file over the WithMaxFileSize limit, is
// recorded as a plugin failure and the scan carries on.
func Run(ctx context.Context, cfg *scalibr.ScanConfig, opts ...Option) (*Result, error) {
	if cfg == nil {
		return nil, errors.New("nil ScanConfig")
	}
	cfg = isolated(cfg, opts)

	res := scalibr.New().Scan(ctx, cfg)
	if res == nil {
		return nil, errors.New("scalibr returned nil result")
	}

	if res.Status != nil && res.Status.Status == plugin.ScanStatusFailed {
		return nil, fmt.Errorf("scan failed: %s", res.Status.FailureReason)
	}

	return resultFrom(res), nil
}

// RunContainer scans a container image. Unlike Run, it invokes
// scalibr.ScanContainer, which scans the image's chain-layer filesystem and
// traces per-package layer origins — populating each package's LayerMetadata.
// Plugin failures are logged and surfaced the same way as Run; an error is
// returned only when the scan as a whole failed.
//
// Together with Run, this is the only place that invokes a scalibr scan.
func RunContainer(ctx context.Context, img image.Image, cfg *scalibr.ScanConfig, opts ...Option) (*Result, error) {
	if cfg == nil {
		return nil, errors.New("nil ScanConfig")
	}
	if img == nil {
		return nil, errors.New("nil image")
	}
	cfg = isolated(cfg, opts)

	res, err := scalibr.New().ScanContainer(ctx, img, cfg)
	if err != nil {
		return nil, fmt.Errorf("scan container: %w", err)
	}
	if res == nil {
		return nil, errors.New("scalibr returned nil result")
	}

	if res.Status != nil && res.Status.Status == plugin.ScanStatusFailed {
		return nil, fmt.Errorf("container scan failed: %s", res.Status.FailureReason)
	}

	return resultFrom(res), nil
}

// isolated returns a shallow copy of cfg whose plugins are wrapped by isolate,
// leaving the caller's config untouched.
func isolated(cfg *scalibr.ScanConfig, opts []Option) *scalibr.ScanConfig {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	c := *cfg
	c.Plugins = isolate(cfg.Plugins, o)
	return &c
}

// resultFrom logs any per-plugin failures at warn level and wraps the scalibr
// result into our Result. Shared by Run and RunContainer, whose post-scan
// handling of partial failures is identical.
func resultFrom(res *scalibr.ScanResult) *Result {
	for _, ps := range res.PluginStatus {
		if ps == nil || ps.Status == nil || ps.Status.FailureReason == "" {
			continue
		}
		slog.Warn("scalibr plugin failed",
			"name", ps.Name,
			"version", ps.Version,
			"reason", ps.Status.FailureReason,
		)
	}
	backfillKernelModulePURLs(res.Inventory)
	res.Inventory = expandPyprojectDeclarations(res.Inventory)
	return &Result{
		Inventory:      res.Inventory,
		PluginStatuses: res.PluginStatus,
	}
}
