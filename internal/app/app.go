// ABOUTME: The application service: plan a scan, run it, encode the SBOM. One use case, one call.
// ABOUTME: Takes a plain Request so the use case is invocable without a CLI — internal/command only translates flags.
package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"time"

	"github.com/think-ahead/kunnus-scanner/internal/bom"
	"github.com/think-ahead/kunnus-scanner/internal/hashes"
	"github.com/think-ahead/kunnus-scanner/internal/mode"
	"github.com/think-ahead/kunnus-scanner/internal/sbom"
	"github.com/think-ahead/kunnus-scanner/internal/scan"
)

// Request is one SBOM generation. Every field is plain data or a port, so the
// use case runs from a CLI, a test, or any future front end alike.
type Request struct {
	// Mode is the scan flavour to plan with (repo, os, container). Required.
	Mode mode.Mode

	// Target is a filesystem path, or an image reference for container mode.
	Target string

	// Overrides are the user's adjustments to what auto-detection chose.
	Overrides mode.Overrides

	// ComponentID and ComponentVersion override the identity the mode derived.
	// They key the serial series and the root component both, so the two
	// cannot disagree.
	ComponentID      string
	ComponentVersion string

	// Author is the entity operating the scanner. Zero falls back to the
	// kunnus creator identity, with a warning.
	Author bom.Author

	// SerialNumber overrides serial derivation, bare or urn:uuid. Validated
	// before the scan runs.
	SerialNumber string

	// MaxFileSize is the per-file read cap passed to the scan; 0 means the
	// scanner's default.
	MaxFileSize int64

	// Timeout bounds planning and scanning; 0 means no deadline.
	Timeout time.Duration

	// Now and NewSerial are the encoder's clock and identity-less serial
	// source. Nil means the real ones.
	Now       func() time.Time
	NewSerial func() string
}

// Result reports what a completed generation produced beyond the document. A
// non-empty FailedPlugins means the SBOM was written but some extractors
// failed; the caller decides what that is worth.
type Result struct {
	FailedPlugins []string
}

// GenerateSBOM plans the scan described by req, runs it, and writes the
// CycloneDX document to out. It errors only when no usable document was
// produced; a scan whose extractors partly failed still writes, and names them
// in Result.FailedPlugins.
//
// A failure partway through encoding can leave bytes on out, so callers writing
// somewhere durable should stage through a sink they can abort (internal/command).
func GenerateSBOM(ctx context.Context, out io.Writer, req Request) (*Result, error) {
	if req.Mode == nil {
		return nil, errors.New("no scan mode set on the request")
	}

	// Validate everything cheap before the expensive half: a malformed serial
	// or a negative timeout must fail before the scan, not after it.
	serial := req.SerialNumber
	if serial != "" {
		var err error
		if serial, err = sbom.NormalizeSerial(serial); err != nil {
			return nil, &InvalidRequestError{Field: "SerialNumber", Err: err}
		}
	}
	if req.Timeout < 0 {
		return nil, &InvalidRequestError{Field: "Timeout", Err: fmt.Errorf("must not be negative, got %s", req.Timeout)}
	}

	// The scanner cannot know who operates it: unset, the document records the
	// kunnus identity, which is a placeholder for everyone else. Say so.
	if req.Author.IsZero() {
		slog.Warn("no author given; recording Kunnus as SBOM author — pass --author \"Name <email>\" to name your organization")
	}

	// Release whatever the planner holds (the container mode's $TMPDIR image
	// blob) on every exit path — success, scan or encode failure, timeout, or
	// a cancelled context. Only a hard kill skips it. withTimeout abandons a
	// worker that overruns, so the plan is handed over under a lock: if
	// GenerateSBOM has already returned when planning finishes, the worker
	// releases the plan itself.
	var (
		planMu   sync.Mutex
		plan     *mode.Plan
		returned bool
	)
	defer func() {
		planMu.Lock()
		defer planMu.Unlock()
		returned = true
		closePlan(plan)
	}()

	var result *scan.Result
	err := withTimeout(ctx, req.Timeout, func(ctx context.Context) error {
		p, err := req.Mode.Plan(ctx, req.Target, req.Overrides)
		if err != nil {
			return fmt.Errorf("plan %s scan: %w", req.Mode.Name(), err)
		}
		planMu.Lock()
		if returned {
			planMu.Unlock()
			closePlan(p)
			return ctx.Err()
		}
		plan = p
		planMu.Unlock()
		result, err = runPlan(ctx, p, scan.WithMaxFileSize(req.MaxFileSize))
		if err != nil {
			return fmt.Errorf("run %s scan: %w", req.Mode.Name(), err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Most digests come from planning; a mode whose digests depend on scan
	// output supplies a post-scan hook. Merge so the encoder sees one map.
	hashMap := plan.Hashes
	if plan.PostScanHashes != nil {
		hashMap = mergeHashMaps(hashMap, plan.PostScanHashes(result.Inventory))
	}

	// Request fields refine the mode's component identity: an explicit ID or
	// version wins over anything the planner derived from the target. The
	// series key is built from the final values so the serial derivation and
	// the SBOM's root component can never disagree.
	component := plan.Component
	if req.ComponentID != "" {
		component.ID = req.ComponentID
	}
	if req.ComponentVersion != "" {
		component.Version = req.ComponentVersion
	}

	err = sbom.Encode(out, sbom.Options{
		Inventory: result.Inventory,
		Component: component,
		Series: bom.Series{
			Mode:    req.Mode.Name(),
			ID:      component.ID,
			Version: component.Version,
			Serial:  serial,
		},
		Lifecycle:  plan.Lifecycle,
		Author:     req.Author,
		Hashes:     hashMap,
		Licenses:   plan.Licenses,
		Graph:      plan.Graph,
		Extras:     plan.ExtraComponents,
		OwnedFiles: plan.OwnedFiles,
		Now:        req.Now,
		NewSerial:  req.NewSerial,
	})
	if err != nil {
		return nil, fmt.Errorf("encode sbom: %w", err)
	}

	return &Result{FailedPlugins: failedPlugins(result.PluginStatuses)}, nil
}

// closePlan runs the plan's cleanup hook, if any. A failed cleanup does not
// change the generation's outcome (the SBOM is already written or the scan
// already failed), so it is reported as a warning naming what may be left behind.
func closePlan(plan *mode.Plan) {
	if plan == nil || plan.Close == nil {
		return
	}
	if err := plan.Close(); err != nil {
		slog.Warn("could not release scan resources; temporary files may remain in the temp directory", "error", err)
	}
}

// runPlan dispatches to the matching scalibr scan: a container scan when the
// mode opened an image, otherwise a filesystem scan over the configured scan
// roots. Keeping the branch here lets internal/scan stay free of mode types.
func runPlan(ctx context.Context, plan *mode.Plan, opts ...scan.Option) (*scan.Result, error) {
	if plan.Image != nil {
		return scan.RunContainer(ctx, plan.Image, plan.Config, opts...)
	}
	return scan.Run(ctx, plan.Config, opts...)
}

// errScanTimeout marks a scan abandoned by the request's timeout.
var errScanTimeout = errors.New("scan timed out")

// withTimeout runs fn under a deadline of d (none when d is 0) and returns
// when fn does or when the deadline passes, whichever is first.
//
// The deadline is passed down as a context, which bounds everything that
// honours one: scalibr's walk and enrichers (the deps.dev licence lookups),
// and registry pulls. Not every step does — a planning-time walk or a read
// blocked in the kernel never looks at a context — so fn runs on its own
// goroutine and is abandoned at the deadline rather than awaited. That is
// safe in a one-shot CLI: nothing has been written yet (encoding happens only
// after fn returns), and the process exits right after this error.
func withTimeout(ctx context.Context, d time.Duration, fn func(context.Context) error) error {
	if d <= 0 {
		return fn(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- fn(ctx) }()
	select {
	case err := <-done:
		// A scan that returned after its deadline may have been cut short
		// without saying so (a step that treats cancellation as "no more
		// results"); never encode it as if it were complete.
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w after %s; no SBOM written", errScanTimeout, d)
		}
		return err
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w after %s; no SBOM written", errScanTimeout, d)
		}
		return ctx.Err()
	}
}

// mergeHashMaps folds extra into base, tolerating nil on either side.
func mergeHashMaps(base, extra hashes.Map) hashes.Map {
	if len(extra) == 0 {
		return base
	}
	if base == nil {
		return extra
	}
	base.Merge(extra)
	return base
}
