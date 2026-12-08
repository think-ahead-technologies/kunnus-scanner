// ABOUTME: Per-plugin panic isolation and the per-file size limit, applied to every plugin at the scan seam.
// ABOUTME: A panicking or oversized-input extractor/enricher becomes a recorded plugin failure, not a crashed scan (CRA Annex I (2)(h)).
package scan

import (
	"context"
	"fmt"
	"log/slog"
	"reflect"
	"strings"

	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"

	"github.com/think-ahead/kunnus-scanner/internal/guard"
)

// Option tunes a scan run.
type Option func(*options)

type options struct {
	maxFileSize int64
}

// WithMaxFileSize fails, instead of reading, any file larger than n bytes that
// an extractor asks for. The extractor is recorded as failed for that file
// (so the CLI exits non-zero) and the rest of the scan continues — unlike
// scalibr's own ScanConfig.MaxFileSize, which skips such files silently and
// would let a component go missing without a trace. n <= 0 disables the limit.
func WithMaxFileSize(n int64) Option {
	return func(o *options) { o.maxFileSize = n }
}

// isolate wraps every filesystem extractor and enricher in plugins so that a
// panic inside it is recovered and reported as that plugin's failure, and so
// that the per-file size limit is enforced. Other plugin kinds pass through.
//
// Plugins adapted from veles secret detectors/validators are left unwrapped:
// scalibr finds those by concrete type to fold them into one veles engine, and
// a wrapper would hide them. Kunnus never enables them by default.
func isolate(plugins []plugin.Plugin, o options) []plugin.Plugin {
	out := make([]plugin.Plugin, 0, len(plugins))
	for _, p := range plugins {
		switch {
		case isVelesAdapter(p):
			out = append(out, p)
		case asExtractor(p) != nil:
			// A plugin that is both an extractor and an enricher keeps only
			// its extractor role here. None exists today; one would need a
			// decorator implementing both interfaces.
			out = append(out, &safeExtractor{Extractor: asExtractor(p), maxFileSize: o.maxFileSize})
		case asEnricher(p) != nil:
			out = append(out, &safeEnricher{Enricher: asEnricher(p)})
		default:
			out = append(out, p)
		}
	}
	return out
}

func asExtractor(p plugin.Plugin) filesystem.Extractor {
	if e, ok := p.(filesystem.Extractor); ok {
		return e
	}
	return nil
}

func asEnricher(p plugin.Plugin) enricher.Enricher {
	if e, ok := p.(enricher.Enricher); ok {
		return e
	}
	return nil
}

// isVelesAdapter reports whether p is one of scalibr's veles adapters
// (extractor/filesystem/secrets/convert, enricher/secrets/convert), which
// scalibr type-asserts on their unexported concrete types. The match is by
// package path; TestIsolate_RealVelesAdaptersPassThroughUnwrapped fails if a
// scalibr upgrade moves them.
func isVelesAdapter(p plugin.Plugin) bool {
	t := reflect.TypeOf(p)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t != nil && strings.HasSuffix(t.PkgPath(), "/secrets/convert")
}

// safeExtractor recovers panics in FileRequired and Extract, and refuses files
// over the size limit with an explicit error.
type safeExtractor struct {
	filesystem.Extractor
	maxFileSize int64
}

// FileRequired runs the wrapped check; a panic there is logged and treated as
// "not required", since FileRequired has no error channel.
func (e *safeExtractor) FileRequired(api filesystem.FileAPI) (required bool) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("extractor panicked in FileRequired; file skipped",
				"plugin", e.Name(),
				"path", api.Path(),
				"err", panicError("FileRequired", r),
			)
			required = false
		}
	}()
	return e.Extractor.FileRequired(api)
}

// Extract runs the wrapped extractor. A panic becomes an error, which scalibr
// records against this plugin (and the CLI turns into exit code 1 while still
// writing the SBOM); an inventory produced before the panic is discarded.
func (e *safeExtractor) Extract(ctx context.Context, in *filesystem.ScanInput) (inv inventory.Inventory, err error) {
	if e.maxFileSize > 0 && in != nil && in.Info != nil && in.Info.Mode().IsRegular() && in.Info.Size() > e.maxFileSize {
		slog.Warn("file exceeds the per-file size limit; not extracted",
			"plugin", e.Name(),
			"path", in.Path,
			"size", in.Info.Size(),
			"limit", e.maxFileSize,
		)
		return inventory.Inventory{}, fmt.Errorf("%s: %d bytes exceeds the %d-byte per-file size limit", in.Path, in.Info.Size(), e.maxFileSize)
	}
	defer func() {
		if r := recover(); r != nil {
			path := ""
			if in != nil {
				path = in.Path
			}
			err = panicError("extract "+path, r)
			slog.Warn("extractor panicked; plugin recorded as failed",
				"plugin", e.Name(),
				"path", path,
				"err", err,
			)
			inv = inventory.Inventory{}
		}
	}()
	return e.Extractor.Extract(ctx, in)
}

// safeEnricher recovers panics in Enrich and reports them as the enricher's
// failure. Packages it mutated before panicking keep those mutations — the
// inventory is shared — which is no worse than the partial work an enricher
// returning an error mid-run leaves behind.
type safeEnricher struct {
	enricher.Enricher
}

func (e *safeEnricher) Enrich(ctx context.Context, in *enricher.ScanInput, inv *inventory.Inventory) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = panicError("enrich", r)
			slog.Warn("enricher panicked; plugin recorded as failed",
				"plugin", e.Name(),
				"err", err,
			)
		}
	}()
	return e.Enricher.Enrich(ctx, in, inv)
}

// panicError renders a recovered value through guard, which keeps runtime
// error messages but never echoes an arbitrary panic value (it may be built
// from file content).
func panicError(what string, r any) error {
	return guard.FromPanic(what, r)
}
