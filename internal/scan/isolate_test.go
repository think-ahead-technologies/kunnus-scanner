// ABOUTME: Tests for per-plugin panic isolation and the per-file size limit at the scan seam.
// ABOUTME: The panic case is real: scalibr's own pnpm-lock extractor on the yaml.v3 merge-key reproducer.
package scan

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/extractor"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	pl "github.com/google/osv-scalibr/plugin/list"

	"github.com/think-ahead/kunnus-scanner/internal/guard"
)

// mergeKeyCrasher makes gopkg.in/yaml.v3 v3.0.1 panic (see internal/yamlx).
// scalibr's javascript/pnpmlock extractor decodes pnpm-lock.yaml with that
// library and has no recover of its own.
const mergeKeyCrasher = "<< :\n <<:\n? </(:on:!  << : 4B\n/< : 4B\n"

func repoConfig(t *testing.T, root string, names ...string) *scalibr.ScanConfig {
	t.Helper()
	plugins, err := pl.FromNames(names, nil)
	if err != nil {
		t.Fatalf("FromNames(%v): %v", names, err)
	}
	return &scalibr.ScanConfig{
		ScanRoots:    []*scalibrfs.ScanRoot{{FS: scalibrfs.DirFS(root), Path: root}},
		Plugins:      plugins,
		Capabilities: &plugin.Capabilities{OS: plugin.OSAny},
	}
}

// failedPlugin returns the per-file error messages scalibr recorded for the
// named plugin, and whether it was marked failed at all.
func failedPlugin(res *Result, name string) (string, bool) {
	for _, ps := range res.PluginStatuses {
		if ps == nil || ps.Name != name || ps.Status == nil || ps.Status.FailureReason == "" {
			continue
		}
		var msgs []string
		for _, fe := range ps.Status.FileErrors {
			msgs = append(msgs, fe.FilePath+": "+fe.ErrorMessage)
		}
		return strings.Join(msgs, "; "), true
	}
	return "", false
}

func TestRun_ScalibrExtractorPanicIsAPluginFailure(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "pnpm-lock.yaml"), mergeKeyCrasher)
	writeFile(t, filepath.Join(root, "go.mod"),
		"module example.com/x\n\ngo 1.21\n\nrequire github.com/stretchr/testify v1.8.0\n")

	res, err := Run(context.Background(), repoConfig(t, root, "javascript/pnpmlock", "go/gomod"))
	if err != nil {
		t.Fatalf("Run: %v (a single panicking extractor must not fail the scan)", err)
	}
	reason, failed := failedPlugin(res, "javascript/pnpmlock")
	if !failed {
		t.Fatalf("javascript/pnpmlock not recorded as failed; statuses: %+v", res.PluginStatuses)
	}
	if !strings.Contains(reason, "recovered panic") {
		t.Errorf("failure reason %q does not say the plugin panicked", reason)
	}
	if strings.Contains(reason, "4B") {
		t.Errorf("failure reason %q echoes file content", reason)
	}
	// The other extractor's output survives.
	if !slices.ContainsFunc(res.Inventory.Packages, func(p *extractor.Package) bool { return strings.Contains(p.Name, "testify") }) {
		t.Errorf("go.mod packages lost beside the panicking extractor: %v", packageNames(res))
	}
}

func TestRun_MaxFileSizeIsAnExplicitFailure(t *testing.T) {
	root := t.TempDir()
	gomod := "module example.com/x\n\ngo 1.21\n\nrequire github.com/stretchr/testify v1.8.0\n"
	writeFile(t, filepath.Join(root, "go.mod"), gomod)

	res, err := Run(context.Background(), repoConfig(t, root, "go/gomod"), WithMaxFileSize(int64(len(gomod)-1)))
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	reason, failed := failedPlugin(res, "go/gomod")
	if !failed || !strings.Contains(reason, "size limit") {
		t.Fatalf("an oversized go.mod must fail go/gomod explicitly; reason=%q statuses=%+v", reason, res.PluginStatuses)
	}
	if len(res.Inventory.Packages) != 0 {
		t.Errorf("an oversized file must not be extracted, got %v", packageNames(res))
	}

	// At the limit, and with the limit disabled, the file is read.
	for _, limit := range []int64{int64(len(gomod)), 0} {
		res, err := Run(context.Background(), repoConfig(t, root, "go/gomod"), WithMaxFileSize(limit))
		if err != nil {
			t.Fatalf("Run(limit=%d): %v", limit, err)
		}
		if _, failed := failedPlugin(res, "go/gomod"); failed || len(res.Inventory.Packages) == 0 {
			t.Errorf("limit=%d: want go.mod extracted, got failed=%v packages=%v", limit, failed, packageNames(res))
		}
	}
}

func TestRun_DoesNotMutateCallerConfig(t *testing.T) {
	root := t.TempDir()
	cfg := repoConfig(t, root, "go/gomod")
	before := slices.Clone(cfg.Plugins)
	if _, err := Run(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(before, cfg.Plugins) {
		t.Error("Run replaced the caller's plugin list")
	}
}

// panickingEnricher is a fault-injection plugin, not a stand-in for a real
// dependency: no shipped enricher panics on demand, and the decorator's
// contract is what is under test.
type panickingEnricher struct{}

func (panickingEnricher) Name() string                       { return "test/panicking-enricher" }
func (panickingEnricher) Version() int                       { return 0 }
func (panickingEnricher) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (panickingEnricher) RequiredPlugins() []string          { return nil }
func (panickingEnricher) Enrich(context.Context, *enricher.ScanInput, *inventory.Inventory) error {
	m := map[any]bool{}
	m[map[string]any{}] = true // runtime panic: unhashable map key
	return nil
}

func TestIsolate_EnricherPanicBecomesError(t *testing.T) {
	wrapped := isolate([]plugin.Plugin{panickingEnricher{}}, options{})
	e, ok := wrapped[0].(enricher.Enricher)
	if !ok {
		t.Fatalf("wrapped enricher lost its interface: %T", wrapped[0])
	}
	if e.Name() != "test/panicking-enricher" {
		t.Errorf("Name() = %q; the wrapper must keep the plugin's identity", e.Name())
	}
	err := e.Enrich(context.Background(), &enricher.ScanInput{}, &inventory.Inventory{})
	if !errors.Is(err, guard.ErrPanic) {
		t.Fatalf("Enrich: got %v, want ErrPanic", err)
	}
}

// TestIsolate_RealVelesAdaptersPassThroughUnwrapped guards isVelesAdapter's
// package-path match against a scalibr upgrade moving the convert packages:
// wrapped veles adapters would silently drop out of scalibr's veles engine.
func TestIsolate_RealVelesAdaptersPassThroughUnwrapped(t *testing.T) {
	plugins, err := pl.FromNames([]string{"secrets/anthropicapikey", "secrets/anthropicapikeyworkspacevalidate"}, nil)
	if err != nil {
		t.Fatalf("FromNames: %v", err)
	}
	var extractors, enrichers int
	for i, p := range isolate(plugins, options{}) {
		if p != plugins[i] {
			t.Errorf("veles adapter %s (%T) was wrapped as %T", plugins[i].Name(), plugins[i], p)
		}
		if asExtractor(p) != nil {
			extractors++
		}
		if asEnricher(p) != nil {
			enrichers++
		}
	}
	if extractors == 0 || enrichers == 0 {
		t.Errorf("want a real veles extractor and enricher, got %d extractors, %d enrichers", extractors, enrichers)
	}
}
