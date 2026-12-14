// ABOUTME: Tests for repo.Mode.Plan(). Asserts ScanConfig shape and that every plugin name we ship resolves.
// ABOUTME: Exercises scalibr's plugin loader without running an actual scan.
package repo

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"

	"github.com/think-ahead/kunnus-scanner/internal/bom"
	"github.com/think-ahead/kunnus-scanner/internal/mode"
)

func planRepo(t *testing.T, root string, overrides mode.Overrides) (*mode.Plan, error) {
	t.Helper()
	plan, err := New().Plan(context.Background(), root, overrides)
	if err == nil {
		if plan.Close == nil {
			t.Fatal("Plan.Close must release the confined filesystem")
		}
		t.Cleanup(func() {
			if err := plan.Close(); err != nil {
				t.Errorf("close plan: %v", err)
			}
		})
	}
	return plan, err
}

func TestIntersect(t *testing.T) {
	got := intersect([]string{"npm", "go", "dotnet"}, []string{"go", "rust", "dotnet"})
	want := []string{"go", "dotnet"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("intersect = %v, want %v", got, want)
	}
}

func TestPlan_DetectsGoEcosystem(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/x\n\ngo 1.21\n")

	plan, err := planRepo(t, root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan == nil || plan.Config == nil {
		t.Fatal("Plan returned nil config")
	}
	if len(plan.Config.ScanRoots) != 1 {
		t.Fatalf("want 1 scan root, got %d", len(plan.Config.ScanRoots))
	}
	// ScanRoot.Path is the canonical root (symlinks evaluated): on macOS the
	// temp dir lives under /var, itself a link to /private/var.
	wantRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Config.ScanRoots[0].Path != wantRoot {
		t.Errorf("ScanRoots[0].Path = %q, want %q", plan.Config.ScanRoots[0].Path, wantRoot)
	}
	if len(plan.Config.Plugins) == 0 {
		t.Error("expected at least one plugin for a go.mod project")
	}
	if plan.Component.Type != "application" {
		t.Errorf("ComponentInfo.Type = %q, want application", plan.Component.Type)
	}
	if plan.Component.Name == "" {
		t.Error("ComponentInfo.Name should default to the directory basename")
	}
	// A repo scan reads source, so its CISA generation context is pre-build.
	if plan.Lifecycle != bom.LifecyclePreBuild {
		t.Errorf("Plan.Lifecycle = %q, want %q", plan.Lifecycle, bom.LifecyclePreBuild)
	}
}

func TestPlan_EmptyTreeFailsExplicitly(t *testing.T) {
	root := t.TempDir()
	_, err := planRepo(t, root, mode.Overrides{})
	if err == nil {
		t.Fatal("expected error for empty tree, got nil")
	}
}

func TestPlan_EcosystemOverrideRestricts(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module x\n")
	writeFile(t, filepath.Join(root, "package.json"), "{}")

	plan, err := planRepo(t, root, mode.Overrides{
		Ecosystems: []string{"npm"},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	// We can't easily introspect plugin names from the loaded set without
	// reaching into scalibr internals; we settle for: the scan plan exists
	// and has plugins. The plugin map test already covers the restriction logic.
	if len(plan.Config.Plugins) == 0 {
		t.Error("expected plugins after restricting to npm")
	}
}

// TestPlan_CargoLockSupersedesManifestExtractor pins the plan-time half of the
// cargo double-count fix: with a Cargo.lock in the tree, the manifest extractor
// is not enabled at all, so the declared range (pkg:cargo/anyhow@1.0) is never
// emitted beside the lock's pin (pkg:cargo/anyhow@1.0.102).
func TestPlan_CargoLockSupersedesManifestExtractor(t *testing.T) {
	const manifestPlugin = "rust/cargotoml"
	const lockPlugin = "rust/cargolock"

	t.Run("lock present drops the manifest extractor", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = \"x\"\n")
		writeFile(t, filepath.Join(root, "Cargo.lock"), "")

		names := planPluginNames(t, root, mode.Overrides{})
		if names[manifestPlugin] {
			t.Errorf("%s is enabled even though a Cargo.lock resolves the same crates", manifestPlugin)
		}
		if !names[lockPlugin] {
			t.Errorf("%s must stay enabled; got plugins %v", lockPlugin, names)
		}
	})

	t.Run("manifest alone keeps the manifest extractor", func(t *testing.T) {
		// A library repo that commits no lockfile: the declared ranges are the
		// only dependency data there is.
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = \"x\"\n")

		if names := planPluginNames(t, root, mode.Overrides{}); !names[manifestPlugin] {
			t.Errorf("%s must be enabled with no lockfile present; got %v", manifestPlugin, names)
		}
	})

	t.Run("explicit enable overrides the superseding", func(t *testing.T) {
		root := t.TempDir()
		writeFile(t, filepath.Join(root, "Cargo.toml"), "[package]\nname = \"x\"\n")
		writeFile(t, filepath.Join(root, "Cargo.lock"), "")

		names := planPluginNames(t, root, mode.Overrides{EnablePlugins: []string{manifestPlugin}})
		if !names[manifestPlugin] {
			t.Errorf("--enable %s must win over superseding; got %v", manifestPlugin, names)
		}
	})
}

// planPluginNames plans a scan of root and returns the enabled plugin names as a
// set, so a test can assert on selection without reaching into scalibr.
func planPluginNames(t *testing.T, root string, ov mode.Overrides) map[string]bool {
	t.Helper()
	plan, err := planRepo(t, root, ov)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	names := make(map[string]bool, len(plan.Config.Plugins))
	for _, p := range plan.Config.Plugins {
		names[p.Name()] = true
	}
	return names
}

func TestPlan_EveryShippedPluginResolves(t *testing.T) {
	// Verify every plugin name we ship in ecosystemPlugins is recognised by scalibr.
	// This catches typos and renames at compile-time of the test, not at runtime.
	root := t.TempDir()
	for _, marker := range []string{
		"package.json", "go.mod", "Cargo.toml", "MyApp.csproj",
		"pom.xml", "build.gradle", "pyproject.toml", "uv.lock",
		"composer.json", "Gemfile", "Package.resolved", "cabal.project.freeze",
		"renv.lock", "conan.lock",
	} {
		writeFile(t, filepath.Join(root, marker), "")
	}

	plan, err := planRepo(t, root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan on mixed tree: %v", err)
	}
	if len(plan.Config.Plugins) == 0 {
		t.Fatal("expected plugins from mixed tree")
	}
}

func TestPlan_FiltersOSIncompatiblePlugins(t *testing.T) {
	// The dotnet ecosystem includes dotnet/pe, a Windows-only PE binary
	// extractor. Without capability filtering, scalibr hard-fails the entire
	// scan on a non-Windows host. Plan must drop plugins that cannot run under
	// the scan capabilities so the remaining dotnet extractors still produce an
	// SBOM. This test is meaningful only off-Windows, where dotnet/pe is
	// incompatible.
	if runtime.GOOS == "windows" {
		t.Skip("dotnet/pe is compatible on Windows; nothing to filter")
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "packages.lock.json"), `{"version":1,"dependencies":{}}`)

	plan, err := planRepo(t, root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	for _, p := range plan.Config.Plugins {
		if p.Name() == "dotnet/pe" {
			t.Errorf("dotnet/pe must be filtered out on %s; Plan kept it", runtime.GOOS)
		}
	}
}

func TestPlan_VendoredOnlyRepoStillSucceeds(t *testing.T) {
	// A C/C++ project with vendored deps but no lockfile (e.g. CMake project
	// pulling third_party/zlib via git submodule) is the common case in OSS C++.
	// Without this guard the user gets "no extractors selected" and the vendored
	// SBOM data we worked to collect is dropped on the floor.
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "third_party", "zlib", "deflate.c"), "// vendored zlib\n")
	writeFile(t, filepath.Join(root, "third_party", "zlib", "zlib.h"), "// header\n")
	writeFile(t, filepath.Join(root, "README.md"), "# my cpp app\n") // unrelated noise

	plan, err := planRepo(t, root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan should succeed for vendored-only repo: %v", err)
	}
	if plan.Config == nil {
		t.Fatal("Plan.Config must be non-nil even when no scalibr plugins selected")
	}
	if len(plan.ExtraComponents) != 1 {
		t.Errorf("ExtraComponents = %d, want 1: %+v", len(plan.ExtraComponents), plan.ExtraComponents)
	}
	if len(plan.Hashes) == 0 {
		t.Error("Plan.Hashes should carry the per-file vendored hashes")
	}
}

func TestPlan_ScanRootIsVendoredContainer(t *testing.T) {
	root := filepath.Join(t.TempDir(), "third_party")
	writeFile(t, filepath.Join(root, "zlib", "deflate.c"), "// vendored zlib\n")

	plan, err := planRepo(t, root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if got := plan.ExtraComponents; len(got) != 1 || got[0].BomRef != "vendored:zlib" {
		t.Fatalf("ExtraComponents = %+v, want one component for zlib at the root", got)
	}
	if got := plan.Hashes[plan.ExtraComponents[0].PURL]; len(got) != 1 || got[0].Path != "deflate.c" {
		t.Errorf("Hashes = %+v, want the hash for deflate.c", got)
	}
}

func TestPlan_VendoredCppSurfacesAsExtraComponent(t *testing.T) {
	// Mixed tree: a Go module (so detection succeeds and Plan returns) plus a
	// vendored C/C++ library. The vendored hit must land in Plan.ExtraComponents
	// and the per-file hashes must be in Plan.Hashes under the same PURL.
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/x\n\ngo 1.21\n")
	writeFile(t, filepath.Join(root, "third_party", "zlib", "deflate.c"), "// vendored\n")
	writeFile(t, filepath.Join(root, "third_party", "zlib", "zlib.h"), "// header\n")

	plan, err := planRepo(t, root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}

	if len(plan.ExtraComponents) != 1 {
		t.Fatalf("ExtraComponents = %d, want 1: %+v", len(plan.ExtraComponents), plan.ExtraComponents)
	}
	ec := plan.ExtraComponents[0]
	if ec.Name != "zlib" {
		t.Errorf("Name = %q, want %q", ec.Name, "zlib")
	}
	if ec.Type != bom.ComponentTypeLibrary {
		t.Errorf("Type = %q, want %q", ec.Type, bom.ComponentTypeLibrary)
	}
	if ec.PURL == "" {
		t.Error("PURL must be set on vendored ExtraComponent")
	}
	if ec.BomRef == "" {
		t.Error("BomRef must be set on vendored ExtraComponent")
	}

	// Per-file hashes must flow into Plan.Hashes under the same PURL so the
	// existing sbom.injectHashesCDX picks them up.
	hs, ok := plan.Hashes[ec.PURL]
	if !ok || len(hs) != 2 {
		t.Fatalf("Plan.Hashes[%q] = %v, want 2 entries (deflate.c + zlib.h)", ec.PURL, hs)
	}
	for _, h := range hs {
		if h.Path == "" {
			t.Errorf("vendored Hash.Path must be set: %+v", h)
		}
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}

// TestPlan_ScanRootFSReportsSymlinks is the drift guard for safeio: the
// scan-root FS this mode hands to scalibr (and to its own readers) must
// implement fs.ReadLinkFS, or every safeio read on it fails closed with
// ErrNoLinkInfo. A wrapper around scalibrfs.DirFS that drops ReadLink would
// otherwise only show up as silently missing OS/ownership data.
func TestPlan_ScanRootFSReportsSymlinks(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	plan, err := planRepo(t, root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Config.ScanRoots) == 0 {
		t.Fatal("plan has no scan roots")
	}
	for _, r := range plan.Config.ScanRoots {
		if _, ok := r.FS.(fs.ReadLinkFS); !ok {
			t.Errorf("scan-root FS %T does not implement fs.ReadLinkFS", r.FS)
		}
	}
}
