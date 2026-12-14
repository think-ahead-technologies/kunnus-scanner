// ABOUTME: Drift guard: every scalibr plugin kunnus can select that reads the real scan-root path is audited and allowlisted.
// ABOUTME: Such plugins bypass the confined safeio.RootFS, so a new one (or a scalibr upgrade that adds one) must be reviewed.
package mode_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/plugin"
	pl "github.com/google/osv-scalibr/plugin/list"

	"github.com/think-ahead/kunnus-scanner/internal/ecosystem"
	"github.com/think-ahead/kunnus-scanner/internal/mode"
	osmode "github.com/think-ahead/kunnus-scanner/internal/mode/os"
)

const scalibrModule = "github.com/google/osv-scalibr"

// realPathReaders lists the selectable scalibr plugins whose source touches
// the scan root's real on-disk path (ScanInput.Root or GetRealPath) rather
// than only ScanInput.FS, with the audit that makes each acceptable. A read
// through such a path would bypass safeio.RootFS: an absolute symlink on it
// would resolve on the scanning host.
//
// ScanInput.OpenOSPath is not matched: it hands back the in-place host path
// only when the scan root's FS is a plain os.DirFS, and copies the file through
// the FS otherwise. Modes give scalibr a safeio.RootFS (TestPlan_ScanRootIsConfined
// in mode/os and mode/repo), so every OpenOSPath read is confined.
var realPathReaders = map[string]string{
	"os/rpm": "GetRealPath() copies the database through ScanInput.FS (scalibrfs.openReader) " +
		"into a temp file, so the read goes through safeio.RootFS; Root is otherwise only " +
		"tested for emptiness. os-release is read through input.FS.",
}

// realPathUse matches a plugin's source touching the real scan-root path.
var realPathUse = regexp.MustCompile(`\binput\.Root\b|\.GetRealPath\(`)

// TestSelectablePluginsReadingRealPathsAreAudited loads every scalibr plugin a
// default os scan (each target OS) or repo scan (every registered ecosystem)
// can select, greps its package source for real-path access, and requires each
// hit to be in realPathReaders, and each entry there to still be hit. --enable
// can add arbitrary plugins and is outside this guard.
func TestSelectablePluginsReadingRealPathsAreAudited(t *testing.T) {
	srcDir := scalibrSourceDir(t)

	hits := map[string]bool{}
	for _, p := range selectablePlugins(t) {
		pkg := pluginPackage(p)
		rel, ok := strings.CutPrefix(pkg, scalibrModule+"/")
		if !ok {
			continue // kunnus-native plugin: reads through input.FS, reviewed in-tree
		}
		if readsRealPath(t, filepath.Join(srcDir, filepath.FromSlash(rel))) {
			hits[p.Name()] = true
		}
	}

	for name := range hits {
		if _, ok := realPathReaders[name]; !ok {
			t.Errorf("plugin %q reads the scan root by its real path, bypassing safeio.RootFS; "+
				"audit which paths it builds from Root and record it in realPathReaders", name)
		}
	}
	for name := range realPathReaders {
		if !hits[name] {
			t.Errorf("realPathReaders lists %q, which is no longer selectable or no longer reads real paths; drop the entry", name)
		}
	}
}

// selectablePlugins returns the plugins of a default os plan per target OS
// and of a repo selection spanning every registered ecosystem.
func selectablePlugins(t *testing.T) []plugin.Plugin {
	t.Helper()
	var out []plugin.Plugin
	for _, target := range []string{"linux", "windows", "mac"} {
		// An empty root detects no distro, so linux falls back to every Linux plugin.
		plan, err := osmode.New().Plan(context.Background(), t.TempDir(), mode.Overrides{TargetOS: target})
		if err != nil {
			t.Fatalf("os Plan(%s): %v", target, err)
		}
		// The plan holds the root directory open; Windows cannot delete it
		// in t.TempDir's cleanup until it is released.
		t.Cleanup(func() { _ = plan.Close() })
		out = append(out, plan.Config.Plugins...)
	}

	var names []string
	for _, eco := range ecosystem.All() {
		names = append(names, eco.Name)
	}
	repoPlugins, err := pl.FromNames(ecosystem.PluginsFor(names), nil)
	if err != nil {
		t.Fatalf("load repo plugins: %v", err)
	}
	return append(out, plugin.FilterByCapabilities(repoPlugins, &plugin.Capabilities{OS: plugin.OSAny})...)
}

func pluginPackage(p plugin.Plugin) string {
	ty := reflect.TypeOf(p)
	for ty.Kind() == reflect.Pointer {
		ty = ty.Elem()
	}
	return ty.PkgPath()
}

// readsRealPath reports whether any non-test Go file in dir touches the real
// scan-root path.
func readsRealPath(t *testing.T, dir string) bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go sources for plugin package at %s (err %v)", dir, err)
	}
	sort.Strings(files)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if realPathUse.Match(src) {
			return true
		}
	}
	return false
}

// scalibrSourceDir locates the scalibr module source the build uses.
func scalibrSourceDir(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", scalibrModule).Output()
	if err != nil {
		t.Fatalf("go list %s: %v", scalibrModule, err)
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" {
		t.Fatalf("go list %s returned no module directory", scalibrModule)
	}
	return dir
}
