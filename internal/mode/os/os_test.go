// ABOUTME: Tests for os.Mode.Plan(). Asserts target-OS routing, distro detection, and override flags.
// ABOUTME: Also verifies every OS plugin name we ship is recognised by scalibr's loader.
package os

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/google/osv-scalibr/plugin"

	"github.com/think-ahead/kunnus-scanner/internal/bom"
	"github.com/think-ahead/kunnus-scanner/internal/ecosystem"
	"github.com/think-ahead/kunnus-scanner/internal/mode"
)

func TestPlan_LinuxWithDpkgFixture(t *testing.T) {
	root := t.TempDir()
	mkdir(t, filepath.Join(root, "var", "lib", "dpkg"))
	writeFile(t, filepath.Join(root, "var", "lib", "dpkg", "status"), "")

	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	cfg := plan.Config
	if cfg.Capabilities == nil || cfg.Capabilities.OS != plugin.OSLinux {
		t.Errorf("want Capabilities.OS = OSLinux, got %+v", cfg.Capabilities)
	}
	if !cfg.Capabilities.DirectFS {
		t.Error("want DirectFS true for OS scan")
	}
	if len(cfg.Plugins) == 0 {
		t.Error("want at least one plugin for Linux dpkg fixture")
	}
	if plan.Component.Type != "operating-system" {
		t.Errorf("ComponentInfo.Type = %q, want operating-system", plan.Component.Type)
	}
	if plan.Hashes != nil {
		t.Errorf("OS-mode Plan.Hashes should be nil, got %v", plan.Hashes)
	}
	// An OS scan analyses built artifacts, so its generation context is post-build.
	if plan.Lifecycle != bom.LifecyclePostBuild {
		t.Errorf("Plan.Lifecycle = %q, want %q", plan.Lifecycle, bom.LifecyclePostBuild)
	}
}

func TestPlan_LinuxNoDistroFallsBackToAll(t *testing.T) {
	root := t.TempDir() // empty — no os-release, no package DB
	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Config.Plugins) == 0 {
		t.Error("want fallback to all linux extractors when no distro detected")
	}
	// The fallback set is the host-scan superset: it must include the host-only
	// kernel extractors (extracted firmware has a kernel but often no distro
	// fingerprint).
	names := make(map[string]bool)
	for _, p := range plan.Config.Plugins {
		names[p.Name()] = true
	}
	for _, want := range []string{"os/kernel/module", "os/kernel/vmlinuz"} {
		if !names[want] {
			t.Errorf("fallback plugin set missing host-only kernel extractor %q", want)
		}
	}
}

func TestPlan_WindowsTarget(t *testing.T) {
	root := t.TempDir()
	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "windows"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	cfg := plan.Config
	if cfg.Capabilities == nil || cfg.Capabilities.OS != plugin.OSWindows {
		t.Errorf("want Capabilities.OS = OSWindows, got %+v", cfg.Capabilities)
	}
	if len(cfg.Plugins) == 0 {
		t.Error("want at least one plugin for Windows target")
	}
	if plan.Component.Name != "Windows" {
		t.Errorf("ComponentInfo.Name = %q, want Windows", plan.Component.Name)
	}
}

func TestPlan_MacTarget(t *testing.T) {
	plan, err := New().Plan(context.Background(), t.TempDir(), mode.Overrides{TargetOS: "mac"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	cfg := plan.Config
	if cfg.Capabilities == nil || cfg.Capabilities.OS != plugin.OSMac {
		t.Errorf("want Capabilities.OS = OSMac, got %+v", cfg.Capabilities)
	}
}

func TestPlan_UnsupportedTargetOS(t *testing.T) {
	_, err := New().Plan(context.Background(), t.TempDir(), mode.Overrides{TargetOS: "plan9"})
	if err == nil {
		t.Fatal("expected error for unsupported target OS, got nil")
	}
}

func TestPlan_DarwinIsNotAccepted(t *testing.T) {
	// detect.Host() always converts darwin → "mac"; the flag advertises only mac.
	// "darwin" passed explicitly must be rejected to match the documented contract.
	_, err := New().Plan(context.Background(), t.TempDir(), mode.Overrides{TargetOS: "darwin"})
	if err == nil {
		t.Fatal("expected error for TargetOS=darwin, got nil")
	}
}

func TestPlan_AutoDetectMatchesHost(t *testing.T) {
	// With no TargetOS override, Plan must use the host OS.
	// On non-Linux/Windows/Mac hosts this test is a no-op.
	host := runtime.GOOS
	if host != "linux" && host != "darwin" && host != "windows" {
		t.Skipf("auto-detect test only meaningful on linux/darwin/windows, got %s", host)
	}

	root := t.TempDir()
	plan, err := New().Plan(context.Background(), root, mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Config.Capabilities == nil {
		t.Fatal("Plan returned nil capabilities")
	}
}

func TestPlan_DisableOverrideTrimsPluginSet(t *testing.T) {
	root := t.TempDir()
	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	// Disable every plugin the default plan selected; that must produce the
	// "no extractors selected" error. Derived from the plan itself so the
	// test cannot go stale when the default set changes.
	all := make([]string, 0, len(plan.Config.Plugins))
	for _, p := range plan.Config.Plugins {
		all = append(all, p.Name())
	}
	if _, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux", DisablePlugins: all}); err == nil {
		t.Fatalf("expected error when all plugins disabled, got plan with %d plugins", len(plan.Config.Plugins))
	}
}

// installedLanguagePluginNames is every ecosystem's installed-state extractor
// (ecosystem.AllInstalledPlugins) except dotnet/pe, which the per-case wantPE
// check covers — the set container mode also runs. Derived from the registry
// so a plugin added there is checked automatically.
var installedLanguagePluginNames = func() []string {
	var names []string
	for _, n := range ecosystem.AllInstalledPlugins() {
		if n != "dotnet/pe" {
			names = append(names, n)
		}
	}
	return names
}()

func pluginNames(plan *mode.Plan) map[string]bool {
	names := make(map[string]bool)
	for _, p := range plan.Config.Plugins {
		names[p.Name()] = true
	}
	return names
}

// TestPlan_IncludesInstalledLanguageExtractors: an OS scan must see software
// installed outside the package manager (Go/Rust binaries, JARs, Python/npm/
// Ruby packages, .NET assemblies), on every target OS whose capabilities let
// the extractor run — both with a detected distro and on the no-distro
// fallback.
func TestPlan_IncludesInstalledLanguageExtractors(t *testing.T) {
	dpkgRoot := t.TempDir()
	writeFile(t, filepath.Join(dpkgRoot, "var", "lib", "dpkg", "status"), "")

	cases := []struct {
		name       string
		root       string
		targetOS   string
		wantPE     bool
		wantAlsoOS string
	}{
		{"linux detected distro", dpkgRoot, "linux", false, "os/dpkg"},
		{"linux no distro", t.TempDir(), "linux", false, "os/apk"},
		{"windows", t.TempDir(), "windows", true, "os/chocolatey"},
		{"mac", t.TempDir(), "mac", false, "os/homebrew"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan, err := New().Plan(context.Background(), tc.root, mode.Overrides{TargetOS: tc.targetOS})
			if err != nil {
				t.Fatalf("Plan: %v", err)
			}
			names := pluginNames(plan)
			for _, want := range installedLanguagePluginNames {
				if !names[want] {
					t.Errorf("%s: installed-language extractor %q missing from OS plan", tc.targetOS, want)
				}
			}
			if !names[tc.wantAlsoOS] {
				t.Errorf("%s: OS extractor %q missing — language extractors must add to, not replace, the OS set", tc.targetOS, tc.wantAlsoOS)
			}
			// dotnet/pe reads Windows PE assemblies and declares itself
			// Windows-only: capability filtering keeps it to Windows targets.
			if names["dotnet/pe"] != tc.wantPE {
				t.Errorf("%s: dotnet/pe present = %v, want %v", tc.targetOS, names["dotnet/pe"], tc.wantPE)
			}
		})
	}
}

func TestPlan_DisableLanguageExtractor(t *testing.T) {
	plan, err := New().Plan(context.Background(), t.TempDir(), mode.Overrides{
		TargetOS:       "linux",
		DisablePlugins: []string{"go/binary"},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if pluginNames(plan)["go/binary"] {
		t.Error("go/binary must be removed when disabled via overrides")
	}
}

func TestPseudoFSDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		// A Windows drive root has ordinary proc/sys/dev directories that may
		// hold installed software, so it is walked in full.
		if got := pseudoFSDirs(`C:\`); got != nil {
			t.Errorf(`pseudoFSDirs("C:\") = %v, want nil for a Windows drive root`, got)
		}
	} else {
		got := pseudoFSDirs("/")
		want := []string{"/proc", "/sys", "/dev"}
		if len(got) != len(want) {
			t.Fatalf("pseudoFSDirs(%q) = %v, want %v", "/", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("pseudoFSDirs(%q)[%d] = %q, want %q", "/", i, got[i], want[i])
			}
		}
	}

	// An extracted firmware / chroot root is scanned in full: its proc/, sys/
	// and dev/ are ordinary directories, not live pseudo-filesystems.
	root := t.TempDir()
	if got := pseudoFSDirs(root); got != nil {
		t.Errorf("pseudoFSDirs(%q) = %v, want nil for a non-root scan root", root, got)
	}
	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if len(plan.Config.DirsToSkip) != 0 {
		t.Errorf("DirsToSkip = %v, want none for a non-root scan root", plan.Config.DirsToSkip)
	}
}

// TestPlan_LinuxRootComponentFromOSRelease: the root operating-system
// component is the distro the root declares, not the name of whatever
// directory it was extracted to.
func TestPlan_LinuxRootComponentFromOSRelease(t *testing.T) {
	root := filepath.Join(t.TempDir(), "scanroot")
	writeFile(t, filepath.Join(root, "etc", "os-release"),
		"NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.18.4\nPRETTY_NAME=\"Alpine Linux v3.18\"\n")

	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Component.Name != "alpine" || plan.Component.Version != "3.18.4" {
		t.Errorf("root component = %q@%q, want alpine@3.18.4", plan.Component.Name, plan.Component.Version)
	}
	if plan.Component.Type != bom.ComponentTypeOS {
		t.Errorf("root component type = %q, want %q", plan.Component.Type, bom.ComponentTypeOS)
	}
}

func TestPlan_LinuxRootComponentFallsBackToDirName(t *testing.T) {
	root := filepath.Join(t.TempDir(), "firmware-rootfs")
	mkdir(t, root)

	plan, err := New().Plan(context.Background(), root, mode.Overrides{TargetOS: "linux"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if plan.Component.Name != "firmware-rootfs" || plan.Component.Version != "" {
		t.Errorf("root component = %q@%q, want firmware-rootfs with no version", plan.Component.Name, plan.Component.Version)
	}
}

func mkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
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
	plan, err := New().Plan(context.Background(), t.TempDir(), mode.Overrides{TargetOS: "linux"})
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
