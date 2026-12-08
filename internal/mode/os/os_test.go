// ABOUTME: Tests for os.Mode.Plan(). Asserts target-OS routing, distro detection, and override flags.
// ABOUTME: Also verifies every OS plugin name we ship is recognised by scalibr's loader.
package os

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/google/osv-scalibr/plugin"
	pl "github.com/google/osv-scalibr/plugin/list"

	"github.com/think-ahead/kunnus-scanner/internal/bom"
	"github.com/think-ahead/kunnus-scanner/internal/detect"
	"github.com/think-ahead/kunnus-scanner/internal/mode"
	"github.com/think-ahead/kunnus-scanner/internal/osfamily"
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
	plan, err := New().Plan(context.Background(), root, mode.Overrides{
		TargetOS: "linux",
		DisablePlugins: []string{
			"os/dpkg", "os/rpm", "os/apk", "os/pacman", "os/portage", "os/nix", "os/flatpak", "os/snap", "os/cos", "os/chisel", "os/kernel/module", "os/kernel/vmlinuz",
			"go/binary", "rust/cargoauditable", "java/archive", "python/wheelegg", "javascript/packagejson", "ruby/gemspec",
		},
	})
	// Disabling everything should produce the "no extractors selected" error.
	if err == nil {
		t.Fatalf("expected error when all plugins disabled, got plan with %d plugins", len(plan.Config.Plugins))
	}
}

// installedLanguagePluginNames is every ecosystem's installed-state extractor
// (ecosystem.AllInstalledPlugins), the set container mode also runs.
var installedLanguagePluginNames = []string{
	"go/binary", "rust/cargoauditable", "java/archive", "python/wheelegg",
	"javascript/packagejson", "ruby/gemspec",
}

func pluginNames(plan *mode.Plan) map[string]bool {
	names := make(map[string]bool)
	for _, p := range plan.Config.Plugins {
		names[p.Name()] = true
	}
	return names
}

// TestPlan_IncludesInstalledLanguageExtractors guards CRA Annex I audit
// finding A1-07: an OS scan must see software installed outside the package
// manager (Go/Rust binaries, JARs, Python/npm/Ruby packages, .NET assemblies),
// on every target OS whose capabilities let the extractor run — both with a
// detected distro and on the no-distro fallback.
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
		// A temp dir is never the live host root, so the running-system-only
		// registry/DISM extractors may be dropped (they are, on Windows
		// builds); the file-based chocolatey extractor must always remain.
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
			// Every OS extractor that does not need the running system stays
			// in the set; the running-system-only ones follow the root (a
			// non-host root here, so they must be absent). Keyed on each
			// plugin's own declared requirements, this holds on every build
			// OS: non-Windows builds compile stand-ins without the requirement.
			if tc.targetOS == "windows" {
				plugins, err := pl.FromNames(osfamily.WindowsPlugins(), nil)
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range plugins {
					want := !p.Requirements().RunningSystem
					if names[p.Name()] != want {
						t.Errorf("windows non-host root: %s present = %v, want %v (RunningSystem required: %v)",
							p.Name(), names[p.Name()], want, p.Requirements().RunningSystem)
					}
				}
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
	fsRoot := string(filepath.Separator)
	if runtime.GOOS == "windows" {
		fsRoot = `C:\`
	}
	got := pseudoFSDirs(fsRoot)
	want := []string{filepath.Join(fsRoot, "proc"), filepath.Join(fsRoot, "sys"), filepath.Join(fsRoot, "dev")}
	if len(got) != len(want) {
		t.Fatalf("pseudoFSDirs(%q) = %v, want %v", fsRoot, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("pseudoFSDirs(%q)[%d] = %q, want %q", fsRoot, i, got[i], want[i])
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

// TestPlan_LinuxRootComponentFromOSRelease guards audit finding A1-18: the
// root operating-system component is the distro the root declares, not the
// name of whatever directory it was extracted to.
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

func TestIsLiveHost(t *testing.T) {
	cases := []struct {
		name                            string
		abs, targetOS, hostOS, hostRoot string
		want                            bool
	}{
		{"linux live root", "/", "linux", "linux", "/", true},
		{"linux extracted rootfs", "/mnt/rootfs", "linux", "linux", "/", false},
		{"mac live root", "/", "mac", "mac", "/", true},
		{"cross-OS target on the host root", "/", "linux", "mac", "/", false},
		{"windows system drive", `C:\`, "windows", "windows", `C:\`, true},
		{"windows system drive, other case", `c:\`, "windows", "windows", `C:\`, true},
		{"windows mounted second disk", `D:\`, "windows", "windows", `C:\`, false},
		{"windows offline image directory", `C:\mnt\image`, "windows", "windows", `C:\`, false},
		{"windows target scanned from linux", "/mnt/win", "windows", "linux", "/", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isLiveHost(tc.abs, tc.targetOS, tc.hostOS, tc.hostRoot); got != tc.want {
				t.Errorf("isLiveHost(%q, %q, %q, %q) = %v, want %v", tc.abs, tc.targetOS, tc.hostOS, tc.hostRoot, got, tc.want)
			}
		})
	}
}

func TestCapabilitiesFor_RunningSystem(t *testing.T) {
	for _, targetOS := range []string{"linux", "windows", "mac"} {
		if !capabilitiesFor(targetOS, true).RunningSystem {
			t.Errorf("%s live host: RunningSystem = false, want true", targetOS)
		}
		if capabilitiesFor(targetOS, false).RunningSystem {
			t.Errorf("%s foreign root: RunningSystem = true, want false", targetOS)
		}
	}
}

// TestRunnable_WindowsRunningSystemExtractors guards audit finding A1-20: the
// Windows registry/DISM extractors (windows/ospackages, regosversion,
// regpatchlevel, dismpatch) declare RunningSystem on Windows builds. They must
// be kept for a live-host scan and dropped — not fail the scan — for any other
// root. The assertion follows each plugin's own declared requirements, so it
// holds on every build OS (non-Windows builds compile no-op stand-ins without
// the requirement) and bites for real on the Windows CI runner.
func TestRunnable_WindowsRunningSystemExtractors(t *testing.T) {
	names := osfamily.WindowsPlugins()
	plugins, err := pl.FromNames(names, nil)
	if err != nil {
		t.Fatal(err)
	}

	kept, dropped, err := runnable(names, capabilitiesFor("windows", true))
	if err != nil {
		t.Fatal(err)
	}
	if len(dropped) != 0 || len(kept) != len(names) {
		t.Errorf("live Windows host: kept %v, dropped %v; want every Windows extractor kept", kept, dropped)
	}

	kept, dropped, err = runnable(names, capabilitiesFor("windows", false))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range plugins {
		needsLive := p.Requirements().RunningSystem
		if needsLive && !slices.Contains(dropped, p.Name()) {
			t.Errorf("foreign Windows root: %s needs the running system but was kept", p.Name())
		}
		if !needsLive && !slices.Contains(kept, p.Name()) {
			t.Errorf("foreign Windows root: file-based %s was dropped", p.Name())
		}
	}
}

// TestPlan_WindowsConfigPassesScalibrValidation is the crux of A1-20: before
// the fix, a Windows `sbom os` built a config scalibr refused at scan time
// ("scanner isn't scanning the host it's run from directly"), failing the
// whole scan. Every planned config must pass scalibr's own validation.
func TestPlan_WindowsConfigPassesScalibrValidation(t *testing.T) {
	plan, err := New().Plan(context.Background(), t.TempDir(), mode.Overrides{TargetOS: "windows"})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if err := plan.Config.ValidatePluginRequirements(); err != nil {
		t.Errorf("foreign Windows root: planned config fails scalibr validation: %v", err)
	}
	if plan.Config.Capabilities.RunningSystem {
		t.Error("a temp directory is not the live host; RunningSystem must be false")
	}
}

func TestPlan_LiveHostRootSetsRunningSystem(t *testing.T) {
	host := runtime.GOOS
	if host != "linux" && host != "darwin" && host != "windows" {
		t.Skipf("no os-mode target for host %s", host)
	}
	plan, err := New().Plan(context.Background(), detect.HostRoot(), mode.Overrides{})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	if !plan.Config.Capabilities.RunningSystem {
		t.Errorf("scan of the host root %q: RunningSystem = false, want true", detect.HostRoot())
	}
	if err := plan.Config.ValidatePluginRequirements(); err != nil {
		t.Errorf("live-host config fails scalibr validation: %v", err)
	}
	if host == "windows" {
		names := pluginNames(plan)
		for _, want := range osfamily.WindowsPlugins() {
			if !names[want] {
				t.Errorf("live Windows host: %s missing from plan", want)
			}
		}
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
