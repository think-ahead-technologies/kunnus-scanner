// ABOUTME: OS/firmware scan mode. Targets a filesystem root (live host or extracted firmware).
// ABOUTME: Auto-detects host OS and Linux distro, picks the OS extractors plus the installed-language ones.
package os

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path/filepath"
	"strings"

	scalibr "github.com/google/osv-scalibr"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/plugin"
	pl "github.com/google/osv-scalibr/plugin/list"

	"github.com/think-ahead/kunnus-scanner/internal/binclass"
	"github.com/think-ahead/kunnus-scanner/internal/bom"
	"github.com/think-ahead/kunnus-scanner/internal/detect"
	"github.com/think-ahead/kunnus-scanner/internal/ecosystem"
	"github.com/think-ahead/kunnus-scanner/internal/mode"
	"github.com/think-ahead/kunnus-scanner/internal/osfamily"
	"github.com/think-ahead/kunnus-scanner/internal/ownership"
	"github.com/think-ahead/kunnus-scanner/internal/pluginset"
	"github.com/think-ahead/kunnus-scanner/internal/safeio"
)

// Mode implements mode.Mode for OS-package scans.
type Mode struct{}

// New returns a fresh os mode.
func New() *Mode { return &Mode{} }

// Name returns the user-facing name.
func (*Mode) Name() string { return "os" }

// Plan picks plugins based on the target OS (auto-detected from runtime.GOOS,
// overridable via ov.TargetOS) and, for Linux, the distro family found at the scan root.
func (*Mode) Plan(_ context.Context, path string, ov mode.Overrides) (*mode.Plan, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve path: %w", err)
	}

	targetOS := ov.TargetOS
	if targetOS == "" {
		targetOS = detect.Host()
	}

	// One confined view of the scan root serves detection, ownership and
	// scalibr's extractors alike: links resolve inside the root, as a chroot at
	// the root would, so an absolute etc/os-release link in a mounted firmware
	// image names the image's file, never the scanning host's.
	rootFS, err := safeio.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("open scan root: %w", err)
	}
	// The plan owns the root handle from here: on success the runner releases
	// it through Plan.Close; if planning fails, it is released here.
	planned := false
	defer func() {
		if !planned {
			_ = rootFS.Close()
		}
	}()

	var pluginNames []string
	var component bom.ComponentInfo

	switch targetOS {
	case "linux":
		families := osfamily.LinuxDistroFamilies(rootFS)
		if len(families) == 0 {
			// No distro fingerprint at the scan root: enable every Linux
			// extractor so an unrecognised root is still scanned.
			pluginNames = osfamily.AllLinuxPlugins()
		} else {
			pluginNames = osfamily.LinuxPluginsFor(families)
		}
		component = linuxRootComponent(rootFS, abs)
	case "windows":
		pluginNames = osfamily.WindowsPlugins()
		component = bom.ComponentInfo{
			Name:    "Windows",
			Version: "",
			Type:    bom.ComponentTypeOS,
		}
	case "mac":
		pluginNames = osfamily.MacPlugins()
		component = bom.ComponentInfo{
			Name:    "macOS",
			Version: "",
			Type:    bom.ComponentTypeOS,
		}
	default:
		return nil, fmt.Errorf("unsupported target OS %q", targetOS)
	}

	// RunningSystem tells scalibr the scan root is the live host it runs on.
	// Only then may the Windows registry/DISM extractors run: they query the
	// running system, not files under the root, so on a mounted foreign root
	// they would describe the wrong machine.
	live := isLiveHost(abs, targetOS, detect.Host(), detect.HostRoot())
	caps := capabilitiesFor(targetOS, live)

	// An OS extractor that cannot run under these capabilities is dropped with
	// a warning instead of failing the whole scan, so the remaining extractors
	// still produce an SBOM — and the gap is stated, not silent. The Windows
	// registry/DISM extractors are also dropped by name on a non-live Windows
	// root: on non-Windows builds their stand-ins declare only the Windows-OS
	// requirement, so capability filtering alone would keep them and they would
	// fail at scan time ("only supported on Windows").
	pluginNames, dropped, err := runnable(pluginNames, caps)
	if err != nil {
		return nil, err
	}
	if targetOS == "windows" && !live {
		rs := osfamily.WindowsRunningSystemPlugins()
		kept := pluginset.Without(pluginNames, rs)
		dropped = append(dropped, pluginset.Without(pluginNames, kept)...)
		pluginNames = kept
	}
	if len(dropped) > 0 {
		slog.Warn("OS extractors skipped: they cannot run under this scan's capabilities (the registry/DISM ones read the running system, and the scan root is not this host's live root); their packages are missing from the SBOM",
			"root", abs, "extractors", dropped)
	}

	// Software installed outside the OS package manager — Go and Rust binaries,
	// .NET assemblies, JARs, Python/npm/Ruby packages — is part of what a host
	// or firmware root ships. The installed-state language extractors (the same
	// set container mode runs) find it by its own embedded metadata; without
	// them an OS SBOM silently lists only package-DB contents. Ones that cannot
	// run on the target OS (dotnet/pe off Windows) are left out silently: that
	// is expected, not a gap.
	langNames, _, err := runnable(ecosystem.AllInstalledPlugins(), caps)
	if err != nil {
		return nil, err
	}
	pluginNames = pluginset.Union(pluginNames, langNames)

	pluginNames = mode.ApplyOverrides(pluginNames, ov)
	if len(pluginNames) == 0 {
		return nil, errors.New("no extractors selected for OS scan")
	}

	plugins, err := pl.FromNames(pluginNames, nil)
	if err != nil {
		return nil, fmt.Errorf("load plugins %v: %w", pluginNames, err)
	}

	plugins = mode.AddOfflineLicenseEnrichers(plugins)
	plugins, err = mode.AddOnlineLicenses(plugins, caps, ov)
	if err != nil {
		return nil, err
	}

	// The binary classifier surfaces software compiled into the root outside any
	// package manager. It is a kunnus extractor (not in scalibr's name registry),
	// so it is appended directly; its pkg:generic twins of OS-managed packages are
	// suppressed later in the encode pipeline. The ELF gate makes it a no-op on
	// the Windows/Mac targets.
	plugins = append(plugins, binclass.New())

	cfg := &scalibr.ScanConfig{
		ScanRoots: []*scalibrfs.ScanRoot{{
			FS:   rootFS,
			Path: rootFS.Dir(),
		}},
		Plugins:      plugins,
		Capabilities: caps,
		DirsToSkip:   pseudoFSDirs(abs),
	}

	planned = true
	return &mode.Plan{
		Config: cfg,
		// Releases the scan root's directory handle once scan and encode are done.
		Close: rootFS.Close,
		// An OS scan analyses built artifacts (installed packages, binaries),
		// so its generation context is post-build.
		Lifecycle: bom.LifecyclePostBuild,
		Component: component,
		// dpkg/apk file ownership at the scan root, so the encoder can suppress
		// binary-classifier pkg:generic twins of packaged binaries by path.
		OwnedFiles: ownership.Scan(rootFS),
	}, nil
}

// runnable returns the subset of names whose plugins can run under caps. The
// test is plugin.FilterByCapabilities' without its per-plugin log line, so the
// caller decides whether a drop is news. Plugins the user names via --enable
// are added later and not filtered: they still fail loudly if they cannot run.
func runnable(names []string, caps *plugin.Capabilities) (kept, dropped []string, err error) {
	plugins, err := pl.FromNames(names, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("load plugins %v: %w", names, err)
	}
	for _, p := range plugins {
		if plugin.ValidateRequirements(p, caps) == nil {
			kept = append(kept, p.Name())
		} else {
			dropped = append(dropped, p.Name())
		}
	}
	return kept, dropped, nil
}

// isLiveHost reports whether a scan of abs for targetOS is a scan of the host
// kunnus is running on: the target OS is the host's own, and abs is the root
// the host booted from (hostRoot, from detect.HostRoot). A mounted disk, an
// extracted firmware tree, or a cross-OS --target-os scan is not. Windows
// paths compare case-insensitively ("c:\" is "C:\").
func isLiveHost(abs, targetOS, hostOS, hostRoot string) bool {
	if targetOS != hostOS {
		return false
	}
	if targetOS == "windows" {
		return strings.EqualFold(abs, hostRoot)
	}
	return abs == hostRoot
}

// pseudoFSDirs lists the kernel pseudo-filesystems to leave out of the walk
// when the scan root is the live Unix root: /proc, /sys and /dev hold no
// installed software, and walking them is slow (one entry per process, thread
// and device) and can block on device nodes. Any other root is scanned in
// full — an extracted firmware or chroot root, and equally a Windows drive
// root, where proc/, sys/ and dev/ are ordinary directories that may hold
// installed software. scalibr wants these as absolute paths under the scan
// root.
func pseudoFSDirs(abs string) []string {
	if abs != "/" {
		return nil
	}
	return []string{"/proc", "/sys", "/dev"}
}

// linuxRootComponent names the SBOM's root operating-system component after
// the distro the root declares in etc/os-release — ID as the name, VERSION_ID
// (or the distro's more precise version file) as the version, the same
// identity container mode gives an image's OS. A root that declares no distro
// (extracted firmware, a bare directory) falls back to the directory's name
// with no version, rather than inventing one.
func linuxRootComponent(rootFS fs.FS, abs string) bom.ComponentInfo {
	if id, version, ok := osfamily.LinuxOSRelease(rootFS); ok {
		return bom.ComponentInfo{Name: id, Version: version, Type: bom.ComponentTypeOS}
	}
	return bom.ComponentInfo{Name: filepath.Base(abs), Type: bom.ComponentTypeOS}
}

func capabilitiesFor(targetOS string, live bool) *plugin.Capabilities {
	caps := &plugin.Capabilities{DirectFS: true}
	switch targetOS {
	case "linux":
		caps.OS = plugin.OSLinux
	case "windows":
		caps.OS = plugin.OSWindows
	case "mac":
		caps.OS = plugin.OSMac
	default:
		caps.OS = plugin.OSAny
	}
	if live {
		caps.RunningSystem = true
	}
	return caps
}
