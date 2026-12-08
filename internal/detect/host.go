// ABOUTME: Host introspection: which OS is the kunnus binary itself running on?
// ABOUTME: Returns canonical names matching mode.Overrides.TargetOS values.
package detect

import (
	"os"
	"runtime"
)

// Host returns the canonical OS name of the host running this binary.
// Values: "linux", "windows", "mac", or runtime.GOOS for everything else.
func Host() string {
	switch runtime.GOOS {
	case "darwin":
		return "mac"
	default:
		return runtime.GOOS
	}
}

// HostRoot returns the root of the filesystem the running OS booted from:
// "/" on Unix-likes, the system drive (%SystemDrive%, normally "C:") followed
// by a backslash on Windows. A scan of exactly this path is a scan of the
// live host, which is what lets registry- and DISM-based extractors (which
// query the running system, not the files under the scan root) report
// truthfully.
func HostRoot() string {
	if runtime.GOOS != "windows" {
		return "/"
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	return drive + `\`
}
