// ABOUTME: Tests for splitting a symlink target into root-relative components, for unix and Windows target syntax.
// ABOUTME: Runs on every OS: the Windows rules are a pure function, so CI's unix legs pin them too.
package safeio

import (
	"reflect"
	"testing"
)

func TestSplitLinkTarget(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		windows  bool
		wantAbs  bool
		wantComp []string
	}{
		// unix: "/" alone marks an absolute target; a backslash is an ordinary filename byte.
		{"unix absolute", "/usr/lib/os-release", false, true, []string{"", "usr", "lib", "os-release"}},
		{"unix relative", "../usr/lib/os-release", false, false, []string{"..", "usr", "lib", "os-release"}},
		{"unix backslash is literal", `a\b`, false, false, []string{`a\b`}},
		{"unix drive-like name is relative", `C:\x`, false, false, []string{`C:\x`}},

		// Windows: backslashes separate, and any volume makes the target absolute —
		// it re-anchors at the scan root, the way an absolute unix target does.
		{"windows relative", `..\lib\x`, true, false, []string{"..", "lib", "x"}},
		{"windows drive absolute", `C:\ProgramData\x`, true, true, []string{"", "ProgramData", "x"}},
		{"windows drive lower case", `d:/Users/x`, true, true, []string{"", "Users", "x"}},
		{"windows drive-relative", `C:rel\x`, true, true, []string{"rel", "x"}},
		{"windows rooted without drive", `\Windows\x`, true, true, []string{"", "Windows", "x"}},
		{"windows UNC", `\\server\share\dir\f`, true, true, []string{"", "dir", "f"}},
		{"windows UNC share only", `\\server\share`, true, true, []string{""}},
		{"windows extended-length", `\\?\C:\Windows\x`, true, true, []string{"", "Windows", "x"}},
		{"windows NT object path", `\??\C:\Windows\x`, true, true, []string{"", "Windows", "x"}},
		{"windows device namespace", `\\.\C:\x`, true, true, []string{"", "x"}},
		{"windows extended UNC", `\\?\UNC\server\share\f`, true, true, []string{"", "f"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			abs, comps := splitLinkTarget(tt.target, tt.windows)
			if abs != tt.wantAbs || !reflect.DeepEqual(comps, tt.wantComp) {
				t.Errorf("splitLinkTarget(%q, windows=%v) = %v, %q; want %v, %q",
					tt.target, tt.windows, abs, comps, tt.wantAbs, tt.wantComp)
			}
		})
	}
}
