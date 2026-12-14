// ABOUTME: Splits a symlink target into slash components and says whether it is absolute, for unix and Windows syntax.
// ABOUTME: An absolute target (including any Windows volume) re-anchors at the scan root in Resolve, never at the host.
package safeio

import "strings"

// windowsNamespacePrefixes are the Win32/NT path namespace prefixes (after
// backslashes became slashes) that may lead a Windows link target:
// extended-length (\\?\), NT object (\??\) and device (\\.\) paths.
var windowsNamespacePrefixes = []string{"//?/", "/??/", "//./"}

// splitLinkTarget returns the components of a symlink target, separated by
// "/", and whether the target is absolute.
//
// On unix only a leading "/" makes a target absolute, and a backslash is an
// ordinary filename byte. With windows set, backslashes separate components
// too, and any volume makes the target absolute: a drive (C:\x, and the
// drive-relative C:x), a UNC share (\\server\share\x), and the namespace
// forms \\?\, \??\ and \\.\ (including \\?\UNC\server\share\x). The volume
// itself is dropped. Resolve re-anchors an absolute target at the scan root, so
// in a mounted Windows image C:\ProgramData\x names <root>/ProgramData/x, just
// as /usr/lib/x names <root>/usr/lib/x in a Linux one. A volume the image does
// not have, such as a network share, simply resolves to a path that does not
// exist inside the root.
func splitLinkTarget(target string, windows bool) (absolute bool, components []string) {
	if !windows {
		return strings.HasPrefix(target, "/"), strings.Split(target, "/")
	}

	t := strings.ReplaceAll(target, `\`, "/")
	for _, prefix := range windowsNamespacePrefixes {
		if rest, ok := strings.CutPrefix(t, prefix); ok {
			t, absolute = rest, true
			if len(t) >= 4 && strings.EqualFold(t[:4], "UNC/") {
				t = "//" + t[4:] // \\?\UNC\server\share\x is the UNC path \\server\share\x
			}
			break
		}
	}

	switch {
	case len(t) >= 2 && isASCIILetter(t[0]) && t[1] == ':':
		t, absolute = t[2:], true
	case strings.HasPrefix(t, "//"):
		// //server/share/rest: the server and share are the volume.
		parts := strings.SplitN(t[2:], "/", 3)
		if len(parts) == 3 {
			t = "/" + parts[2]
		} else {
			t = ""
		}
		absolute = true
	case strings.HasPrefix(t, "/"):
		absolute = true
	}
	return absolute, strings.Split(t, "/")
}

func isASCIILetter(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}
