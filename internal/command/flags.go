// ABOUTME: Flags shared across the sbom repo / os subcommands.
// ABOUTME: Keeps both subcommand files focused on their unique target-selection logic.
package command

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/think-ahead/kunnus-scanner/internal/bom"
)

// commonSBOMFlags are the flags accepted by every sbom subcommand.
// Output format is CycloneDX 1.6 (BSI-conformant).
func commonSBOMFlags() []cli.Flag {
	return []cli.Flag{
		&cli.StringFlag{
			Name:    "output",
			Aliases: []string{"o"},
			Usage:   "write SBOM to file (default: stdout)",
		},
		&cli.StringSliceFlag{
			Name:  "enable",
			Usage: "add a scalibr plugin by name (repeatable)",
		},
		&cli.StringSliceFlag{
			Name:  "disable",
			Usage: "remove a scalibr plugin by name (repeatable)",
		},
		&cli.BoolFlag{
			Name:  "online-licenses",
			Usage: "look up component licences via deps.dev (requires network; off by default)",
		},
		&cli.StringFlag{
			Name:    "component-id",
			Sources: cli.EnvVars("KUNNUS_COMPONENT_ID"),
			Usage:   "stable component identity; scans sharing an id and version reuse one SBOM serialNumber (a document series)",
		},
		&cli.StringFlag{
			Name:    "component-version",
			Sources: cli.EnvVars("KUNNUS_COMPONENT_VERSION"),
			Usage:   "component version for the SBOM root component and the serial-number series",
		},
		&cli.StringFlag{
			Name:    "author",
			Sources: cli.EnvVars("KUNNUS_AUTHOR"),
			Usage:   "SBOM author: the entity running the scan, as \"Name\" or \"Name <email>\" (default: the kunnus creator identity)",
		},
		&cli.StringFlag{
			Name:    "serial-number",
			Sources: cli.EnvVars("KUNNUS_SERIAL_NUMBER"),
			Usage:   "explicit SBOM serialNumber (UUID, bare or urn:uuid form); overrides derivation from --component-id",
		},
		&cli.DurationFlag{
			Name:    "timeout",
			Value:   defaultScanTimeout,
			Sources: cli.EnvVars("KUNNUS_TIMEOUT"),
			Usage:   "abort planning + scanning (including registry pulls and --online-licenses lookups) after this long; 0 disables",
		},
		&cli.StringFlag{
			Name:    "max-file-size",
			Value:   defaultMaxFileSize,
			Sources: cli.EnvVars("KUNNUS_MAX_FILE_SIZE"),
			Usage:   "fail (exit 1, SBOM still written) instead of reading any file an extractor selects that is larger than this, e.g. 512MiB; 0 disables",
		},
	}
}

// defaultScanTimeout bounds a whole scan. Large OS roots and multi-GiB images
// finish in minutes; half an hour leaves headroom while still ending a scan
// that is hung on crafted input or a stalled network peer.
const defaultScanTimeout = 30 * time.Minute

// defaultMaxFileSize is the default per-file extraction limit. It sits above
// the largest legitimate inputs extractors read whole — lockfiles are MiB,
// big statically linked binaries and fat JARs a few hundred MiB — while
// stopping a single crafted multi-GiB file from being parsed into memory.
const defaultMaxFileSize = "512MiB"

// byteUnits maps the accepted --max-file-size suffixes to their multipliers.
// Binary units only; the single-letter forms are aliases of the IEC ones.
var byteUnits = []struct {
	suffix string
	mult   int64
}{
	{"kib", 1 << 10}, {"mib", 1 << 20}, {"gib", 1 << 30},
	{"k", 1 << 10}, {"m", 1 << 20}, {"g", 1 << 30},
	{"b", 1},
}

// parseByteSize parses a size such as "512MiB", "1G", "1048576" or "0" into
// bytes. A bare number is bytes. Negative values are rejected.
func parseByteSize(s string) (int64, error) {
	in := strings.ToLower(strings.TrimSpace(s))
	if in == "" {
		return 0, fmt.Errorf("empty size")
	}
	mult := int64(1)
	for _, u := range byteUnits {
		if strings.HasSuffix(in, u.suffix) {
			in = strings.TrimSpace(strings.TrimSuffix(in, u.suffix))
			mult = u.mult
			break
		}
	}
	n, err := strconv.ParseInt(in, 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid size %q: want a non-negative number with an optional KiB/MiB/GiB suffix", s)
	}
	if n > 0 && mult > 1 && n > (1<<62)/mult {
		return 0, fmt.Errorf("invalid size %q: too large", s)
	}
	return n * mult, nil
}

// parseAuthor parses the --author flag value: a display name optionally
// followed by an email in angle brackets ("ACME GmbH <psirt@acme.example>").
// An empty value yields the zero Author.
func parseAuthor(s string) (bom.Author, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return bom.Author{}, nil
	}
	open := strings.IndexByte(s, '<')
	if open < 0 {
		if strings.ContainsRune(s, '>') {
			return bom.Author{}, fmt.Errorf("malformed author %q: '>' without '<'", s)
		}
		return bom.Author{Name: s}, nil
	}
	if !strings.HasSuffix(s, ">") {
		return bom.Author{}, fmt.Errorf("malformed author %q: expected \"Name <email>\"", s)
	}
	name := strings.TrimSpace(s[:open])
	email := strings.TrimSpace(s[open+1 : len(s)-1])
	if name == "" {
		return bom.Author{}, fmt.Errorf("malformed author %q: a name is required before the <email>", s)
	}
	if email == "" {
		return bom.Author{}, fmt.Errorf("malformed author %q: empty <email>", s)
	}
	return bom.Author{Name: name, Email: email}, nil
}

// flagForRequestField maps an app.Request field the use case can reject to the
// flag that carried its value, so a validation failure is reported in the
// user's vocabulary rather than the application service's.
var flagForRequestField = map[string]string{
	"SerialNumber": "serial-number",
	"MaxFileSize":  "max-file-size",
	"Timeout":      "timeout",
}
