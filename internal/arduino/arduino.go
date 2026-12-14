// ABOUTME: Arduino extractor — surfaces vendored libraries (library.properties) and sketch-profile pins (sketch.yaml).
// ABOUTME: A kunnus filesystem.Extractor (no scalibr plugin exists for Arduino): libraries and platform cores -> pkg:generic packages.
package arduino

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"path"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"

	"github.com/think-ahead/kunnus-scanner/internal/safeio"
	"github.com/think-ahead/kunnus-scanner/internal/yamlx"
)

// Name is the scalibr plugin name for the Arduino extractor. It is a
// kunnus-native extractor appended directly by mode/repo (like modustoolbox),
// not a name in scalibr's registry.
const Name = "kunnus/arduino"

// The two component-bearing Arduino files: each vendored library carries its
// own library.properties metadata, and arduino-cli's sketch.yaml pins the
// libraries and platform cores a sketch builds against.
const (
	libraryPropertiesName = "library.properties"
	sketchYAMLName        = "sketch.yaml"
	sketchYMLName         = "sketch.yml"
)

// maxFileBytes bounds how much of a matched file we read. Both formats are a
// few hundred bytes in practice.
const maxFileBytes = 1 << 20 // 1 MiB

// Extractor surfaces Arduino components. A library.properties describes the
// vendored library it sits in (name + version — .gemspec-style installed
// state). A sketch.yaml profile pins libraries ("Name (version)") and platform
// cores ("vendor:arch (version)") — the core is a real dependency: it is the
// vendor's Arduino framework compiled into the firmware. A library's
// "depends=" field is deliberately not emitted: those transitive declarations
// usually duplicate libraries vendored (and therefore surfaced) right next to
// it, without version pins of their own.
type Extractor struct{}

// New returns an Arduino extractor.
func New() *Extractor { return &Extractor{} }

// Name returns the kunnus plugin name.
func (*Extractor) Name() string { return Name }

// Version is the plugin version, bumped on behavioural changes.
func (*Extractor) Version() int { return 0 }

// Requirements declares no special capabilities: the extractor reads file bytes
// through the scan input, so it works against a host filesystem or any abstract
// FS, on any OS.
func (*Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired reports whether path is an Arduino component source: a
// library.properties or a sketch.yaml/sketch.yml (matched case-insensitively).
func (*Extractor) FileRequired(api filesystem.FileAPI) bool {
	switch strings.ToLower(path.Base(api.Path())) {
	case libraryPropertiesName, sketchYAMLName, sketchYMLName:
		return true
	}
	return false
}

// Extract parses the matched file and emits one pkg:generic package per
// component. A malformed file yields no packages (and no error): a single bad
// manifest must not fail the scan.
//
// A read cut short (a file past maxFileBytes, a failed read) is different: the
// file was not understood, it was not read. Whatever was read in full is still
// returned, together with the error, so the plugin is recorded as failed and
// the scan exits non-zero rather than passing the result off as complete.
func (*Extractor) Extract(_ context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	var specs []pkgSpec
	var err error
	if strings.EqualFold(path.Base(input.Path), libraryPropertiesName) {
		var p *pkgSpec
		if p, err = parseLibraryProperties(input.Reader); err != nil {
			slog.Warn("arduino library.properties read failed; metadata may be incomplete", "path", input.Path, "err", err)
		}
		if p != nil {
			specs = []pkgSpec{*p}
		}
	} else if specs, err = parseSketch(input.Reader); err != nil {
		slog.Warn("arduino sketch profile not read; its pins are missing from the SBOM", "path", input.Path, "err", err)
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", input.Path, err)
	}
	pkgs := make([]*extractor.Package, 0, len(specs))
	for _, s := range specs {
		pkgs = append(pkgs, &extractor.Package{
			Name:     s.name,
			Version:  s.version,
			PURLType: "generic",
			Location: extractor.LocationFromPath(input.Path),
		})
	}
	return inventory.Inventory{Packages: pkgs}, err
}

// pkgSpec is one Arduino component: a library or platform core name and its
// version ("" when the file declares none).
type pkgSpec struct {
	name    string
	version string
}

// parseLibraryProperties reads the java-properties-style metadata of one
// vendored library and returns it as a component, or nil when no name is
// declared. Only name and version are read; the rest (author, sentence,
// architectures, depends) is either display metadata or deliberately skipped.
//
// The scanner's token size matches the whole-file bound rather than taking
// bufio's 64 KiB default: the fields are unordered, so a long "paragraph" value
// above version would otherwise end the parse and leave the library silently
// versionless. Sizing the two bounds together means no line inside an
// acceptable file can be too long to read.
//
// The read itself is bounded by safeio rather than io.LimitReader: a file
// past the bound fails with safeio.ErrTooLarge instead of ending the parse at
// the cutoff. Either way a failed read keeps the fields from complete lines and
// drops only the last line, which the failure may have cut mid-field; the
// partial spec comes back alongside the error for the caller to record.
func parseLibraryProperties(r io.Reader) (*pkgSpec, error) {
	var spec pkgSpec
	sc := safeio.NewLineScanner(safeio.LimitReader(r, maxFileBytes), maxFileBytes)
	err := safeio.EachCompleteLine(sc, func(line string) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			return
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return
		}
		switch strings.TrimSpace(key) {
		case "name":
			spec.name = strings.TrimSpace(value)
		case "version":
			spec.version = strings.TrimSpace(value)
		}
	})
	if spec.name == "" {
		return nil, err
	}
	return &spec, err
}

// sketchProject mirrors the sketch.yaml fields the parser reads: per-profile
// library and platform lists. Libraries are plain strings; platform entries
// are mappings carrying a "platform" key (plus index URLs we ignore).
type sketchProject struct {
	Profiles map[string]struct {
		Platforms []struct {
			Platform string `yaml:"platform"`
		} `yaml:"platforms"`
		Libraries []string `yaml:"libraries"`
	} `yaml:"profiles"`
}

// parseSketch reads every profile's pinned libraries and platform cores. Both
// use the "Name (version)" form — library names may contain spaces (registry
// display names), platform names are "vendor:arch". Entries collapse across
// profiles later, in the SBOM dedup stage.
//
// A file past its read bound, or a failed read, returns the error and no
// entries: a cut-off document can still parse and end mid-value.
func parseSketch(r io.Reader) ([]pkgSpec, error) {
	data, err := safeio.ReadAll(r, maxFileBytes)
	if err != nil {
		return nil, err
	}
	var project sketchProject
	if err := yamlx.Unmarshal(data, &project); err != nil {
		return nil, nil
	}
	var specs []pkgSpec
	for _, profile := range project.Profiles {
		for _, lib := range profile.Libraries {
			if s := parsePinned(lib); s != nil {
				specs = append(specs, *s)
			}
		}
		for _, p := range profile.Platforms {
			if s := parsePinned(p.Platform); s != nil {
				specs = append(specs, *s)
			}
		}
	}
	return specs, nil
}

// parsePinned parses sketch.yaml's "Name (version)" pin form; the version is
// optional. An empty name yields nil.
func parsePinned(s string) *pkgSpec {
	s = strings.TrimSpace(s)
	name, rest, found := strings.Cut(s, "(")
	name = strings.TrimSpace(name)
	if name == "" {
		return nil
	}
	version := ""
	if found {
		version = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(rest), ")"))
	}
	return &pkgSpec{name: name, version: version}
}
