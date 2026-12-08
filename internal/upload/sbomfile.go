// ABOUTME: Minimal pre-upload check that a file is a CycloneDX or SPDX JSON document.
// ABOUTME: Also derives the described component's version (CycloneDX metadata, SPDX DESCRIBES).
package upload

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Format is the SBOM format a file was recognised as.
type Format string

// Recognised SBOM formats. Only JSON serialisations are accepted — the ones
// the Kunnus platform ingests and the one `kunnus sbom` writes.
const (
	FormatCycloneDX Format = "CycloneDX"
	FormatSPDX      Format = "SPDX"
)

// ErrNotSBOM reports a file that is not a CycloneDX or SPDX JSON document.
// The message deliberately carries none of the file's content: the file may
// be anything the user pointed at by mistake.
var ErrNotSBOM = errors.New("not a CycloneDX or SPDX JSON SBOM")

// Info is what the pre-upload check learned about an SBOM.
type Info struct {
	Format Format
	// Version is the version of the component the SBOM describes, or ""
	// when the document does not state one.
	Version string
	// PlaceholderVersion is set (and Version left empty) when the root
	// component's version is only the generating kunnus build's own version:
	// `kunnus sbom` fills that in when run without --component-version, so it
	// says nothing about the scanned component and must not be used to file
	// the SBOM on the platform.
	PlaceholderVersion string
}

// sbomDoc decodes only the handful of fields Inspect needs; everything else
// in the document is skipped by the decoder.
type sbomDoc struct {
	// CycloneDX
	BOMFormat   string `json:"bomFormat"`
	SpecVersion string `json:"specVersion"`
	Metadata    *struct {
		Component *struct {
			Version string `json:"version"`
		} `json:"component"`
		// Tools is an array of tools (CycloneDX <= 1.4) or an object with
		// a components array (1.5+); see kunnusToolVersion.
		Tools json.RawMessage `json:"tools"`
	} `json:"metadata"`

	// SPDX 2.x
	SPDXVersion       string   `json:"spdxVersion"`
	DocumentDescribes []string `json:"documentDescribes"`
	Packages          []struct {
		SPDXID      string `json:"SPDXID"`
		VersionInfo string `json:"versionInfo"`
	} `json:"packages"`
	Relationships []struct {
		Element string `json:"spdxElementId"`
		Type    string `json:"relationshipType"`
		Related string `json:"relatedSpdxElement"`
	} `json:"relationships"`
}

// Inspect checks that data is a CycloneDX or SPDX JSON document and returns
// its format and the version of the component it describes. A valid SBOM
// without a stated version is not an error here (Info.Version is ""); the
// caller decides whether it has a version from elsewhere.
func Inspect(data []byte) (Info, error) {
	var doc sbomDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&doc); err != nil {
		return Info{}, ErrNotSBOM
	}
	// Exactly one JSON value: a document followed by more content is not a
	// file the platform would parse either.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return Info{}, ErrNotSBOM
	}

	switch {
	case doc.BOMFormat == "CycloneDX" && doc.SpecVersion != "":
		info := Info{Format: FormatCycloneDX}
		if doc.Metadata != nil && doc.Metadata.Component != nil {
			info.Version = strings.TrimSpace(doc.Metadata.Component.Version)
			if info.Version != "" && info.Version == kunnusToolVersion(doc.Metadata.Tools) {
				info.PlaceholderVersion, info.Version = info.Version, ""
			}
		}
		return info, nil
	case strings.HasPrefix(doc.SPDXVersion, "SPDX-"):
		return Info{Format: FormatSPDX, Version: spdxDescribedVersion(&doc)}, nil
	default:
		return Info{}, ErrNotSBOM
	}
}

// spdxDescribedVersion returns the versionInfo of the first package the
// document describes — named by documentDescribes (SPDX 2.2) or by a
// SPDXRef-DOCUMENT DESCRIBES relationship (SPDX 2.3) — or "" when there is
// none. It never falls back to an arbitrary package: the first entry in
// `packages` is as likely to be a dependency as the product itself.
func spdxDescribedVersion(doc *sbomDoc) string {
	described := append([]string(nil), doc.DocumentDescribes...)
	for _, r := range doc.Relationships {
		switch {
		case r.Element == "SPDXRef-DOCUMENT" && r.Type == "DESCRIBES":
			described = append(described, r.Related)
		case r.Related == "SPDXRef-DOCUMENT" && r.Type == "DESCRIBED_BY":
			described = append(described, r.Element)
		}
	}
	for _, id := range described {
		for _, p := range doc.Packages {
			if p.SPDXID == id {
				if v := strings.TrimSpace(p.VersionInfo); v != "" {
					return v
				}
			}
		}
	}
	return ""
}

// kunnusToolVersion returns the version of the "kunnus" entry in a CycloneDX
// metadata.tools value (either shape), or "" when kunnus is not listed.
func kunnusToolVersion(raw json.RawMessage) string {
	type tool struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var tools []tool
	if json.Unmarshal(raw, &tools) != nil {
		var obj struct {
			Components []tool `json:"components"`
		}
		if json.Unmarshal(raw, &obj) != nil {
			return ""
		}
		tools = obj.Components
	}
	for _, t := range tools {
		if t.Name == "kunnus" {
			return strings.TrimSpace(t.Version)
		}
	}
	return ""
}
