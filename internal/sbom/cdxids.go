// ABOUTME: The SPDX licence ids CycloneDX 1.6 accepts in license.id, from its own spdx.schema.json enum.
// ABOUTME: A valid SPDX value outside this list must be written as an expression, or strict validators reject the SBOM.
package sbom

import (
	_ "embed"
	"encoding/json"
	"sync"
)

// cdxSPDXSchema is the spdx.schema.json shipped with the CycloneDX spec the
// encoder targets (copied from cyclonedx-go v0.12.0, Apache-2.0). Its enum is
// the closed set license.id may hold; it lags the live SPDX list, so newer ids
// (e.g. Unicode-3.0) are valid SPDX yet absent here.
//
//go:embed cdxschema/spdx.schema.json
var cdxSPDXSchema []byte

// cdxLicenseIDs is the set of ids CycloneDX 1.6 lists for license.id.
var cdxLicenseIDs = sync.OnceValue(func() map[string]bool {
	var schema struct {
		Enum []string `json:"enum"`
	}
	if err := json.Unmarshal(cdxSPDXSchema, &schema); err != nil || len(schema.Enum) == 0 {
		// The file is embedded at build time; TestCDXLicenseIDs proves it parses.
		panic("sbom: embedded CycloneDX spdx.schema.json has no licence id enum")
	}
	ids := make(map[string]bool, len(schema.Enum))
	for _, id := range schema.Enum {
		ids[id] = true
	}
	return ids
})
