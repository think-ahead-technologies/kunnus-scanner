// ABOUTME: Builds the optional deps.dev online licence enricher for modes that opt in.
// ABOUTME: Off by default — the only network-using plugin kunnus enables, and only on explicit request.
package mode

import (
	"context"
	"fmt"

	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/depsdev"
	"github.com/google/osv-scalibr/enricher"
	licenseenricher "github.com/google/osv-scalibr/enricher/license"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"

	"github.com/think-ahead/kunnus-scanner/internal/debiancopyright"
	"github.com/think-ahead/kunnus-scanner/internal/manifestlicense"
	"github.com/think-ahead/kunnus-scanner/internal/version"
)

// AddOfflineLicenseEnrichers appends kunnus' offline licence enrichers to
// plugins. They are always on: they make no network calls and only read files
// already present in the scan root, recovering licences scalibr's extractors
// read but discard — per-package manifests (npm/python/java/lua/ruby) and
// Debian/Ubuntu copyright files. Each is a no-op when its packages are absent,
// so every scan mode can add the full set uniformly.
func AddOfflineLicenseEnrichers(plugins []plugin.Plugin) []plugin.Plugin {
	return append(plugins, manifestlicense.New(), debiancopyright.New())
}

// DefaultLicenseAPI is the deps.dev gRPC endpoint used for online licence
// enrichment unless Overrides.LicenseAPIURL overrides it. It speaks the deps.dev
// Insights v3 API; a custom value must be a compatible gRPC service (for
// example a self-hosted deps.dev mirror), not an arbitrary HTTP URL.
const DefaultLicenseAPI = depsdev.DepsdevAPI

// OnlineLicenseEnricher returns the deps.dev licence enricher pointed at the
// configured endpoint when ov.OnlineLicenses is set, or (nil, nil) when it is
// not. Construction makes no network calls — the gRPC client dials lazily on
// first use — so it is safe to build during planning.
//
// Callers that add the returned plugin MUST also set the scan capabilities'
// Network to plugin.NetworkOnline; otherwise scalibr filters the enricher out
// (its requirement is NetworkOnline and the default scan environment is offline).
func OnlineLicenseEnricher(ov Overrides) (plugin.Plugin, error) {
	if !ov.OnlineLicenses {
		return nil, nil
	}
	addr := ov.LicenseAPIURL
	if addr == "" {
		addr = DefaultLicenseAPI
	}
	client, err := datasource.NewCachedInsightsClient(addr, "kunnus/"+version.Version)
	if err != nil {
		return nil, fmt.Errorf("connect licence API %q: %w", addr, err)
	}
	return keepLocalLicenses(&licenseenricher.Enricher{Client: client}), nil
}

// AddOnlineLicenses appends the deps.dev licence enricher to plugins and widens
// caps to allow network access, when ov.OnlineLicenses is set. It is a no-op
// (returning plugins unchanged, caps untouched) otherwise — keeping the default
// scan fully offline. Every mode routes its plugin selection through here so the
// opt-in behaves identically across repo, os, and container scans.
func AddOnlineLicenses(plugins []plugin.Plugin, caps *plugin.Capabilities, ov Overrides) ([]plugin.Plugin, error) {
	enr, err := OnlineLicenseEnricher(ov)
	if err != nil {
		return nil, err
	}
	if enr == nil {
		return plugins, nil
	}
	caps.Network = plugin.NetworkOnline
	return append(plugins, enr), nil
}

// keepLocalLicenses wraps the deps.dev enricher so it only fills gaps. scalibr's
// enricher treats deps.dev as the source of truth and replaces any licence a
// package already carries; every such licence was read from the scanned tree
// (a package database, the package's own manifest, a copyright file), which is
// the package's own statement and wins over a registry lookup. The wrapper
// keeps the inner enricher's name, version and requirements, so capability
// filtering and enricher ordering are unchanged.
func keepLocalLicenses(inner enricher.Enricher) enricher.Enricher {
	return localLicensesFirst{inner}
}

type localLicensesFirst struct {
	enricher.Enricher
}

func (e localLicensesFirst) Enrich(ctx context.Context, input *enricher.ScanInput, inv *inventory.Inventory) error {
	local := make(map[*extractor.Package][]string)
	for _, p := range inv.Packages {
		if p != nil && len(p.Licenses) > 0 {
			local[p] = p.Licenses
		}
	}
	err := e.Enricher.Enrich(ctx, input, inv)
	for p, lics := range local {
		p.Licenses = lics
	}
	return err
}
