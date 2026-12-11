// ABOUTME: Tests that deps.dev licence enrichment never replaces a licence found locally in the scan root.
// ABOUTME: Runs scalibr's real deps.dev enricher against an in-process gRPC Insights server.
package mode

import (
	"context"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"

	depsdevpb "deps.dev/api/v3"
	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/enricher"
	licenseenricher "github.com/google/osv-scalibr/enricher/license"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/think-ahead/kunnus-scanner/internal/debiancopyright"
	"github.com/think-ahead/kunnus-scanner/internal/manifestlicense"
)

// insightsServer answers GetVersion from a fixed name → licences table; a name
// it does not know is NotFound, as deps.dev answers for an unknown package.
type insightsServer struct {
	depsdevpb.UnimplementedInsightsServer
	licenses map[string][]string
}

func (s *insightsServer) GetVersion(_ context.Context, req *depsdevpb.GetVersionRequest) (*depsdevpb.Version, error) {
	lics, ok := s.licenses[req.GetVersionKey().GetName()]
	if !ok {
		return nil, status.Error(codes.NotFound, "unknown package")
	}
	return &depsdevpb.Version{Licenses: lics}, nil
}

// depsdevEnricher starts an Insights server on a loopback port and returns
// scalibr's deps.dev licence enricher connected to it.
func depsdevEnricher(t *testing.T, licenses map[string][]string) enricher.Enricher {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := grpc.NewServer()
	depsdevpb.RegisterInsightsServer(srv, &insightsServer{licenses: licenses})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &licenseenricher.Enricher{Client: datasource.NewCachedInsightsClientWithConn(conn)}
}

func npmPackage(name string, licenses ...string) *extractor.Package {
	return &extractor.Package{Name: name, Version: "1.0.0", PURLType: "npm", Licenses: licenses}
}

// A licence already on a package when deps.dev runs was read from the scanned
// tree (a package database, the package's own manifest, a copyright file).
// deps.dev only fills the gaps: it never replaces a local licence, and its
// "no data" answer never overwrites one with UNKNOWN.
func TestKeepLocalLicenses(t *testing.T) {
	enr := keepLocalLicenses(depsdevEnricher(t, map[string][]string{
		"local-and-remote": {"Apache-2.0"},
		"remote-only":      {"BSD-3-Clause"},
		"local-no-data":    {},
	}))
	pkgs := []*extractor.Package{
		npmPackage("local-and-remote", "MIT"),
		npmPackage("remote-only"),
		npmPackage("local-no-data", "ISC"),
		npmPackage("local-unknown-to-depsdev", "0BSD"),
	}
	inv := &inventory.Inventory{Packages: pkgs}

	if err := enr.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich: %v", err)
	}

	want := map[string][]string{
		"local-and-remote":         {"MIT"},
		"remote-only":              {"BSD-3-Clause"},
		"local-no-data":            {"ISC"},
		"local-unknown-to-depsdev": {"0BSD"},
	}
	for _, p := range pkgs {
		if !reflect.DeepEqual(p.Licenses, want[p.Name]) {
			t.Errorf("%s: licences = %v, want %v", p.Name, p.Licenses, want[p.Name])
		}
	}
}

// The wrapper keeps the scalibr enricher's identity, so capability filtering
// (NetworkOnline) and enricher ordering treat it exactly as before.
func TestKeepLocalLicenses_KeepsIdentity(t *testing.T) {
	inner := depsdevEnricher(t, nil)
	enr := keepLocalLicenses(inner)
	if enr.Name() != inner.Name() || enr.Version() != inner.Version() ||
		!reflect.DeepEqual(enr.Requirements(), inner.Requirements()) {
		t.Errorf("wrapper identity = %s v%d %+v, want %s v%d %+v",
			enr.Name(), enr.Version(), enr.Requirements(), inner.Name(), inner.Version(), inner.Requirements())
	}
}

// The offline enrichers skip a package that already has a licence, so a local
// licence only survives if they run before deps.dev. scalibr runs enrichers
// outside its explicit EnricherOrder list sorted by name; this pins that the
// kunnus names sort first and that none of the three is pinned elsewhere.
func TestOfflineLicenseEnrichersRunBeforeDepsdev(t *testing.T) {
	for _, name := range []string{manifestlicense.Name, debiancopyright.Name, licenseenricher.Name} {
		if slices.Contains(enricher.EnricherOrder, name) {
			t.Errorf("%s is in scalibr's EnricherOrder; the name-sorted order this relies on no longer applies", name)
		}
	}
	for _, name := range []string{manifestlicense.Name, debiancopyright.Name} {
		if strings.Compare(name, licenseenricher.Name) >= 0 {
			t.Errorf("offline enricher %q sorts after %q, so deps.dev would run first", name, licenseenricher.Name)
		}
	}
}
