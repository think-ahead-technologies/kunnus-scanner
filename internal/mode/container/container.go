// ABOUTME: Container-image scan mode. Implements mode.Mode with an image reference as its target.
// ABOUTME: Opens the image, builds the installed-state union config, and signals a container scan via Plan.Image.
package container

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	scalibr "github.com/google/osv-scalibr"
	scalibrimage "github.com/google/osv-scalibr/artifact/image/layerscanning/image"
	"github.com/google/osv-scalibr/extractor/filesystem/sbom/cdx"
	"github.com/google/osv-scalibr/extractor/filesystem/sbom/spdx"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	pl "github.com/google/osv-scalibr/plugin/list"

	"github.com/think-ahead/kunnus-scanner/internal/apkchecksum"
	"github.com/think-ahead/kunnus-scanner/internal/binclass"
	"github.com/think-ahead/kunnus-scanner/internal/bom"
	"github.com/think-ahead/kunnus-scanner/internal/chiselchecksum"
	"github.com/think-ahead/kunnus-scanner/internal/ecosystem"
	"github.com/think-ahead/kunnus-scanner/internal/hashes"
	"github.com/think-ahead/kunnus-scanner/internal/mode"
	"github.com/think-ahead/kunnus-scanner/internal/osfamily"
	"github.com/think-ahead/kunnus-scanner/internal/ownership"
	"github.com/think-ahead/kunnus-scanner/internal/pluginset"
)

// Source selects how an image reference is resolved into an image to scan.
type Source string

const (
	// SourceAuto resolves to SourceTarball when ref is an existing file, else
	// SourceRemote.
	SourceAuto Source = "auto"
	// SourceRemote pulls the image from a registry by name (e.g. "alpine:3.18").
	SourceRemote Source = "remote"
	// SourceTarball reads a docker-save / OCI image tarball from disk.
	SourceTarball Source = "tarball"
	// SourceDocker loads the image from the local docker daemon by name.
	SourceDocker Source = "docker"
)

// Image-open limits. Containers can carry large blobs; the file cap keeps a
// single oversized file from dominating memory, and the symlink cap bounds
// chain resolution. These mirror scalibr's own conservative defaults.
const (
	maxFileBytes    = 1 << 30 // 1 GiB
	maxSymlinkDepth = 6
)

// Mode implements mode.Mode for container-image scans. Unlike the path-based
// modes its target is an image reference (a registry name, a tarball path, or a
// local docker image), and its Plan opens that image — for a remote reference,
// pulling it — so the runner can scan the image's layers via ScanContainer.
type Mode struct{}

// New returns a fresh container mode.
func New() *Mode { return &Mode{} }

// Name returns the user-facing name.
func (*Mode) Name() string { return "container" }

// Plan resolves target into an image and builds the installed-state union scan
// config. It sets Plan.Image so the runner dispatches to a container scan (via
// scalibr ScanContainer), and Plan.PostScanHashes so the apk pull-checksums
// and chisel package digests scalibr drops are recovered once the inventory
// exists. Overrides' Source
// selects how the reference is resolved; EnablePlugins / DisablePlugins adjust
// the selection; TargetOS and Ecosystems are ignored (containers are Linux and
// carry every ecosystem).
func (*Mode) Plan(ctx context.Context, target string, ov mode.Overrides) (*mode.Plan, error) {
	if target == "" {
		return nil, fmt.Errorf("a container image reference or tarball path is required")
	}
	// A registry reference may be written URL-style with an https:// scheme.
	// name.ParseReference rejects any scheme prefix, so strip only https:// and
	// use the normalized reference everywhere below — the --require-digest
	// check, the pull, the series identity, and the root component name all
	// see the same string. http:// is deliberately left in place: it stays a
	// parse error, so plain HTTP still requires --insecure-registry.
	target = strings.TrimPrefix(target, "https://")

	src := resolveSource(target, sourceFromOverrides(ov))
	if ov.RequireDigest && src == SourceRemote {
		if err := requireDigest(target); err != nil {
			return nil, err
		}
	}
	img, err := openImage(ctx, target, src, ov.InsecureRegistry, ov.RequireDigest && src == SourceRemote)
	if err != nil {
		return nil, fmt.Errorf("open image: %w", err)
	}

	cfg, err := buildConfig(ov)
	if err != nil {
		// The image is already unpacked into $TMPDIR; no Plan reaches the
		// runner to release it, so release it here.
		if cerr := img.CleanUp(); cerr != nil {
			slog.Warn("could not release scan resources; temporary files may remain in the temp directory", "error", cerr)
		}
		return nil, err
	}

	id, imgVersion := seriesIdentity(target, src)
	return &mode.Plan{
		Config: cfg,
		Image:  img,
		// A container scan analyses a built image, so its generation context
		// is post-build.
		Lifecycle: bom.LifecyclePostBuild,
		// The unpacked image's content blob ($TMPDIR/image-blob-*) is released
		// by the runner once scan and encode are done, not left to scalibr's GC
		// fallback.
		Close: img.CleanUp,
		Component: bom.ComponentInfo{
			Name:    rootComponentName(target, src),
			Version: imgVersion,
			ID:      id,
			Type:    bom.ComponentTypeContainer,
		},
		ExtraComponents: osComponent(img),
		// Read the image's dpkg/apk file ownership so the encoder can drop binary
		// classifier pkg:generic twins of packaged binaries (e.g. /usr/bin/xz
		// owned by xz-utils) by path rather than by name.
		OwnedFiles: ownership.Scan(img.FS()),
		// apk pull-checksums and chisel package digests key off the scanned
		// packages, so they can only be recovered after the scan from the
		// resulting inventory — the container analog of repo mode's
		// planning-time lockfile hash mining.
		PostScanHashes: func(inv inventory.Inventory) hashes.Map {
			m := apkchecksum.Mine(inv, img.FS())
			m.Merge(chiselchecksum.Mine(inv, img.FS()))
			return m
		},
	}, nil
}

// seriesIdentity derives the stable component identity for an image reference:
// the repository path without tag or digest, so successive builds of one image
// stay in one serial-number series, with the tag as the version when the
// reference carries one. A digest pins a single build — using it as the
// version would make every document a series of one, so digest references get
// no version. Tarball paths are local files, not stable identities.
func seriesIdentity(target string, src Source) (id, version string) {
	if src == SourceTarball {
		return "", ""
	}
	ref, err := name.ParseReference(target)
	if err != nil {
		return "", ""
	}
	id = ref.Context().Name()
	if tag, ok := ref.(name.Tag); ok {
		version = tag.TagStr()
	}
	return id, version
}

// sourceFromOverrides maps the user-facing Source override to a Source, treating
// an empty value as SourceAuto.
func sourceFromOverrides(ov mode.Overrides) Source {
	if ov.Source == "" {
		return SourceAuto
	}
	return Source(ov.Source)
}

// osComponent reads the image's /etc/os-release and returns the
// operating-system component, named by the distro ID with VERSION_ID as its
// version. Returns nil when the image declares no OS, so scratch and distroless
// images get no nameless component.
func osComponent(img *scalibrimage.Image) []bom.ExtraComponent {
	id, version, ok := osfamily.LinuxOSRelease(img.FS())
	if !ok {
		return nil
	}
	ref := "os:" + id
	if version != "" {
		ref += "@" + version
	}
	return []bom.ExtraComponent{{
		Name:    id,
		Version: version,
		Type:    bom.ComponentTypeOS,
		BomRef:  ref,
	}}
}

// resolveSource turns SourceAuto into a concrete source: a tarball if ref names
// an existing regular file on disk, otherwise a remote registry name.
func resolveSource(ref string, src Source) Source {
	if src != SourceAuto {
		return src
	}
	if fi, err := os.Stat(ref); err == nil && fi.Mode().IsRegular() {
		return SourceTarball
	}
	return SourceRemote
}

func openImage(ctx context.Context, ref string, src Source, insecure, requireDigest bool) (*scalibrimage.Image, error) {
	cfg := &scalibrimage.Config{
		MaxFileBytes:    maxFileBytes,
		MaxSymlinkDepth: maxSymlinkDepth,
	}
	switch src {
	case SourceTarball:
		img, err := scalibrimage.FromTarball(ref, cfg)
		if err != nil {
			return nil, fmt.Errorf("open image tarball %q: %w", ref, err)
		}
		return img, nil
	case SourceDocker:
		img, err := scalibrimage.FromLocalDockerImage(ref, cfg)
		if err != nil {
			return nil, fmt.Errorf("load docker image %q: %w", ref, err)
		}
		return img, nil
	case SourceRemote:
		img, err := pullRemote(ctx, ref, cfg, insecure, requireDigest)
		if err != nil {
			return nil, fmt.Errorf("pull image %q: %w", ref, err)
		}
		return img, nil
	default:
		return nil, fmt.Errorf("unknown image source %q", src)
	}
}

// rootComponentName is the SBOM root component's name for target. A registry
// or docker reference is a public identity and is kept verbatim; a tarball is
// a local file, so only its base name is recorded — the path as typed would
// leak the operator's directory layout (and often their user name) into a
// document meant to be shared.
func rootComponentName(target string, src Source) string {
	if src == SourceTarball {
		return filepath.Base(target)
	}
	return target
}

// requireDigest rejects a registry reference that is not pinned by digest.
// A tag is mutable: the registry can serve different content under it on the
// next pull. A digest reference makes go-containerregistry verify that the
// manifest it receives hashes to the requested digest, and pullRemote then
// drains every layer blob to EOF through the verifying reader, so the layer
// digests are enforced too and the scanned bytes are exactly the ones named.
func requireDigest(target string) error {
	if _, err := name.NewDigest(target); err != nil {
		return fmt.Errorf("--require-digest: %q is not pinned by digest (want <name>@sha256:<hex>): %w", target, err)
	}
	return nil
}

// pullRemote fetches ref from its registry and unpacks it for layer scanning.
//
// Transport security is decided here rather than left to go-containerregistry's
// defaults, which talk plain http to any registry on localhost, a loopback
// address, *.local, or an RFC 1918 address. By default every request is
// upgraded to https (httpsOnly), so a registry is only ever reached over TLS
// with certificate verification; a plaintext-only registry then fails with a
// TLS error instead of being used silently. insecure (--insecure-registry)
// restores plaintext as an explicit opt-in for every registry: https is tried
// first and http is the fallback.
func pullRemote(ctx context.Context, ref string, cfg *scalibrimage.Config, insecure, requireDigest bool) (*scalibrimage.Image, error) {
	var nameOpts []name.Option
	opts := []remote.Option{remote.WithContext(ctx)}
	if insecure {
		nameOpts = append(nameOpts, name.Insecure)
	} else {
		opts = append(opts, remote.WithTransport(httpsOnly{next: remote.DefaultTransport}))
	}
	parsed, err := name.ParseReference(ref, nameOpts...)
	if err != nil {
		return nil, fmt.Errorf("parse image reference: %w", err)
	}
	v1img, err := remote.Image(parsed, opts...)
	if err != nil {
		if !insecure && parsed.Context().Scheme() == "http" {
			return nil, fmt.Errorf("%w (registry %s was contacted over https only; pass --insecure-registry to allow plaintext http)", err, parsed.Context().RegistryStr())
		}
		return nil, err
	}
	if requireDigest {
		// The digest pin covers the manifest, which remote.Image already
		// verified above. A layer blob's digest is checked only when its
		// stream reaches EOF, and scalibr stops reading each layer at the tar
		// end-of-archive marker — before the compressed stream ends — so the
		// verifying reader would never run its check. Drain every layer now,
		// before the plan is accepted, so a registry cannot serve different
		// layer contents under a pinned image.
		if err := verifyLayers(v1img); err != nil {
			return nil, fmt.Errorf("verify pinned layers of %s: %w", parsed.Name(), err)
		}
	}
	return scalibrimage.FromV1Image(v1img, cfg)
}

// verifyLayers reads each layer's compressed blob stream to EOF through
// go-containerregistry's digest- and size-verifying reader, so the check runs
// exactly once per blob; any checksum or size mismatch is returned as an
// error. Images whose layers verify keep working unchanged.
func verifyLayers(img v1.Image) error {
	layers, err := img.Layers()
	if err != nil {
		return fmt.Errorf("list layers: %w", err)
	}
	for i, l := range layers {
		rc, err := l.Compressed()
		if err != nil {
			return fmt.Errorf("layer %d: open blob: %w", i, err)
		}
		_, readErr := io.Copy(io.Discard, rc)
		closeErr := rc.Close()
		if readErr != nil {
			return fmt.Errorf("layer %d: verify blob: %w", i, readErr)
		}
		if closeErr != nil {
			return fmt.Errorf("layer %d: close blob: %w", i, closeErr)
		}
	}
	return nil
}

// httpsOnly is an http.RoundTripper that upgrades every plaintext request to
// https before handing it on. It covers the registry API, the token endpoint
// named in the registry's auth challenge, and any blob-storage redirect alike,
// so no hop of an image pull can fall back to cleartext.
type httpsOnly struct {
	next http.RoundTripper
}

func (t httpsOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme == "https" {
		return t.next.RoundTrip(req)
	}
	if req.URL.Scheme != "http" {
		return nil, fmt.Errorf("refusing %s request to %s: only https is allowed", req.URL.Scheme, req.URL.Host)
	}
	up := req.Clone(req.Context())
	up.URL.Scheme = "https"
	return t.next.RoundTrip(up)
}

// buildConfig selects each ecosystem's installed-state extractor, every Linux
// OS family's plugins, and the embedded-SBOM extractors, applies user
// overrides, and filters to what can run under Linux container capabilities.
//
// Installed-only (not the lockfile extractors repo scans use) keeps the SBOM to
// what is actually present in the image rather than what a stray lockfile
// declares. The SBOM extractors additionally ingest any SBOM the image ships
// for itself (e.g. /usr/share/spdx/*.spdx.json) — a vendor's own SBOM is the
// authoritative record of the image's contents and often lists components that
// leave no other on-disk trace. Per-extractor FileRequired then decides what
// the image filesystem actually matches.
func buildConfig(ov mode.Overrides) (*scalibr.ScanConfig, error) {
	names := pluginset.Union(
		ecosystem.AllInstalledPlugins(),
		osfamily.ContainerLinuxPlugins(),
		[]string{cdx.Name, spdx.Name}, // SBOMs shipped inside the image
	)
	names = mode.ApplyOverrides(names, ov)

	plugins, err := pl.FromNames(names, nil)
	if err != nil {
		return nil, fmt.Errorf("load plugins %v: %w", names, err)
	}

	caps := &plugin.Capabilities{OS: plugin.OSLinux}
	plugins = plugin.FilterByCapabilities(plugins, caps)
	if len(plugins) == 0 {
		return nil, fmt.Errorf("no extractors selected for container scan")
	}

	// The binary classifier is a kunnus extractor (not in scalibr's name
	// registry), so it is appended directly. It surfaces software compiled into
	// the image outside any package manager — the one class of component the
	// installed-state extractors above cannot see.
	plugins = append(plugins, binclass.New())

	plugins = mode.AddOfflineLicenseEnrichers(plugins)
	plugins, err = mode.AddOnlineLicenses(plugins, caps, ov)
	if err != nil {
		return nil, err
	}

	return &scalibr.ScanConfig{
		Plugins:      plugins,
		Capabilities: caps,
	}, nil
}
