# kunnus-scanner

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/13467/badge)](https://www.bestpractices.dev/projects/13467)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/think-ahead-technologies/kunnus-scanner/badge)](https://scorecard.dev/viewer/?uri=github.com/think-ahead-technologies/kunnus-scanner)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![CI](https://github.com/think-ahead-technologies/kunnus-scanner/actions/workflows/checks.yml/badge.svg)](https://github.com/think-ahead-technologies/kunnus-scanner/actions/workflows/checks.yml)
[![Release](https://img.shields.io/github/v/release/think-ahead-technologies/kunnus-scanner)](https://github.com/think-ahead-technologies/kunnus-scanner/releases/latest)
[![License](https://img.shields.io/github/license/think-ahead-technologies/kunnus-scanner)](LICENSE)

**Open-source SBOM generation for manufacturers who need to know what software runs on their machines.**

Starting December 11, 2027, the [EU Cyber Resilience Act (CRA)](https://digital-strategy.ec.europa.eu/en/policies/cyber-resilience-act) requires manufacturers of products with digital elements to provide a Software Bill of Materials (SBOM) — a complete, machine-readable inventory of all software components in the product. This applies to every product newly placed on the market after that date: CNC machines with embedded IPCs, IoT gateways, AGVs, packaging lines with web dashboards — if it contains software, you need an SBOM.

kunnus-scanner generates that SBOM. No installer, no cloud connection, no account required. It runs on Windows, Linux, and macOS, detects installed software down to individual libraries and version numbers, and outputs standard-compliant CycloneDX 1.6 files. It is built on Google's [osv-scalibr](https://github.com/google/osv-scalibr) and supports a broad set of language ecosystems and OS-level package detection.

## Quick start

```shell
# Install (macOS)
brew install think-ahead-technologies/tap/kunnus

# Install (Linux) — .deb/.rpm packages on the releases page
sudo dpkg -i kunnus_*.deb    # or: sudo rpm -i kunnus_*.rpm

# Scan a source-code repository
kunnus sbom repo

# Scan the running OS / firmware image
kunnus sbom os --output machine.cdx.json
```

That's it. Your first SBOM in under three minutes. Also available as a [Docker image](https://github.com/think-ahead-technologies/kunnus-scanner/pkgs/container/kunnus-scanner), via [Scoop on Windows](https://github.com/think-ahead-technologies/scoop-bucket), or as a [prebuilt binary or .deb/.rpm package](https://github.com/think-ahead-technologies/kunnus-scanner/releases).

## Use cases

### Industrial PC on a machine tool

Your machining center ships with a Windows IPC running your HMI, OPC UA server, drivers, and various utilities. Nobody has a complete list of what's installed. Copy the `kunnus` binary to a USB stick, plug it into the IPC, and run:

```shell
kunnus sbom os --output machine-x200.cdx.json
```

You get a complete inventory — every installed program, every library, every OS package with exact version numbers. Standard-compliant. No network connection needed.

### Automated CI/CD pipeline for IoT devices

Your IoT gateway firmware is built in a CI/CD pipeline with weekly releases and dozens of open-source dependencies. A manually maintained SBOM is outdated the moment you create it. Pull the multi-arch Docker image into your GitHub Actions workflow and every release gets a current SBOM automatically:

```yaml
- name: Generate SBOM
  env:
    # The release version lands in the SBOM; `kunnus upload` reads it from there.
    KUNNUS_COMPONENT_VERSION: ${{ github.ref_name }}
  run: |
    docker run --rm --user "$(id -u):$(id -g)" -v "$GITHUB_WORKSPACE":/src -e KUNNUS_COMPONENT_VERSION \
      ghcr.io/think-ahead-technologies/kunnus-scanner:latest \
      sbom repo /src --output /src/sbom.cdx.json

- name: Upload to kunnus platform
  env:
    # Pass the key only through the environment, never as --api-key on the
    # command line (process listings, shell history, CI logs).
    KUNNUS_API_KEY: ${{ secrets.KUNNUS_API_KEY }}
    # The platform component's UUID, from its page on app.kunnus.tech.
    KUNNUS_COMPONENT_ID: ${{ vars.KUNNUS_COMPONENT_ID }}
  run: |
    docker run --rm --user "$(id -u):$(id -g)" -v "$GITHUB_WORKSPACE":/src \
      -e KUNNUS_API_KEY -e KUNNUS_COMPONENT_ID \
      -e GITHUB_ACTIONS \
      ghcr.io/think-ahead-technologies/kunnus-scanner:latest \
      upload /src/sbom.cdx.json
```

### AGVs and mobile robots

AGVs with Linux-based navigation stacks, ROS middleware, and fleet management dashboards are clearly products with digital elements under the CRA. kunnus-scanner ships multi-arch Docker images (amd64/arm64), so you can scan directly on the ARM-based vehicle computer:

```shell
docker run --rm -v /opt/agv-software:/scan \
  ghcr.io/think-ahead-technologies/kunnus-scanner \
  sbom os /scan --output /scan/agv-sbom.cdx.json
```

## Why open source?

Every manufacturer has a different software stack. Proprietary runtimes, custom configuration formats, specialized control platforms — no tool covers every edge case from day one.

kunnus-scanner is open source under **Apache 2.0**. That means:

- **No procurement process needed.** Download it today and generate your first SBOM before the purchase order would have been written.
- **Adaptable to your stack.** Your team — or a service provider — can contribute parsers for your specific environment.
- **Transparent and auditable.** You can trace exactly how the SBOM is generated. For auditors and market surveillance authorities, that matters.

## Beyond the SBOM file

The CRA requires more than a one-time SBOM: continuous vulnerability monitoring, documented risk assessments, and notification obligations over the entire support period of your product.

The [kunnus platform](https://kunnus.tech) handles that. Upload your SBOMs and monitor the security status of all your products centrally. New CVE in a dependency? Automatic notification. Market surveillance authority asks for documentation? Everything on record.

---

## What it does

- **`kunnus sbom repo [path]`** — scan a source-code tree, auto-detect ecosystems, emit CycloneDX 1.6.
- **`kunnus sbom os [path]`** — scan an OS or firmware filesystem (auto-detects Linux distro family or Windows registry), including software installed outside the package manager (Go/Rust binaries, JARs, Python/npm/Ruby packages, .NET assemblies on Windows).
- **`kunnus sbom container <image|tarball>`** — scan a container image (registry pull over https only unless `--insecure-registry`; `--require-digest` to insist on digest-pinned references; OCI/docker-save tarball; or local docker daemon) with per-layer attribution.
- **`kunnus upload <file>`** — push a CycloneDX or SPDX JSON SBOM to `app.kunnus.tech` over HTTPS; sends only the file, its version and the platform component/product id.

Override flags (`--target-os`, `--ecosystem`, `--source`, `--enable`, `--disable`) let you bypass auto-detection. `--online-licenses` opts into deps.dev licence lookup (the only scan feature that uses the network; off by default).

### Supported ecosystems

- **Language ecosystems** (via osv-scalibr): npm/pnpm/yarn/bun, Python (requirements, poetry, pdm, Pipfile, uv, conda), Go, Rust (Cargo), Java (Maven, Gradle), .NET (NuGet), PHP (Composer), Ruby (Bundler), Swift (SwiftPM, CocoaPods), Haskell (Stack/Cabal), Lua (LuaRocks), R (renv), C/C++ (Conan).
- **Embedded & C/C++ manifests** (kunnus-native extractors): vcpkg, CMake `FetchContent`/`ExternalProject`/CPM declares, git submodules, PlatformIO, ESP-IDF, Zephyr (west), Arduino, CMSIS-Solution, Infineon ModusToolbox.
- **OS packages**: Debian/Ubuntu, RHEL, SUSE, Alpine, Arch, Gentoo, Nix, Container-Optimized OS, Flatpak, Snap; Windows via registry plus Chocolatey and winget; macOS via Homebrew, MacPorts, and installed `.app` bundles.
- **Non-packaged binaries**: a syft-derived classifier surfaces bare ELF executables (hand-built memcached, python, …) that no package manager tracks, with OS-package overlap suppression so nothing appears twice.

New here? The [getting-started guide](docs/getting-started.md) walks through
install, all three scan modes (including how to mount a firmware image), and
CI integration; [docs/cli.md](docs/cli.md) is the full flag reference.

The emitted SBOMs carry `bsi:*` and `kunnus:*` component properties; see
[docs/sbom-properties.md](docs/sbom-properties.md) for the full reference,
[docs/licenses.md](docs/licenses.md) for per-ecosystem licence coverage, and
[docs/serial-numbers.md](docs/serial-numbers.md) for how rescans of one
component form a stable serial-number series (CISA SBOM lineage).

## Architecture

```
cmd/kunnus/        # binary entry point
internal/
  command/         # urfave/cli subcommand wiring
  mode/            # repo, os + container scan-flavour implementations
  detect/          # pure host introspection (no scalibr imports)
  ecosystem/       # language-ecosystem registry: markers, hash + licence parsers, plugin names
  osfamily/        # Linux distro fingerprints + per-family scalibr plugins
  scan/            # thin scalibr Scan()/ScanContainer() wrapper
  sbom/            # inventory -> CycloneDX encoder (dedup, CPEs, licences, layers)
  hashes/          # native component-content hashes from lockfiles (BSI TR-03183-2)
  apkchecksum/     # recovers apk pull-checksums the apk extractor drops
  license/         # licence normalization + classification (SPDX)
  manifestlicense/ # offline licence enricher: installed packages' own manifests
  debiancopyright/ # offline licence enricher: Debian/Ubuntu copyright files
  binclass/        # non-packaged ELF binary classifier (syft-derived catalog)
  ownership/       # dpkg/apk/rpm file-ownership DBs for overlap suppression
  vendored/        # vendored C/C++ library directories -> pkg:generic components
  arduino/ cmake/ cmakedecl/ cmsis/ espidf/ gitsubmodule/
  modustoolbox/ platformio/ vcpkg/ zephyr/
                   # native extractors for ecosystems scalibr does not cover
  bom/             # boundary types between planner (mode) and encoder (sbom)
  fswalk/          # the one list of directory names every walk skips
  pluginset/       # sorted, deduplicated unions of scalibr plugin names
  upload/          # multipart POST to the platform
  log/ version/
```

Cohesion contract: the `detect` package has zero scalibr imports;
the `scan` package is the only one that runs scalibr; the `command`
package is the only one that touches `urfave/cli`.

## Build

```
make build         # produces ./bin/kunnus
make test          # go test -race -count=1 ./...
make lint          # golangci-lint run ./...
make fmt           # gofmt -s -w .
```

## Security & compliance

User information under the EU Cyber Resilience Act, the security guide and all
other security and compliance documents are linked in
[COMPLIANCE.md](COMPLIANCE.md). To report a vulnerability, see
[SECURITY.md](SECURITY.md).

## Contributing & security

Contributions are welcome — [CONTRIBUTING.md](CONTRIBUTING.md) covers the dev
setup and conventions, and [docs/adding-an-ecosystem.md](docs/adding-an-ecosystem.md)
walks through adding support for a new ecosystem. Vulnerabilities go through
the private channel described in [SECURITY.md](SECURITY.md), not the issue
tracker. Release artifacts ship with SLSA Build L2 provenance, an SBOM and signed
container images, all as GitHub artifact attestations — the
[security guide](https://kunnus.tech/en/docs/scanner/security-guide#2-secure-installation-and-verification)
shows how to verify them.
