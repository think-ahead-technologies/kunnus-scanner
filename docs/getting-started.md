# Getting started

This guide takes you from installation to your first uploaded SBOM. For the
full flag reference see [cli.md](cli.md).

## Install

```shell
# macOS (Homebrew cask)
brew install think-ahead-technologies/tap/kunnus

# Linux — grab a prebuilt binary from the releases page (below),
# or use the Docker image

# Windows
scoop bucket add think-ahead https://github.com/think-ahead-technologies/scoop-bucket
scoop install kunnus

# Docker (multi-arch: amd64/arm64)
docker pull ghcr.io/think-ahead-technologies/kunnus-scanner:latest
```

Prebuilt binaries for every platform are on the
[releases page](https://github.com/think-ahead-technologies/kunnus-scanner/releases) —
a single static binary, no installer, no runtime dependencies. Verify it works:

```shell
kunnus --version
```

TAB completion for subcommands, flags and paths comes with the Homebrew cask
and the `.deb`/`.rpm` packages — nothing to set up. If you installed the
tarball or use powershell, turn it on with one line in your shell profile:

```shell
source <(kunnus completion zsh)   # see cli.md for bash, fish and powershell
```

### Running the Docker image

The image holds only the kunnus binary, CA certificates and licence texts
(on `gcr.io/distroless/static`), and it runs as the unprivileged user
`65532:65532`, never as root. Scanning a mounted directory only needs read
access, so mount it read-only and write the SBOM to stdout:

```shell
docker run --rm -v "$PWD:/src:ro" \
  ghcr.io/think-ahead-technologies/kunnus-scanner:latest \
  sbom repo /src > sbom.cdx.json
```

To write `--output` into a mounted host directory, or to read an SBOM file
that kunnus wrote there (it creates them with mode `0600`), run the
container as your own user: add `--user "$(id -u):$(id -g)"` to every
`docker run` that touches the mount — in GitHub Actions, the generate and the
upload step alike. Files only root may read stay invisible to an
unprivileged scan; for `sbom os` over a full root filesystem, pass
`--user 0:0` deliberately.

`latest` (and `stable`) point to the newest stable release; release
candidates are published under their own tag only. The `nightly` tag is an
unsigned development build of `main`: it is not a release and receives no
support.

## Your first scan

kunnus has three scan modes. Pick the one that matches what you're pointing
it at:

| You have… | Use |
|---|---|
| A source-code checkout (lockfiles, manifests) | `kunnus sbom repo` |
| A running machine or an extracted firmware/OS filesystem | `kunnus sbom os` |
| A container image (registry, tarball, or docker daemon) | `kunnus sbom container` |

### Scan a source repository

```shell
cd my-project
kunnus sbom repo --output sbom.cdx.json
```

kunnus walks the tree, auto-detects every ecosystem present (npm, Python, Go,
Cargo, Maven, embedded firmware manifests, … — see the README for the full
list), and emits a CycloneDX 1.6 SBOM. Without `--output` the SBOM goes to
stdout, so you can pipe it; all log output goes to stderr.

### Scan an operating system

```shell
# The machine you're standing on (default root: / on Unix, %SystemDrive%\ on Windows, normally C:\)
kunnus sbom os --output machine.cdx.json

# A mounted firmware image or extracted rootfs
kunnus sbom os /mnt/firmware --output firmware.cdx.json

# A Linux rootfs while running on your Mac
kunnus sbom os /path/to/rootfs --target-os linux --output rootfs.cdx.json
```

On Linux targets kunnus fingerprints the distro family (Debian, RHEL, SUSE,
Alpine, Arch, Gentoo, Nix, …) and reads its package database; on Windows it
reads the registry plus Chocolatey and winget state — the registry only on the
live Windows host; a mounted or offline Windows root gets the file-based
Chocolatey and winget extractors; on macOS it reads
Homebrew, MacPorts, and installed `.app` bundles. On every OS it also reads
software installed outside the package manager from its own metadata — Go
and Rust binaries, Java archives, Python, npm and Ruby packages, .NET
assemblies on Windows — and surfaces non-packaged binaries, software compiled
straight onto the image that no package manager knows about. The SBOM's root
component is the OS itself, named and versioned from `etc/os-release` on Linux;
a root without `etc/os-release` (or without an `ID` in it) falls back to the
directory's name — no distro version is detected there, so the emitted root
version is backfilled with the kunnus build version and marked
`kunnus:version-backfilled=true` (an explicit `--component-version` is used
as-is, without the marker); the SBOM does not identify the distro.

#### Mounting a firmware image

`kunnus sbom os` scans a directory tree, so a firmware image file first needs
to be mounted (or extracted). All of the following are read-only — kunnus
never writes to the scan root, and `-o ro` makes sure nothing else does
either.

**Raw or single-partition image** (`.img`, `.ext4`, `.bin` that is a plain
filesystem):

```shell
sudo mkdir -p /mnt/firmware
sudo mount -o ro,loop firmware.img /mnt/firmware
kunnus sbom os /mnt/firmware --target-os linux --output firmware.cdx.json
sudo umount /mnt/firmware
```

**Disk image with a partition table** (a full eMMC/SD dump): let the loop
device expose the partitions, then mount the rootfs partition — usually the
largest one:

```shell
sudo losetup -f --show -P firmware.img     # prints e.g. /dev/loop0
lsblk /dev/loop0                           # find the rootfs partition
sudo mount -o ro /dev/loop0p2 /mnt/firmware
kunnus sbom os /mnt/firmware --target-os linux --output firmware.cdx.json
sudo umount /mnt/firmware && sudo losetup -d /dev/loop0
```

**SquashFS** (very common in embedded firmware — OpenWrt, appliance images):

```shell
sudo mount -o ro,loop rootfs.squashfs /mnt/firmware
# or, without root privileges:
unsquashfs -d rootfs rootfs.squashfs && kunnus sbom os ./rootfs --target-os linux
```

**Vendor update packages** (`.swu`, `.raucb`, zip/tar containers) usually
wrap one of the above — unpack the container first (`cpio`, `tar`, `unzip`),
then mount the filesystem image found inside. When the format is unknown,
[binwalk](https://github.com/ReFirmLabs/binwalk) (`binwalk -e firmware.bin`)
finds and extracts embedded filesystems; scan the extracted directory.

**On macOS or Windows** there is no loop mount for Linux filesystems — extract
instead of mounting: `7z x firmware.img`, `unsquashfs`, or binwalk all work,
and `--target-os linux` tells kunnus what it's looking at regardless of the
host. Alternatively mount inside a Linux container and run the Docker image
against it.

Two things to double-check on embedded targets:

- Scan the **rootfs**, not the boot partition — the package database
  (`var/lib/dpkg`, `lib/apk/db`, …) is what drives OS-package detection.
- If the device splits the OS across partitions (A/B update schemes, separate
  `/usr`), mount the full set the way the device would, or scan each mount
  and merge downstream.

### Scan a container image

```shell
kunnus sbom container alpine:3.20 --output alpine.cdx.json     # registry pull
kunnus sbom container ./image.tar --output image.cdx.json      # docker save / OCI tarball
kunnus sbom container myapp:dev --source docker                # local docker daemon
```

Each component in the result carries per-layer attribution: which image layer
introduced it.

Registries are contacted over https only — also on `localhost` and private
network addresses. Pass `--insecure-registry` for a registry that speaks
plain http, and `--require-digest` in pipelines that must scan exactly the
image they name (`app@sha256:…`) rather than whatever a tag points at today.
The digest guarantee covers remote registry references only — docker-daemon
and tarball sources are local and are not checked by the flag.

## Reading the output

The SBOM is a [CycloneDX 1.6](https://cyclonedx.org/) JSON document,
conformant with BSI TR-03183-2. Each component carries a purl, cpes where
derivable, licences where the package data provides them
([licenses.md](licenses.md)), content hashes where the lockfile provides them,
and `bsi:*`/`kunnus:*` properties documented in
[sbom-properties.md](sbom-properties.md). The document also records its
generation context (`metadata.lifecycles`, a CISA minimum element): `pre-build`
for repo scans (source analysis) and `post-build` for os and container scans
(built-artifact analysis).

Four behaviours worth knowing:

- **Name your organization as the SBOM author.** CISA's minimum elements
  define the SBOM author as the entity *operating* the scanner. Pass
  `--author "ACME GmbH <psirt@acme.example>"` (or set `KUNNUS_AUTHOR`);
  without it the document carries the Kunnus identity as a placeholder and
  the CLI warns.
- **Serial numbers form a series only when you supply an identity.** Without
  flags, every run gets a fresh random `serialNumber` — honest, but no lineage.
  Pass `--component-id` (and ideally `--component-version`) to make rescans of
  the same component share one serial number, ordered by the document version,
  so consumers can tell "new revision of this SBOM" from "different SBOM".
  Container scans of a registry reference get this automatically. See
  [serial-numbers.md](serial-numbers.md).
- **Offline by default.** Scans make no network requests. `--online-licenses`
  opts into deps.dev licence lookups; remote container references pull from
  the registry. Nothing else touches the network.
- **Exit codes distinguish clean from degraded scans.** Exit 0 means every
  plugin ran clean. If the scan finishes but some plugins failed, the SBOM is
  still written and kunnus exits non-zero with a summary — CI can tell
  "complete SBOM" from "SBOM with gaps". Add `--verbosity info` (or the
  `KUNNUS_VERBOSITY` env var) for per-plugin detail.

## Upload to the kunnus platform

Continuous CRA compliance — vulnerability monitoring, notifications,
documentation — happens on the [kunnus platform](https://kunnus.tech):

```shell
export KUNNUS_API_KEY=...        # from your platform settings; keep it out of argv
kunnus upload sbom.cdx.json --component-id 3f2b8c1e-5d4a-4f6b-9c0e-1a2b3c4d5e6f
```

- **The API key goes in the environment only.** `--api-key` exists, but a key
  on the command line shows up in process listings and shell history.
- **`--component-id` is the platform component's UUID** (or use
  `--product-id` with a product's UUID — one or the other). Without either,
  the SBOM is stored unattached.
- **The version is read from the SBOM** (`metadata.component.version`, which
  `kunnus sbom --component-version` sets). Pass `--component-version` to
  override it, or when the SBOM has none.

All flags are also readable from env vars (`KUNNUS_API_KEY`,
`KUNNUS_COMPONENT_ID`, `KUNNUS_PRODUCT_ID`, `KUNNUS_COMPONENT_VERSION`,
`KUNNUS_UPLOAD_SOURCE`, `KUNNUS_UPLOAD_URL`), which is the natural fit for CI.
See [cli.md](cli.md#kunnus-upload-sbom-file) for the full reference.

## Automate it in CI

```yaml
- name: Generate SBOM
  env:
    # The platform component UUID used for upload also keys the SBOM's
    # serialNumber, so successive pipeline runs form one document series (see
    # serial-numbers.md). Without it every run gets a random serial.
    KUNNUS_COMPONENT_ID: ${{ vars.KUNNUS_COMPONENT_ID }}
    # Lands in metadata.component.version, which `kunnus upload` sends as the
    # SBOM's version — no need to repeat it on the upload step.
    KUNNUS_COMPONENT_VERSION: ${{ github.ref_name }}
    # Records your organization as the SBOM author (CISA minimum element).
    KUNNUS_AUTHOR: ${{ vars.KUNNUS_AUTHOR }}
  run: |
    docker run --rm --user "$(id -u):$(id -g)" -v "$GITHUB_WORKSPACE":/src \
      -e KUNNUS_COMPONENT_ID -e KUNNUS_COMPONENT_VERSION -e KUNNUS_AUTHOR \
      ghcr.io/think-ahead-technologies/kunnus-scanner:latest \
      sbom repo /src --output /src/sbom.cdx.json

- name: Upload to kunnus platform
  env:
    KUNNUS_API_KEY: ${{ secrets.KUNNUS_API_KEY }}
    KUNNUS_COMPONENT_ID: ${{ vars.KUNNUS_COMPONENT_ID }}
  run: |
    docker run --rm --user "$(id -u):$(id -g)" -v "$GITHUB_WORKSPACE":/src \
      -e KUNNUS_API_KEY -e KUNNUS_COMPONENT_ID \
      -e GITHUB_ACTIONS \
      ghcr.io/think-ahead-technologies/kunnus-scanner:latest \
      upload /src/sbom.cdx.json
```

Every release now ships with a current SBOM, and the platform flags new CVEs
in your dependencies as they appear.

**When the scan exits 1.** Exit 1 means either an error (no SBOM written) or a
degraded scan: the SBOM was written, but some plugins failed, so it may be
missing components. As written above, the generate step then fails the job and
the upload is skipped, which is the recommended default: the gap is visible
and someone looks at the plugin failures in the log before an incomplete SBOM
replaces the last complete one on the platform. If you would rather keep
publishing and be alerted instead, add `if: ${{ !cancelled() }}` to the upload
step: a degraded SBOM is then uploaded while the job still shows as failed,
and after a real error the upload fails on the missing file.
