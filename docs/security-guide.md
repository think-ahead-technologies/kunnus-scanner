# Security guide

This guide explains how to install, configure, operate, update and remove
Kunnus Scanner (`kunnus`) securely. It is part of the user information and
security instructions that the manufacturer provides under the EU Cyber
Resilience Act (Regulation (EU) 2024/2847, Art. 13(18) and Annex II, point 8).
The overview of all Annex II information is in
[user-information.md](user-information.md). The structured
[CRA User Manual](cra-user-manual.md) lists the product's security properties
(SP01 to SP10) and the conditions of use (CU01 to CU16) that this guide refers
to.

- **Applies to:** Kunnus Scanner 1.2.x. The statements below were checked
  against release v1.2.1.
- **Manufacturer:** Think Ahead Technologies GmbH, Sophienstraße 32,
  70178 Stuttgart, Germany. Contact: kunnus@think-ahead.tech. Security
  contact: see [SECURITY.md](../SECURITY.md).

Contents:

1. [Security model in brief](#1-security-model-in-brief)
2. [Secure installation and verification](#2-secure-installation-and-verification)
3. [Secure configuration and operation](#3-secure-configuration-and-operation)
4. [How options affect security and data](#4-how-options-affect-security-and-data)
5. [Data flows and privacy](#5-data-flows-and-privacy)
6. [Installing security updates](#6-installing-security-updates)
7. [Secure decommissioning and data removal](#7-secure-decommissioning-and-data-removal)
8. [Information for integrators](#8-information-for-integrators)
9. [Known limitations](#9-known-limitations)

---

## 1. Security model in brief

| Property | Behaviour of `kunnus` |
|---|---|
| Network | **Offline by default.** A scan makes no network requests unless you opt in. Only three features use the network: `--online-licenses` (deps.dev), `kunnus sbom container` with a registry reference (image pull), and `kunnus upload` (Kunnus platform). There is no telemetry, no update check and no licence check. |
| Listening services | None. `kunnus` opens no ports and runs no daemon. |
| Privileges | Runs with the privileges of the user who starts it. It needs no administrator or root rights, except for the cases in [section 3.1](#31-least-privilege). |
| State | Stateless. No configuration files, no caches and no credentials are stored on disk. All settings come from command-line flags and environment variables. |
| Scan target | Opened read-only. `kunnus` writes nothing into the scan target, unless you point `--output` there. |
| Output | The SBOM goes to stdout, or to the file given with `--output`. The file is written atomically (temporary file, `fsync`, rename) and, on Linux and macOS, created with mode `0600` (owner read/write only). Logs go to stderr. |
| Secrets | The only secret is the Kunnus platform API key used by `kunnus upload`. It is read from a flag or the `KUNNUS_API_KEY` environment variable, sent only in the `Authorization` header of the upload request, and never written to disk or to the log. |
| Code | Go, a memory-safe language. Release binaries are statically linked with `CGO_ENABLED=0` (no C code), built with `-trimpath`, and stripped. |
| Untrusted input | Everything that is scanned (lockfiles, manifests, package databases, binaries, container images) is treated as untrusted input. |

`kunnus` is an inventory tool. It is not a security boundary, a sandbox or a
vulnerability scanner. It does not decide whether a scanned product is secure.

## 2. Secure installation and verification

### 2.1 Download only from official sources

| Channel | Source |
|---|---|
| Release archives (`.tar.gz`, `.zip`) and Linux packages (`.deb`, `.rpm`) | <https://github.com/think-ahead-technologies/kunnus-scanner/releases> |
| Homebrew cask (macOS) | `brew install think-ahead-technologies/tap/kunnus` (tap repository `think-ahead-technologies/homebrew-tap`) |
| Scoop (Windows) | bucket `https://github.com/think-ahead-technologies/scoop-bucket`, package `kunnus` |
| Container image (linux/amd64, linux/arm64) | `ghcr.io/think-ahead-technologies/kunnus-scanner` |

Homebrew and Scoop check the SHA-256 checksum of the downloaded archive
against the value in the cask or manifest. For manual downloads, verify the
artifact yourself before you run it.

### 2.2 Verify release archives and packages

Each release contains a checksum file, `kunnus-scanner_SHA256SUMS`. Download
it into the same directory as the artifact and run:

```sh
# Linux
sha256sum --ignore-missing -c kunnus-scanner_SHA256SUMS
# macOS
shasum -a 256 --ignore-missing -c kunnus-scanner_SHA256SUMS
# Windows (PowerShell): compare with the line for your file in kunnus-scanner_SHA256SUMS
Get-FileHash .\kunnus_windows_amd64.zip -Algorithm SHA256
```

A checksum only shows that the download is intact. To check that an artifact
was built by this repository's release workflow, verify its build provenance
(SLSA Build Level 2, GitHub artifact attestation) with the
[GitHub CLI](https://cli.github.com/):

```sh
gh attestation verify kunnus_linux_amd64.tar.gz \
  -R think-ahead-technologies/kunnus-scanner
```

Provenance covers the archives, the `.deb`/`.rpm` packages, the checksum file
and the SBOM. [SECURITY.md](../SECURITY.md#verifying-release-artifacts) has the
full set of commands, including the cosign signature of the SBOM.

Release binaries are not code-signed by Apple (no notarisation) or with
Authenticode on Windows. macOS Gatekeeper or Windows SmartScreen can
therefore warn on first start. Verify the artifact as above before you allow
it to run. Do not turn off these protections system-wide.

The `.deb` and `.rpm` packages are not GPG-signed and there is no APT or YUM
repository. Verify them with the checksum and `gh attestation verify` before
you install them.

### 2.3 Verify container images

Use release tags (for example `:v1.2.1`) or, better, the image digest. Do not
use `:latest` in production: it is updated by every release tag, including
release candidates. `:stable` follows only final releases. `:nightly` is a
development build: it is not signed and is not covered by the security
support described in [SECURITY.md](../SECURITY.md).

```sh
# Resolve the tag to a digest
docker buildx imagetools inspect ghcr.io/think-ahead-technologies/kunnus-scanner:v1.2.1

# Verify signature and provenance of that digest
cosign verify ghcr.io/think-ahead-technologies/kunnus-scanner@sha256:<digest> \
  --certificate-identity-regexp '^https://github.com/think-ahead-technologies/kunnus-scanner/.github/workflows/goreleaser.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
gh attestation verify oci://ghcr.io/think-ahead-technologies/kunnus-scanner@sha256:<digest> \
  -R think-ahead-technologies/kunnus-scanner

# Run by digest
docker run --rm ghcr.io/think-ahead-technologies/kunnus-scanner@sha256:<digest> --version
```

### 2.4 Check what is installed

```sh
kunnus --version
# kunnus 1.2.1 (commit 7883d17747bd446796849ac30ceaf10533480cea, built 2026-08-21T08:10:16Z)
```

Compare the version with the latest release. Only the latest release receives
security fixes (see [section 6](#6-installing-security-updates)).

## 3. Secure configuration and operation

### 3.1 Least privilege

- **Run `kunnus` as an ordinary user.** Scanning a source tree, an extracted
  root filesystem, a firmware image mounted read-only, or an image tarball
  needs no elevated rights.
- `kunnus` reads files with the rights of the user who runs it. Files that
  user cannot read are not inventoried. A scan as root or administrator
  produces a more complete SBOM of a live system, but every parser then runs
  with full rights on untrusted input. Use elevated rights only for live-system
  scans that need them, and only on systems you control.
- **Windows live-system scans.** Scanning a running Windows system (registry,
  DISM) is supported from version 1.2.2; with 1.2.1, scan Windows systems via
  an exported or mounted file system, or verify the result. A live-system scan
  reads the registry of the *running* system, not of the directory given as
  `path`, and runs `dism /online /get-packages /format:list` (the program is
  found via `PATH`), which needs an elevated prompt. Results from these
  extractors always describe the host on which `kunnus` runs. `dism` is the
  only external program that `kunnus` can start, and only on Windows.
- **Docker daemon access (`--source docker`).** Loading an image from the local
  Docker daemon needs access to the Docker socket. Access to the Docker socket
  is equivalent to root access on the host. Prefer `docker save -o image.tar
  <image>` followed by `kunnus sbom container image.tar` (`--source tarball`),
  or a registry pull, so that `kunnus` itself never gets socket access.

### 3.2 Treat scan inputs as untrusted

- Scan third-party or unknown inputs (supplier firmware, images from public
  registries) on a dedicated or disposable system, for example a CI runner or
  a container with only the scan target mounted read-only.
- Mount firmware images and root filesystems read-only (`mount -o ro,...`); see
  [getting-started.md](getting-started.md#mounting-a-firmware-image).
- **Symbolic links and special files (CU03).** In `repo` and `os` mode
  `kunnus` follows symbolic links inside the scan root and opens special
  files. An absolute link, or one that uses `..`, can point outside the scan
  root, so files of the scanning host can be read and can appear in the SBOM
  (for example, an absolute `etc/os-release` link in a mounted firmware image
  resolves to the host's file, which gives the wrong OS identity). A link to a
  device such as `/dev/zero` can exhaust memory, and a FIFO can make the scan
  wait forever. Scan an extracted copy without links that leave the tree and
  without special files, or run the container image with only the target
  mounted. In `container` mode, links are resolved inside the image, limited
  to a depth of 6.
- `kunnus` has no overall time or memory limit. Very large or crafted inputs
  can cause long run times or high memory use. A single file inside a container
  image is limited to 1 GiB. In automation, set an outer limit, for example
  `timeout 30m kunnus ...` or container memory and CPU limits
  (`docker run --memory 4g --cpus 2 ...`).
- A malformed or crafted input can make an extractor fail or abort the whole
  scan. Any exit code other than `0` means that the SBOM is missing
  information or was not produced (see [section 8](#8-information-for-integrators)).
  Do not treat such an SBOM as complete.

### 3.3 Complete OS scans (CU04)

From version 1.2.2, `kunnus sbom os` includes installed language packages.
In version 1.2.1, `kunnus sbom os` inventories OS package databases, installed
applications known to the OS extractors and a fixed catalogue of
non-packaged binaries. It does **not** read the build information of Go,
Rust and .NET binaries, Java archives, Python wheels/eggs or installed npm
packages on the scanned system, and it does not report this as a failure.
To include them, add the corresponding extractors:

```sh
kunnus sbom os /mnt/firmware --target-os linux \
  --enable go/binary --enable rust/cargoauditable --enable dotnet/pe \
  --enable java/archive --enable python/wheelegg --enable javascript/packagejson \
  --output firmware.cdx.json
```

`kunnus sbom container` already includes these extractors.

### 3.4 Offline operation

All scan modes work without a network connection, including on air-gapped
systems. Copy the verified binary to the target (for example on removable
media), run the scan and copy the SBOM back. Do not use `--online-licenses`,
registry references or `kunnus upload` on systems that must stay offline. To
scan an image offline, provide it as a tarball (`docker save` / OCI archive).

### 3.5 Secrets: pass the API key only through the environment

`kunnus upload` needs a Kunnus platform API key. Set it as the environment
variable `KUNNUS_API_KEY`, sourced from your secret store or CI secret. Do not
pass it as `--api-key <value>` on the command line: command-line arguments are
visible to other users in the process list and are stored in shell history and
CI logs.

```sh
# good: the key never appears on the command line
export KUNNUS_API_KEY="$(your-secret-manager read kunnus-api-key)"
kunnus upload sbom.cdx.json
```

Use a dedicated API key per pipeline or system, give it only the rights it
needs on the platform, and revoke it when it is no longer used
([section 7.4](#74-revoke-credentials)). The command reference for upload is
in [cli.md](cli.md#kunnus-upload-sbom-file).

### 3.6 Proxies and TLS trust

`kunnus` has no proxy or certificate flags. All network features use TLS with
the operating system's trust store and honour the standard environment
variables:

| Variable | Effect |
|---|---|
| `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | Proxy for the upload, registry pulls and deps.dev |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | Additional or alternative CA certificates (Linux and other Unix systems; macOS and Windows use the system trust store) |
| `DOCKER_HOST`, `DOCKER_TLS_VERIFY`, `DOCKER_CERT_PATH`, `DOCKER_API_VERSION` | Docker daemon connection for `--source docker` |
| `TMPDIR` (Unix), `TMP`/`TEMP` (Windows) | Directory for temporary files ([section 7.3](#73-temporary-files)) |

If your network uses a TLS-intercepting proxy, add its CA to the system trust
store (or set `SSL_CERT_FILE` on Linux). Do not work around certificate errors
by switching to `http://`.

The network clients in v1.2.1 set no fixed timeout; a request is stopped when
the process is interrupted (Ctrl+C / `SIGTERM`). Use an outer `timeout` in
automation. Version 1.2.2 adds network timeouts and a `--timeout` option.

### 3.7 Running the container image securely

The image `ghcr.io/think-ahead-technologies/kunnus-scanner` contains the
`kunnus` binary as its entry point. In version 1.2.1 the image is based on
`golang:1.26.1-alpine3.23`. It therefore also contains a Go toolchain, `git` and
`ca-certificates`, and it runs as `root` by default. `kunnus` uses neither Go
nor `git` at run time. From version 1.2.2 the image is hardened and runs as a
non-root user. Harden the container when you run it:

```sh
docker run --rm \
  --user "$(id -u):$(id -g)" \
  --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges \
  --network none \
  -v "$PWD":/src:ro \
  -v "$PWD/out":/out \
  ghcr.io/think-ahead-technologies/kunnus-scanner@sha256:<digest> \
  sbom repo /src --output /out/sbom.cdx.json
```

- `--user` runs `kunnus` without root rights, and output files belong to you,
  not to root.
- Mount the scan target read-only (`:ro`) and write the output to a separate
  directory.
- `--network none` enforces offline operation. Leave it out only for
  `--online-licenses`, registry pulls or `upload`.
- Do **not** mount `/var/run/docker.sock` unless you need `--source docker`
  (see [section 3.1](#31-least-privilege)).
- Pin the image by digest and verify it ([section 2.3](#23-verify-container-images)).

### 3.8 CI/CD usage

- Pin the image by digest, or install a verified binary. Do not use `:latest`
  or `:nightly`.
- Keep `KUNNUS_API_KEY` in the CI secret store and pass it only as an
  environment variable (`-e KUNNUS_API_KEY` without a value passes it from the
  runner environment into the container).
- Run the scan job without the API key. Give the key only to the upload step.
- Do not use `--verbosity debug` or `info` in jobs whose logs are public. Logs
  can contain file paths of the scanned tree and, for failed uploads, the
  server response.
- Evaluate the exit code. Anything other than `0` means the SBOM is incomplete
  or was not produced ([section 8](#8-information-for-integrators)).
- Treat the SBOM as a build artifact with restricted access
  ([section 5](#5-data-flows-and-privacy)).

## 4. How options affect security and data

| Option | Effect on security and data |
|---|---|
| *(defaults)* | Offline. Reads the scan target, writes the SBOM to stdout or `--output`, logs at level `warn` to stderr. |
| `--online-licenses` | Opens a TLS (gRPC) connection to `api.deps.dev:443` (Google's Open Source Insights service). For each component, **package name, version and ecosystem** are sent to look up licences. This tells a third party which open-source packages, and which versions, your product contains. It also allows scan plugins that need network access, so any plugin added with `--enable` that needs network access can then also run. Do not use it for confidential inventories or on systems that must stay offline. |
| `--enable <plugin>` / `--disable <plugin>` | Add or remove a plugin of the underlying [osv-scalibr](https://github.com/google/osv-scalibr) library by name. `--enable` can switch on plugins that are not part of the tested default selection. Their output and behaviour are not covered by the kunnus test suite. Without `--online-licenses`, plugins that need network access are refused. `--disable` can remove extractors and so produce an incomplete SBOM. |
| `kunnus sbom container <ref>` (registry reference, `--source remote` or `auto`) | Pulls the image from the registry named in the reference. Pulls are **anonymous**: `kunnus` reads no registry credentials and supports only public images. Layers are checked against their digests. In version 1.2.1, registries addressed as `localhost`, a loopback address or a private IP address (10.x, 172.16-31.x, 192.168.x) are contacted over **plain HTTP**; version 1.2.2 always uses HTTPS. Use a digest reference (`name@sha256:...`) so the content cannot change between scans (CU10). The registry operator sees your IP address and which image you pulled. |
| `--source docker` | Connects to the local Docker daemon (root-equivalent access, [section 3.1](#31-least-privilege)) and exports the image to a temporary tarball, which is deleted after loading. |
| `--source tarball` | Reads a local `docker save` or OCI archive. No network, no daemon. Preferred for untrusted images. |
| `--output <file>` | Writes the SBOM to a file with mode `0600` (Linux, macOS). An existing file at that path is replaced. On Windows, the file inherits the permissions of the target directory. |
| `--author`, `--component-id`, `--component-version`, `--serial-number` | Written into the SBOM. They do not change what is scanned or sent anywhere. `--author` can contain an e-mail address, which then appears in the SBOM. |
| `--verbosity debug\|info` (`KUNNUS_VERBOSITY`) | More detailed logs on stderr, including file paths of the scanned target. At `info`, a failed upload also logs the server response body. The API key is never logged. |
| `kunnus upload` | Sends the given file over HTTPS to the Kunnus platform, with the API key as a Bearer token. Details on the request are in [section 5](#5-data-flows-and-privacy); the command reference is in [cli.md](cli.md#kunnus-upload-sbom-file). In version 1.2.1 the upload command is not compatible with the Kunnus platform API (HTTP 400); this is fixed in version 1.2.2. |
| `--url` / `KUNNUS_UPLOAD_URL` | Changes the upload endpoint. The default is `https://app.kunnus.tech/api/sboms/upload`. The API key and the SBOM are sent to **whatever endpoint is set**. Version 1.2.1 also accepts `http://` URLs, which would send the key and the SBOM unencrypted. Version 1.2.2 refuses plain-HTTP upload URLs. Use only `https://` URLs of the Kunnus platform, and protect `KUNNUS_UPLOAD_URL` in CI as carefully as the API key. |

## 5. Data flows and privacy

`kunnus` itself does not collect personal data and has no telemetry. Data
leaves the machine only in the opt-in cases below:

| Trigger | Destination | Data sent |
|---|---|---|
| `--online-licenses` | `api.deps.dev:443` (Google LLC) | Package name, version and ecosystem of each component; the user agent `kunnus/<version>`; your IP address |
| `kunnus sbom container <registry reference>` | The registry in the reference (for example Docker Hub, GHCR) | Image name and tag or digest (anonymous request); your IP address |
| `kunnus upload` | `app.kunnus.tech` (Think Ahead Technologies GmbH), or the URL in `--url` | The SBOM file and its size, the optional component id, the API key (as an HTTP header); your IP address |
| `--source docker` | Local Docker daemon (no network unless `DOCKER_HOST` points to a remote host) | Image name |

**What the SBOM can contain.** An SBOM describes the scanned target. Besides
package names, versions, licences and hashes, it can contain file system paths
of the scanned files (which can include user names, for example
`/home/<user>/...` or `C:\Users\<user>\...`), host and project names,
repository and image names, the `--author` value and the name of the scanned
component. For `kunnus sbom container` with a tarball, the root component is
named after the tarball path exactly as typed (for example
`/home/<user>/image.tar`). Treat SBOMs as confidential until you have reviewed them. Share them
only with the people and systems that need them.

Processing of data uploaded to the Kunnus platform is governed by the platform
terms and privacy policy, not by this guide. Data sent to deps.dev and to
container registries is processed by those third parties under their own
terms.

## 6. Installing security updates

**Support period.** Think Ahead Technologies provides security updates for
Kunnus Scanner free of charge until **7 August 2031** (support period of five
years from first placing on the market with v1.1.0 on 7 August 2026). Details
are in [SECURITY.md](../SECURITY.md#supported-versions).

The end of support is announced at least 12 months in advance.

**How fixes are delivered.** Security fixes are shipped in the latest release
of the supported line. Older releases are not patched. `kunnus` has no state
to migrate: updating means replacing the binary or the image. Each release,
including every security update, remains available for download from GitHub
Releases and the container registry for at least 10 years after its
publication or for the remainder of the support period, whichever is longer.

**No automatic updates.** `kunnus` is an offline command-line tool. It never
contacts the manufacturer, does not check for updates and does not update
itself. There is therefore no automatic update to turn on or off. You must
install updates yourself, or through your package manager or CI configuration.

**How to learn about updates:**

- GitHub releases: <https://github.com/think-ahead-technologies/kunnus-scanner/releases>.
  Watch the repository (**Watch → Custom → Releases**) or subscribe to the
  feed <https://github.com/think-ahead-technologies/kunnus-scanner/releases.atom>.
- Security advisories: they name the product "Kunnus Scanner" and the
  affected and fixed versions, are published as GitHub Security Advisories
  (<https://github.com/think-ahead-technologies/kunnus-scanner/security/advisories>)
  and in the CSAF 2.0 feed
  <https://app.kunnus.tech/csaf/think-ahead-tech/white/feed.json>, and are
  listed on <https://kunnus.tech/security>.
- Dependabot or Renovate in your repositories can propose updates of the
  pinned container image digest.

**Update per installation channel:**

| Channel | Update |
|---|---|
| Homebrew (macOS) | `brew update && brew upgrade --cask kunnus` |
| Scoop (Windows) | `scoop update` then `scoop update kunnus` |
| `.deb` (Debian, Ubuntu) | Download and verify the new package ([section 2.2](#22-verify-release-archives-and-packages)), then `sudo apt install ./kunnus_<version>_linux_<arch>.deb` (or `sudo dpkg -i ...`) |
| `.rpm` (RHEL, Fedora, SUSE) | Download and verify the new package, then `sudo rpm -U kunnus_<version>_linux_<arch>.rpm` (or `sudo dnf install ./...`) |
| Archive (`.tar.gz`, `.zip`) | Download and verify the new archive, then replace the old `kunnus` binary (and the completion scripts, if you copied them) |
| Container image | Resolve the new release tag to its digest, verify it ([section 2.3](#23-verify-container-images)), and update the digest in your scripts or pipelines. Remove old images with `docker image rm` |

After updating, check with `kunnus --version`. If you wrote completion
scripts to a file (see [cli.md](cli.md#shell-completion)), generate them
again.

## 7. Secure decommissioning and data removal

`kunnus` keeps no configuration, cache or credential store. To take it out of
use completely:

### 7.1 Uninstall the program

| Channel | Remove |
|---|---|
| Homebrew | `brew uninstall --cask kunnus`, optionally `brew untap think-ahead-technologies/tap` |
| Scoop | `scoop uninstall kunnus`, optionally `scoop bucket rm think-ahead` |
| `.deb` | `sudo apt remove kunnus` (or `sudo dpkg -r kunnus`). The package installs `/usr/bin/kunnus` and the bash, zsh and fish completions under `/usr/share`; all are removed. |
| `.rpm` | `sudo rpm -e kunnus` (or `sudo dnf remove kunnus`) |
| Archive | Delete the `kunnus` binary (`kunnus.exe` on Windows) and any completion files you copied |
| Container image | `docker image rm ghcr.io/think-ahead-technologies/kunnus-scanner:<tag>` (or `@sha256:<digest>`), and remove references from your scripts and pipelines |

### 7.2 Shell completion

Remove any lines you added to shell profiles (`~/.zshrc`, `~/.bashrc`, the
PowerShell `$PROFILE`) and files you created, for example
`~/.kunnus-completion.zsh`, `~/.config/fish/completions/kunnus.fish` or a saved
`kunnus.ps1`. Homebrew and the Linux packages remove their own completion
files.

### 7.3 Temporary files

`kunnus` creates temporary files in the system temporary directory (`$TMPDIR`,
default `/tmp` on Linux; per-user directory on macOS; `%TEMP%` on Windows):

| File | Created by | Removed |
|---|---|---|
| `image-blob-*` | Every `kunnus sbom container` scan; holds the unpacked file content of the image | **Not reliably removed by version 1.2.1**: it is deleted only if the Go garbage collector happens to release it before the program ends, and never after a crash or kill. From version 1.2.2 it is removed at the end of every container scan. Delete these files after container scans (CU08). They can be as large as the image and contain its files. Running the container image with `--rm` or `--tmpfs /tmp` discards them with the container. |
| `<image>_<tag>.tar*` | `--source docker` (exported image) | Removed after loading; can remain if the process is killed |
| `kunnus-rpmdb-*` | `os` scans of RPM-based systems (copy of the RPM database) | Removed at the end of the scan; can remain if the process is killed |
| `.<output-name>.*.tmp` next to the `--output` file | Every scan with `--output` | Renamed to the output file on success, or removed on error; can remain if the process is killed |

Example cleanup on Linux or macOS (only when no scan is running):

```sh
find "${TMPDIR:-/tmp}" -maxdepth 1 -user "$(id -u)" \
  \( -name 'image-blob-*' -o -name 'kunnus-rpmdb-*' \) -delete
```

### 7.4 Revoke credentials

- Revoke or delete the Kunnus platform API key that was used with
  `kunnus upload` in the Kunnus platform.
- Remove `KUNNUS_API_KEY` (and `KUNNUS_UPLOAD_URL`, if set) from CI secret
  stores, environment files and shell profiles.

### 7.5 SBOMs and other outputs

- Delete or archive generated SBOM files according to your retention rules.
  They can contain confidential information ([section 5](#5-data-flows-and-privacy)).
- SBOMs uploaded to the Kunnus platform stay there until you delete them on the
  platform or close your account there.
- Logs captured by your CI system or terminal can contain file paths. Remove
  them according to your log retention policy.

## 8. Information for integrators

- **Interfaces.** Command line and environment variables only; see
  [cli.md](cli.md). No configuration file, no API server, no plugins loaded at
  run time.
- **Streams.** stdout carries only the payload (the SBOM, or the server response
  for `upload`). stderr carries logs (text format, levels
  `debug|info|warn|error`, default `warn`).
- **Exit codes.** `0`: clean scan. `1`: error, or a degraded scan in which the
  SBOM was written but one or more plugins failed. `2`: the program crashed
  (Go runtime panic); no SBOM was written. CI should treat any non-zero exit
  code as "SBOM incomplete or missing".
- **Output format.** CycloneDX 1.6 JSON. Properties are documented in
  [sbom-properties.md](sbom-properties.md), licence coverage in
  [licenses.md](licenses.md), serial numbers and document series in
  [serial-numbers.md](serial-numbers.md).
- **Signals.** `SIGINT` and `SIGTERM` cancel a running scan. A cancelled scan
  ends with a non-zero exit code; do not use an SBOM from a cancelled run.
- **Platforms.** Linux, macOS and Windows on amd64 and arm64; container image
  for linux/amd64 and linux/arm64.
- **Responsibility for the result.** The SBOM is generated automatically from
  what the extractors can detect. Software that is not recorded in a supported
  format (see the [README](../README.md#supported-ecosystems)) is not detected.
  If you use the SBOM for your own CRA documentation, you remain responsible
  for checking that it is complete and correct for your product. Set
  `--author` to your organisation.
- **Third-party components.** `kunnus` contains open-source components (see
  [NOTICE](../NOTICE) and the release SBOM, [user-information.md](user-information.md#9-sbom)).
  From version 1.2.2, `NOTICE` and `THIRD_PARTY_LICENSES` are shipped in the
  release archives, the Linux packages (`/usr/share/doc/kunnus/`) and the
  container image.
- **Risk assessment.** The cybersecurity risk assessment (threat model) is
  available to integrators and market surveillance authorities on request via
  security@think-ahead.tech (integrators under NDA).

## 9. Known limitations

These apply to version 1.2.1. Where a limitation is fixed in a later
version, the version is given.

- `kunnus sbom os` omits language-ecosystem components unless the extractors
  are enabled ([section 3.3](#33-complete-os-scans-cu04)). Fixed in version
  1.2.2.
- Crafted input files (for example YAML lockfiles or manifests) can crash a
  scan (exit code 2, no SBOM). Scan untrusted inputs in isolation (CU02).
  Version 1.2.2 adds panic isolation per extractor and input size limits.
- Scanning a running Windows system (registry, DISM) is supported from version
  1.2.2 ([section 3.1](#31-least-privilege)).
- Symbolic links and special files in `repo` and `os` scan roots are followed
  and opened ([section 3.2](#32-treat-scan-inputs-as-untrusted)).
- `kunnus sbom container` does not reliably remove the `image-blob-*` file in
  the temporary directory ([section 7.3](#73-temporary-files)). Fixed in
  version 1.2.2.
- In version 1.2.1 the upload command is not compatible with the Kunnus
  platform API (HTTP 400); this is fixed in version 1.2.2. Version 1.2.1 also
  accepts `http://` upload URLs; version 1.2.2 refuses them
  ([section 4](#4-how-options-affect-security-and-data)).
- Registries on `localhost` or private IP addresses are contacted over plain
  HTTP ([section 4](#4-how-options-affect-security-and-data)). Version 1.2.2
  always uses HTTPS.
- No built-in network timeouts and no overall time or memory limit
  ([sections 3.2](#32-treat-scan-inputs-as-untrusted) and [3.6](#36-proxies-and-tls-trust)).
  Version 1.2.2 adds network timeouts, a `--timeout` option and input limits.
- Registry pulls are anonymous; private registries are not supported. Scan
  private images from a tarball.
- No signature verification of scanned images. Verify images yourself (for
  example with cosign) before you scan them, if their origin matters for your
  SBOM.
- The container image runs as root and contains a Go toolchain and `git` that
  `kunnus` does not need ([section 3.7](#37-running-the-container-image-securely)).
  Version 1.2.2 ships a hardened image that runs as a non-root user.
- The release SBOM also lists components of test fixtures
  ([user-information.md](user-information.md#9-sbom)). From version 1.2.2 it is
  generated from the shipped binaries without test fixtures.
- macOS and Windows binaries are not notarised or Authenticode-signed; `.deb`
  and `.rpm` packages are not GPG-signed ([section 2.2](#22-verify-release-archives-and-packages)).
