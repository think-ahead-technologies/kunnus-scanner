# CRA User Manual: Kunnus Scanner

Information and instructions to the user — kunnus command-line SBOM generator and OCI image, version 1.2.x.

Version V1.00 · 2026-12-08 · Think Ahead Technologies GmbH

> Based on the CRA User Manual template published by Kunnus (Think Ahead Technologies GmbH) under the Apache License, Version 2.0, which is based on the Cyber Manual materials published by Cyber Manual Movement. The same content is maintained as a Word document and PDF; this Markdown version is kept in sync with it.

## 1 Introduction

This document provides information & instructions to the user as required by the EU Cyber Resilience Act (CRA, EU regulation (2024/2847)). Its contents are in line with the CRA Annex II requirements.

The intention of this document is to provide the user with all necessary information pertaining to the cybersecurity of the product. Reading and understanding this document is required to ensure the secure setup, use, and decommissioning of the product.

The focus of this document is on explaining how to securely use the product, not on explaining how to use the product in general. It is a cybersecurity manual and does not replace user manuals ([getting-started.md](getting-started.md), [cli.md](cli.md)).

This manual applies to Kunnus Scanner 1.2.x. All statements were checked against release v1.2.1. Where v1.2.1 has a known limitation, it is stated in the security property or condition of use concerned, together with the version that fixes it.

### 1.1 Quick reference

- Product properties and context: [2.1 Product (P)](#21-product-p), [2.2 Security Properties (SP)](#22-security-properties-sp)
- How to use the product securely: [3.2 Secure commissioning and setup](#32-secure-commissioning-and-setup), [3.3 Secure use per function](#33-secure-use-conditions-of-use-cu-and-circumstances-leading-to-risk-cr-per-product-function-fc)
- Contact and links: [4.1 Manufacturer information](#41-manufacturer-information)

### 1.2 Document information

|  |  |
|---|---|
| Version | V1.00 |
| Date | 2026-12-08 |
| Author | Think Ahead Technologies GmbH |

### 1.3 Definitions

| ID | Concept | Description |
|---|---|---|
| P | Product | The product under consideration. |
| PC | Product component | The components the product consists of. |
| PI | Physical interfaces | Physical interfaces implemented in the product. |
| PP | Product protocol / service | Logical interfaces (protocols and services) implemented in the product. |
| C | Context | Reflects the manufacturer's assumptions on the operational environment of the product. Contains all elements (technical components, persons, zones) that do not belong to the product but are needed to describe the product functions. |
| CC | Context component | The components (systems, networks) the context consists of. |
| CP | Context persons | Persons that interact with the product. |
| CZ | Context zones | Zones that categorize context components or persons for example based on physical location, organizational structure, or trust boundaries. |
| FC | Function | Behavior or capability that a product must perform to satisfy stakeholder needs. The core and ancillary functionality of the product. |
| SP | Security Property | Security characteristics implemented in the product. The manufacturer is responsible for implementing the Security Properties. |
| CU | Conditions of Use | Security characteristics implemented in the product context. The user is responsible for meeting the conditions of use to ensure secure use of the product. |
| IPRFU | Intended purpose and reasonably foreseeable use | The combination of the context, product functions, and the conditions of use: a product is used according to its intended purpose and reasonably foreseeable use when it is used in the defined context, for the defined functions, adhering to the defined conditions of use. |
| CR | Circumstances leading to significant cybersecurity risk | Violation of a condition of use, reasonably foreseeable misuse or other circumstances the user can influence that may lead to unwanted damage scenarios. |

### 1.4 References

- Regulation (EU) 2024/2847 (Cyber Resilience Act): <https://eur-lex.europa.eu/eli/reg/2024/2847/oj>
- Security guide (detailed hardening, update and decommissioning instructions): <https://github.com/think-ahead-technologies/kunnus-scanner/blob/main/docs/security-guide.md>
- Security policy, supported versions, artifact verification (SECURITY.md): <https://github.com/think-ahead-technologies/kunnus-scanner/blob/main/SECURITY.md>
- Getting started (installation, scan modes, CI integration): <https://github.com/think-ahead-technologies/kunnus-scanner/blob/main/docs/getting-started.md>
- CLI reference (all commands, flags, environment variables, exit codes): <https://github.com/think-ahead-technologies/kunnus-scanner/blob/main/docs/cli.md>
- SBOM properties reference: <https://github.com/think-ahead-technologies/kunnus-scanner/blob/main/docs/sbom-properties.md>
- Coordinated vulnerability disclosure policy (Think Ahead Technologies): <https://kunnus.tech/security>

## 2 Product properties and context

### 2.1 Product (P)

#### 2.1.1 Product identification

|  |  |
|---|---|
| **Product name** | Kunnus Scanner (program name `kunnus`) |
| **Product type / model / version** | Software: command-line application that generates software bills of materials (SBOMs) in CycloneDX 1.6 format.<br>Version 1.2.x (semantic versioning MAJOR.MINOR.PATCH; this manual was checked against v1.2.1).<br>Distributed as release archives and Linux packages for Linux, macOS and Windows (amd64, arm64) and as OCI container image (linux/amd64, linux/arm64). |
| **Product identification** | Run `kunnus --version`. Example output:<br>`kunnus 1.2.1 (commit 7883d17747bd446796849ac30ceaf10533480cea, built 2026-08-21T08:10:16Z)`<br>Package URL (PURL): `pkg:golang/github.com/think-ahead/kunnus-scanner@v1.2.1`<br>Packages: `kunnus` (Homebrew cask, Scoop, .deb, .rpm).<br>Container image: `ghcr.io/think-ahead-technologies/kunnus-scanner:<version>`; identify it by its digest (`@sha256:...`) and the label `org.opencontainers.image.version`. |
| **Additional information** | Security advisories name the product "Kunnus Scanner" and the affected and fixed versions. SBOMs generated by `kunnus` list the `kunnus` version under `metadata.tools`.<br>Third-party licence notices: `NOTICE` in the source repository; from version 1.2.2 `NOTICE` and `THIRD_PARTY_LICENSES` are also shipped in the release archives, the Linux packages (`/usr/share/doc/kunnus/`) and the container image.<br>Source code: https://github.com/think-ahead-technologies/kunnus-scanner (Apache License 2.0). |

#### 2.1.2 Product diagram

![Product diagram](images/cra-user-manual/product.svg)

#### 2.1.3 Product components (PC) list

| ID | Title & Description |
|---|---|
| **PC01** | **kunnus CLI**<br>Command-line front end: parses commands, flags and environment variables, selects the scan mode, orchestrates the scan and writes logs to stderr. |
| **PC02** | **Extraction engine**<br>Embedded osv-scalibr library (Google, Apache-2.0) plus kunnus-native extractors and enrichers. Parses the scan target (lockfiles, manifests, package databases, binaries, container image layers). Contains the clients for container registries, the Docker daemon and deps.dev, which are only used on explicit request. |
| **PC03** | **SBOM encoder**<br>Converts the detected components into a CycloneDX 1.6 JSON document and writes it to stdout or to the output file. |
| **PC04** | **Upload client**<br>Sends an SBOM file to the Kunnus platform (`kunnus upload`). |
| **PC05** | **OCI container image**<br>Optional distribution form: contains PC01 to PC04 as the single binary `/kunnus` (entry point). Version 1.2.1 uses an Alpine-based image that also contains a Go toolchain, git and CA certificates and runs as root; from version 1.2.2 the image is hardened and runs as a non-root user. |

#### 2.1.4 Product interfaces

Physical interfaces

| ID | Title / Description |
|---|---|
| **PI01** | **Command line**<br>Arguments and environment variables (input); stdout carries the SBOM, stderr the log output. |
| **PI02** | **Local file system**<br>Read access to the scan target; write access for the SBOM file and temporary files (`TMPDIR`). |
| **PI03** | **Network (outbound only)**<br>Outbound TCP connections of the host. kunnus opens no listening port. |
| **PI04** | **Docker daemon socket**<br>Local Docker Engine API endpoint (`DOCKER_HOST`, default local socket). |
| **PI05** | **Windows system interfaces**<br>Windows registry of the running system and the `dism` program (Windows only). |

Protocols and services

| ID | Protocol / Service / URL | Physical interface | Port | Function | Enabled by default |
|---|---|---|---|---|---|
| **PP01** | CLI commands, flags and environment variables; SBOM on stdout, logs on stderr | PI01 | / | FC01 to FC05 | yes |
| **PP02** | File access: read scan target; write SBOM (`--output`); temporary files in `TMPDIR` | PI02 | / | FC01 to FC04 | yes |
| **PP03** | HTTPS (TLS) to the Kunnus platform<br>`https://app.kunnus.tech/api/sboms/upload` | PI03 | 443/TCP | FC04 Upload SBOM | no |
| **PP04** | OCI distribution API to the registry named in the image reference (HTTPS; version 1.2.1 uses plain HTTP for localhost and private-IP registries, version 1.2.2 always uses HTTPS) | PI03 | 443/TCP or registry port | FC03 with registry reference | no |
| **PP05** | gRPC over TLS to `api.deps.dev` (licence lookup) | PI03 | 443/TCP | FC01 to FC03 with `--online-licenses` | no |
| **PP06** | Docker Engine API (image export) | PI04 | / | FC03 with `--source docker` | no |
| **PP07** | Windows registry read; `dism /online /get-packages` (scanning a running Windows system is supported from version 1.2.2) | PI05 | / | FC02 with target OS Windows | yes (Windows OS scans only) |

kunnus provides no network service and opens no listening port. All network connections are outbound and only made on explicit request.

### 2.2 Security Properties (SP)

#### 2.2.1 Security property diagram

![Security property diagram](images/cra-user-manual/security_properties.svg)

#### 2.2.2 Security property list

| ID | Affected component(s) | Title & Description |
|---|---|---|
| **SP01** | PC01<br>PC02 | **Offline by default**<br>A scan makes no network connection unless the user explicitly requests one (`--online-licenses`, a registry image reference, `kunnus upload`). Scan plugins that need network access are rejected unless `--online-licenses` is set. There is no telemetry, no update check and no licence check. |
| **SP02** | PC01 | **No listening services, no persistent state**<br>kunnus opens no port and runs no daemon. It keeps no configuration files, caches or stored credentials; all settings come from flags and environment variables. |
| **SP03** | PC01<br>PC02 | **Read-only processing with the user's rights**<br>The scan target is opened read-only; kunnus writes nothing into it unless `--output` points there. kunnus runs with the rights of the invoking user and requests no elevation. |
| **SP04** | PC03 | **Protected, atomic SBOM output**<br>The SBOM file is written via a temporary file, flushed to disk and renamed, so no partial file is left on errors. On Linux and macOS the file is created with mode 0600 (owner only). stdout carries only the SBOM; logs go to stderr. |
| **SP05** | PC04 | **API key protection**<br>The Kunnus API key is read from `KUNNUS_API_KEY` (or a flag), sent only in the HTTP `Authorization` header and never written to disk or to the log. Server responses are kept out of error messages and read up to 1 MiB only. The default upload endpoint uses HTTPS. |
| **SP06** | PC02<br>PC04 | **Encrypted transport by default**<br>The default upload endpoint, deps.dev and public registries are contacted via TLS, validated against the operating system's trust store. Known limitations of version 1.2.1, fixed in version 1.2.2: a custom upload URL with `http://` is accepted (see CU12); registries addressed by localhost or a private IP address are contacted via plain HTTP (see CU10). |
| **SP07** | PC02 | **Verified image content**<br>Image layers pulled from a registry are verified against their digests. Registry pulls are anonymous; kunnus reads and handles no registry credentials. |
| **SP08** | PC01<br>PC02<br>PC03 | **Memory-safe implementation and input limits**<br>kunnus is written in Go and built without C code (`CGO_ENABLED=0`). Parsers have per-file limits (for example 1 GiB per file and a symbolic-link depth of 6 inside container images); parsers are fuzz-tested. Known limitation of version 1.2.1: crafted or malformed inputs can abort a scan or consume large amounts of memory or time (see CU02, CU07); version 1.2.2 adds panic isolation per extractor, input size limits and a `--timeout` option. |
| **SP09** | PC01 | **Transparent scan status**<br>Exit code 0 means every extractor ran without failure. Any other exit code means that the SBOM is incomplete or was not produced; for degraded scans the failed extractors are listed. Log level is selectable (`--verbosity`). |
| **SP10** | P<br>PC05 | **Verifiable release artifacts**<br>Every release provides SHA-256 checksums, SLSA Build Level 2 provenance attestations for archives, packages, checksums and SBOM, cosign signatures for container images and the SBOM, and a release SBOM (see chapter 4.4). |

### 2.3 Context (C)

#### 2.3.1 Context diagram

![Context diagram](images/cra-user-manual/context.svg)

#### 2.3.2 Context component (CC) list

| ID | Title & Description |
|---|---|
| **CC01** | **Host system**<br>Workstation, build server / CI runner or the system to be inventoried, on which kunnus is executed. |
| **CC02** | **Scan target**<br>Source-code repository, OS or firmware root file system (mounted or extracted), or container image (tarball, registry, Docker daemon). Its content may come from third parties and is treated as untrusted. |
| **CC03** | **Secret store**<br>Password manager or CI secret management that holds the Kunnus API key. |
| **CC04** | **SBOM storage and recipients**<br>Where generated SBOMs and logs are kept or sent: artifact storage, document management, customers, authorities. |
| **CC05** | **Kunnus platform**<br>SaaS platform of the manufacturer (app.kunnus.tech) that receives uploaded SBOMs. |
| **CC06** | **Container registry**<br>OCI registry from which container images are pulled (for example Docker Hub, GHCR). |
| **CC07** | **deps.dev**<br>Open Source Insights service of Google LLC (api.deps.dev), used for the optional licence lookup. |
| **CC08** | **Docker daemon**<br>Local Docker Engine, used only with `--source docker`. |
| **CC09** | **Manufacturer distribution and advisory channels**<br>GitHub Releases, GitHub Container Registry, Homebrew tap, Scoop bucket, GitHub Security Advisories and CSAF feed of the manufacturer. |

#### 2.3.3 Context person (CP) list

| ID | Title & Description | Skill |
|---|---|---|
| **CP01** | **Operator**<br>Person who installs kunnus, runs scans and handles the resulting SBOMs (for example developer, product security engineer). | skilled |
| **CP02** | **CI/CD administrator**<br>Person who configures pipelines, secrets and container images that run kunnus automatically. | skilled |

#### 2.3.4 Context zone (CZ) list

| ID | Title & Description | Type | Access |
|---|---|---|---|
| **CZ01** | **User zone**<br>Systems, data and persons of the user's organisation: host, secrets, SBOM storage, Docker daemon, operators. | physical + communication | controlled |
| **CZ02** | **Untrusted input zone**<br>Scan targets obtained from suppliers, open-source projects or public registries. | communication (data) | public |
| **CZ03** | **Manufacturer zone**<br>Kunnus platform and the manufacturer's distribution and advisory channels. | communication | limited |
| **CZ04** | **Third-party service zone**<br>Container registries and deps.dev. | communication | public |

## 3 How to use the product securely

This chapter describes the secure use of the product across its lifecycle.

### 3.1 Intended Purpose and reasonably foreseeable use (IPRFU)

Generally, secure use of the product means using it in line with its intended purpose and reasonably foreseeable use (IPRFU). The intended purpose and reasonably foreseeable use of the product are defined as product use

- in the context (C) defined in chapter 2.3,
- for the functions (FC) defined in chapters 3.3 and 3.4,
- while adhering to the conditions of use (CU) defined in chapters 3.3 and 3.4.

### 3.2 Secure commissioning and setup

Secure default configurations are listed in chapter 2.2 Security Properties (SP). The information which protocols are enabled or disabled by default is provided in the interfaces list in chapter 2.1 Product (P).

Additional remarks for secure commissioning and setup:

- Obtain kunnus only from the channels listed in CC09 and verify the download before first use: SHA-256 checksum (`kunnus-scanner_SHA256SUMS`) and build provenance (`gh attestation verify <file> -R think-ahead-technologies/kunnus-scanner`); for container images verify the cosign signature of the image digest. Homebrew and Scoop check the checksum automatically. (CU14)
- Check with `kunnus --version` that the latest release is installed. (CU15)
- Container image: use a release tag resolved to its digest, not `:latest` or `:nightly`. Run it with `--user`, `--read-only`, `--tmpfs /tmp`, `--cap-drop ALL`, `--network none` (unless network functions are needed) and mount the scan target read-only. (CU13, CU16)
- Run kunnus as an ordinary user. (CU01)
- Store the Kunnus API key in a secret store and provide it only as environment variable `KUNNUS_API_KEY`; do not use `--api-key` on the command line. Do not change the upload endpoint. (CU11, CU12)
- Set `--author` to your organisation so that SBOMs name the correct author.
- macOS and Windows binaries are not notarised or Authenticode-signed, and .deb/.rpm packages are not GPG-signed. Verify them as described above; do not disable Gatekeeper or SmartScreen system-wide.
- Detailed instructions: security guide, chapter 2 and 3.

### 3.3 Secure use: Conditions of Use (CU) and Circumstances leading to Risk (CR) per product Function (FC)

#### 3.3.1 Function FC01 Generate SBOM of a source repository

Function (FC)

|  |  |
|---|---|
| **ID** | FC01 |
| **Title** | Generate SBOM of a source repository |
| **Description** | `kunnus sbom repo [path]` walks a source-code tree, detects the ecosystems present (lockfiles, manifests, embedded C/C++ manifests) and writes a CycloneDX 1.6 SBOM (lifecycle pre-build). |
| **Reasonably foreseeable use** | Use with `--online-licenses`; use in CI pipelines via the container image. |
| **Core / ancillary functionality** | core functionality |

Secure use diagram

![Secure use diagram FC01](images/cra-user-manual/secure_use_FC01.svg)

Conditions of use (CU)

| ID | Affects | Title & Description |
|---|---|---|
| **CU01** | **CP01** Operator<br>**CC01** Host system | **Unprivileged operation**<br>Run kunnus as an ordinary user. Use administrator or root rights only for live-system scans that need them (for example `dism /online` on Windows), only on systems you administer and only for that scan. |
| **CU02** | **CC01** Host system<br>**CC02** Scan target<br>**CZ02** Untrusted input zone | **Isolate scans of untrusted inputs**<br>Scan third-party inputs (supplier firmware, public images, external repositories) on a dedicated or disposable host or in a container that has only the scan target mounted, and not on hosts that hold credentials or confidential data. |
| **CU03** | **CC02** Scan target | **Prepare the scan target**<br>Mount firmware images and root file systems read-only, or scan an extracted copy. Make sure the scan root contains no symbolic links that point outside it (absolute links, `..`) and no special files (FIFOs, device files): in repository and OS scans kunnus follows such links and opens such files. |
| **CU04** | **CP01** Operator<br>**CC04** SBOM storage and recipients | **Verify completeness of the SBOM**<br>Use an SBOM only if kunnus ended with exit code 0, and review it before relying on it. From version 1.2.2, OS scans (`kunnus sbom os`) include installed language packages. Version 1.2.1 inventories OS packages and known binaries only; to include Go, Rust, .NET, Java, Python and npm components installed on the system with version 1.2.1, add `--enable go/binary --enable rust/cargoauditable --enable dotnet/pe --enable java/archive --enable python/wheelegg --enable javascript/packagejson`. Do not remove extractors with `--disable` unless you know their output is not needed. |
| **CU05** | **CP01** Operator<br>**CC04** SBOM storage and recipients | **Treat SBOMs and logs as confidential**<br>SBOMs and logs can contain file paths, user names, host and project names and the composition of your product. Store them with restricted access, review them before sharing, and do not use `--verbosity info` or `debug` in publicly visible logs. |
| **CU06** | **CP01** Operator<br>**CC07** deps.dev | **Use online licence lookup consciously**<br>Use `--online-licenses` only if it is acceptable that the name, version and ecosystem of every component (including internal package names) are sent to Google's deps.dev service. |
| **CU07** | **CC01** Host system<br>**CP02** CI/CD administrator | **Limit resources in automation**<br>Run automated scans with an outer time limit (for example `timeout 30m`), memory and CPU limits and enough free space in `TMPDIR`, because kunnus 1.2.1 has no built-in scan or network timeout (version 1.2.2 adds the `--timeout` option and network timeouts). |
| **CU13** | **CC01** Host system<br>**CP02** CI/CD administrator | **Harden container execution**<br>Run the image pinned by digest, as non-root (`--user`), with `--read-only`, `--tmpfs /tmp`, `--cap-drop ALL`, `--security-opt no-new-privileges`, the scan target mounted read-only and `--network none` unless a network function is needed. From version 1.2.2 the image runs as a non-root user by default. |

Circumstances potentially leading to significant cybersecurity risk (CR)

| ID | Title and Description | Violated Condition of Use (CU) | Potential risk |
|---|---|---|---|
| **CR01** | **Scan with administrator or root rights**<br>Untrusted input is scanned with root or administrator rights. | **CU01**<br>Unprivileged operation | A parser defect triggered by crafted input would act with full rights on the host. |
| **CR02** | **Untrusted input on a sensitive host**<br>Third-party inputs are scanned on a workstation or CI runner that holds credentials or confidential data. | **CU02**<br>Isolate scans of untrusted inputs | Crafted input can abort the scan (no SBOM); an exploitable parser defect could expose data on the host. |
| **CR03** | **Links or special files in the scan root**<br>The scan root contains absolute symbolic links, links leaving the root, FIFOs or device files. | **CU03**<br>Prepare the scan target | Files of the scanning host are read and reported (for example a wrong OS identity), or the scan hangs or exhausts memory. |
| **CR04** | **Incomplete SBOM used as complete**<br>A non-zero exit code is ignored, extractors are disabled, or an OS scan is run without the language extractors. | **CU04**<br>Verify completeness of the SBOM | Components and their vulnerabilities remain unknown; the product's CRA documentation is wrong. |
| **CR05** | **SBOMs or logs shared without review**<br>SBOMs or verbose logs are published or sent to third parties unreviewed. | **CU05**<br>Treat SBOMs and logs as confidential | Disclosure of internal paths, user names, host names and product composition to attackers. |
| **CR06** | **Online licence lookup for a confidential product**<br>`--online-licenses` is used for a product whose composition is confidential. | **CU06**<br>Use online licence lookup consciously | The component inventory, including internal package names, is disclosed to a third party. |
| **CR07** | **Unbounded scans on shared systems**<br>Large or crafted inputs are scanned on shared CI runners without limits. | **CU07**<br>Limit resources in automation | CPU, memory or disk exhaustion affects other jobs; pipelines hang. |
| **CR13** | **Container run as root with broad access**<br>The image is run as root, with writable target mounts and network access. | **CU13**<br>Harden container execution | Larger impact of a compromise; scan target can be modified; output files owned by root. |

#### 3.3.2 Function FC02 Generate SBOM of an OS or firmware root file system

Function (FC)

|  |  |
|---|---|
| **ID** | FC02 |
| **Title** | Generate SBOM of an OS or firmware root file system |
| **Description** | `kunnus sbom os [path]` inventories an operating-system or firmware file system (default: the root of the running system): OS package databases, installed applications and non-packaged binaries (lifecycle post-build). |
| **Reasonably foreseeable use** | Live scan of the running system, for example an industrial PC from removable media. Scanning a running Windows system (registry, DISM; requires an elevated prompt) is supported from version 1.2.2; with version 1.2.1, scan Windows systems via an exported or mounted file system, or verify the result. Scan of a foreign root file system with `--target-os`; adding extractors with `--enable`. |
| **Core / ancillary functionality** | core functionality |

Secure use diagram

![Secure use diagram FC02](images/cra-user-manual/secure_use_FC02.svg)

Conditions of use (CU)

| ID | Affects | Title & Description |
|---|---|---|
| **CU01** | **CP01** Operator<br>**CC01** Host system | **Unprivileged operation**<br>Run kunnus as an ordinary user. Use administrator or root rights only for live-system scans that need them (for example `dism /online` on Windows), only on systems you administer and only for that scan. |
| **CU02** | **CC01** Host system<br>**CC02** Scan target<br>**CZ02** Untrusted input zone | **Isolate scans of untrusted inputs**<br>Scan third-party inputs (supplier firmware, public images, external repositories) on a dedicated or disposable host or in a container that has only the scan target mounted, and not on hosts that hold credentials or confidential data. |
| **CU03** | **CC02** Scan target | **Prepare the scan target**<br>Mount firmware images and root file systems read-only, or scan an extracted copy. Make sure the scan root contains no symbolic links that point outside it (absolute links, `..`) and no special files (FIFOs, device files): in repository and OS scans kunnus follows such links and opens such files. |
| **CU04** | **CP01** Operator<br>**CC04** SBOM storage and recipients | **Verify completeness of the SBOM**<br>Use an SBOM only if kunnus ended with exit code 0, and review it before relying on it. From version 1.2.2, OS scans (`kunnus sbom os`) include installed language packages. Version 1.2.1 inventories OS packages and known binaries only; to include Go, Rust, .NET, Java, Python and npm components installed on the system with version 1.2.1, add `--enable go/binary --enable rust/cargoauditable --enable dotnet/pe --enable java/archive --enable python/wheelegg --enable javascript/packagejson`. Do not remove extractors with `--disable` unless you know their output is not needed. |
| **CU05** | **CP01** Operator<br>**CC04** SBOM storage and recipients | **Treat SBOMs and logs as confidential**<br>SBOMs and logs can contain file paths, user names, host and project names and the composition of your product. Store them with restricted access, review them before sharing, and do not use `--verbosity info` or `debug` in publicly visible logs. |
| **CU06** | **CP01** Operator<br>**CC07** deps.dev | **Use online licence lookup consciously**<br>Use `--online-licenses` only if it is acceptable that the name, version and ecosystem of every component (including internal package names) are sent to Google's deps.dev service. |
| **CU07** | **CC01** Host system<br>**CP02** CI/CD administrator | **Limit resources in automation**<br>Run automated scans with an outer time limit (for example `timeout 30m`), memory and CPU limits and enough free space in `TMPDIR`, because kunnus 1.2.1 has no built-in scan or network timeout (version 1.2.2 adds the `--timeout` option and network timeouts). |

Circumstances potentially leading to significant cybersecurity risk (CR)

| ID | Title and Description | Violated Condition of Use (CU) | Potential risk |
|---|---|---|---|
| **CR01** | **Scan with administrator or root rights**<br>Untrusted input is scanned with root or administrator rights. | **CU01**<br>Unprivileged operation | A parser defect triggered by crafted input would act with full rights on the host. |
| **CR02** | **Untrusted input on a sensitive host**<br>Third-party inputs are scanned on a workstation or CI runner that holds credentials or confidential data. | **CU02**<br>Isolate scans of untrusted inputs | Crafted input can abort the scan (no SBOM); an exploitable parser defect could expose data on the host. |
| **CR03** | **Links or special files in the scan root**<br>The scan root contains absolute symbolic links, links leaving the root, FIFOs or device files. | **CU03**<br>Prepare the scan target | Files of the scanning host are read and reported (for example a wrong OS identity), or the scan hangs or exhausts memory. |
| **CR04** | **Incomplete SBOM used as complete**<br>A non-zero exit code is ignored, extractors are disabled, or an OS scan is run without the language extractors. | **CU04**<br>Verify completeness of the SBOM | Components and their vulnerabilities remain unknown; the product's CRA documentation is wrong. |
| **CR05** | **SBOMs or logs shared without review**<br>SBOMs or verbose logs are published or sent to third parties unreviewed. | **CU05**<br>Treat SBOMs and logs as confidential | Disclosure of internal paths, user names, host names and product composition to attackers. |
| **CR06** | **Online licence lookup for a confidential product**<br>`--online-licenses` is used for a product whose composition is confidential. | **CU06**<br>Use online licence lookup consciously | The component inventory, including internal package names, is disclosed to a third party. |
| **CR07** | **Unbounded scans on shared systems**<br>Large or crafted inputs are scanned on shared CI runners without limits. | **CU07**<br>Limit resources in automation | CPU, memory or disk exhaustion affects other jobs; pipelines hang. |

#### 3.3.3 Function FC03 Generate SBOM of a container image

Function (FC)

|  |  |
|---|---|
| **ID** | FC03 |
| **Title** | Generate SBOM of a container image |
| **Description** | `kunnus sbom container <image\|tarball>` reads a container image from a `docker save` / OCI tarball, a registry or the local Docker daemon and writes a CycloneDX 1.6 SBOM with per-layer attribution. |
| **Reasonably foreseeable use** | Registry pull (`--source remote`), local Docker daemon (`--source docker`), use with `--online-licenses`. |
| **Core / ancillary functionality** | core functionality |

Secure use diagram

![Secure use diagram FC03](images/cra-user-manual/secure_use_FC03.svg)

Conditions of use (CU)

| ID | Affects | Title & Description |
|---|---|---|
| **CU02** | **CC01** Host system<br>**CC02** Scan target<br>**CZ02** Untrusted input zone | **Isolate scans of untrusted inputs**<br>Scan third-party inputs (supplier firmware, public images, external repositories) on a dedicated or disposable host or in a container that has only the scan target mounted, and not on hosts that hold credentials or confidential data. |
| **CU04** | **CP01** Operator<br>**CC04** SBOM storage and recipients | **Verify completeness of the SBOM**<br>Use an SBOM only if kunnus ended with exit code 0, and review it before relying on it. From version 1.2.2, OS scans (`kunnus sbom os`) include installed language packages. Version 1.2.1 inventories OS packages and known binaries only; to include Go, Rust, .NET, Java, Python and npm components installed on the system with version 1.2.1, add `--enable go/binary --enable rust/cargoauditable --enable dotnet/pe --enable java/archive --enable python/wheelegg --enable javascript/packagejson`. Do not remove extractors with `--disable` unless you know their output is not needed. |
| **CU05** | **CP01** Operator<br>**CC04** SBOM storage and recipients | **Treat SBOMs and logs as confidential**<br>SBOMs and logs can contain file paths, user names, host and project names and the composition of your product. Store them with restricted access, review them before sharing, and do not use `--verbosity info` or `debug` in publicly visible logs. |
| **CU07** | **CC01** Host system<br>**CP02** CI/CD administrator | **Limit resources in automation**<br>Run automated scans with an outer time limit (for example `timeout 30m`), memory and CPU limits and enough free space in `TMPDIR`, because kunnus 1.2.1 has no built-in scan or network timeout (version 1.2.2 adds the `--timeout` option and network timeouts). |
| **CU08** | **CC01** Host system | **Remove temporary image copies**<br>After container scans, delete leftover `image-blob-*` files in the temporary directory, or run kunnus in a disposable container (`--rm`, `--tmpfs /tmp`). kunnus 1.2.1 does not reliably remove them; from version 1.2.2 they are removed at the end of every container scan. |
| **CU09** | **CC08** Docker daemon<br>**CP02** CI/CD administrator | **Avoid Docker daemon access**<br>Prefer `docker save` and `--source tarball` over `--source docker`. Do not mount the Docker socket into the kunnus container; access to it is equivalent to root access on the host. |
| **CU10** | **CC06** Container registry | **Pull images by digest over HTTPS**<br>Reference registry images by digest (`name@sha256:...`) and use registries reachable via HTTPS. Verify the origin of images (for example their cosign signature) before scanning if it matters for your SBOM. |
| **CU13** | **CC01** Host system<br>**CP02** CI/CD administrator | **Harden container execution**<br>Run the image pinned by digest, as non-root (`--user`), with `--read-only`, `--tmpfs /tmp`, `--cap-drop ALL`, `--security-opt no-new-privileges`, the scan target mounted read-only and `--network none` unless a network function is needed. From version 1.2.2 the image runs as a non-root user by default. |

Circumstances potentially leading to significant cybersecurity risk (CR)

| ID | Title and Description | Violated Condition of Use (CU) | Potential risk |
|---|---|---|---|
| **CR02** | **Untrusted input on a sensitive host**<br>Third-party inputs are scanned on a workstation or CI runner that holds credentials or confidential data. | **CU02**<br>Isolate scans of untrusted inputs | Crafted input can abort the scan (no SBOM); an exploitable parser defect could expose data on the host. |
| **CR04** | **Incomplete SBOM used as complete**<br>A non-zero exit code is ignored, extractors are disabled, or an OS scan is run without the language extractors. | **CU04**<br>Verify completeness of the SBOM | Components and their vulnerabilities remain unknown; the product's CRA documentation is wrong. |
| **CR05** | **SBOMs or logs shared without review**<br>SBOMs or verbose logs are published or sent to third parties unreviewed. | **CU05**<br>Treat SBOMs and logs as confidential | Disclosure of internal paths, user names, host names and product composition to attackers. |
| **CR07** | **Unbounded scans on shared systems**<br>Large or crafted inputs are scanned on shared CI runners without limits. | **CU07**<br>Limit resources in automation | CPU, memory or disk exhaustion affects other jobs; pipelines hang. |
| **CR08** | **Temporary image copies left behind**<br>`image-blob-*` files remain in a shared or persistent temporary directory. | **CU08**<br>Remove temporary image copies | Content of scanned images persists on disk and can be read later; disk space is exhausted. |
| **CR09** | **Docker socket exposed**<br>kunnus or its container is given access to the Docker socket without need. | **CU09**<br>Avoid Docker daemon access | Root-equivalent control over the host if kunnus or its environment is compromised. |
| **CR10** | **Mutable or unencrypted image references**<br>Images are pulled by tag, or from registries reachable only via plain HTTP. | **CU10**<br>Pull images by digest over HTTPS | The SBOM describes a different or manipulated image than the one deployed. |
| **CR13** | **Container run as root with broad access**<br>The image is run as root, with writable target mounts and network access. | **CU13**<br>Harden container execution | Larger impact of a compromise; scan target can be modified; output files owned by root. |

#### 3.3.4 Function FC04 Upload SBOM to the Kunnus platform

Function (FC)

|  |  |
|---|---|
| **ID** | FC04 |
| **Title** | Upload SBOM to the Kunnus platform |
| **Description** | `kunnus upload <sbom-file>` sends an SBOM file via HTTPS to the Kunnus platform, authenticated with the API key from `KUNNUS_API_KEY`.<br>In version 1.2.1 the upload command is not compatible with the Kunnus platform API (HTTP 400); this is fixed in version 1.2.2. With version 1.2.1, upload SBOMs through the Kunnus platform directly. |
| **Reasonably foreseeable use** | Automated upload from CI pipelines; upload to a different platform endpoint with `--url`. |
| **Core / ancillary functionality** | ancillary functionality |

Secure use diagram

![Secure use diagram FC04](images/cra-user-manual/secure_use_FC04.svg)

Conditions of use (CU)

| ID | Affects | Title & Description |
|---|---|---|
| **CU05** | **CP01** Operator<br>**CC04** SBOM storage and recipients | **Treat SBOMs and logs as confidential**<br>SBOMs and logs can contain file paths, user names, host and project names and the composition of your product. Store them with restricted access, review them before sharing, and do not use `--verbosity info` or `debug` in publicly visible logs. |
| **CU11** | **CC03** Secret store<br>**CP02** CI/CD administrator | **Protect the API key**<br>Keep the Kunnus API key in a secret store and pass it only as environment variable `KUNNUS_API_KEY`, never as `--api-key` on the command line. Use a dedicated key per pipeline and revoke keys that are no longer used. |
| **CU12** | **CC05** Kunnus platform<br>**CP02** CI/CD administrator | **Use only the default HTTPS upload endpoint**<br>Do not set `--url` / `KUNNUS_UPLOAD_URL`, or set it only to an `https://` address of the Kunnus platform. Protect `KUNNUS_UPLOAD_URL` in CI like the API key. From version 1.2.2, kunnus refuses plain-HTTP upload URLs. |

Circumstances potentially leading to significant cybersecurity risk (CR)

| ID | Title and Description | Violated Condition of Use (CU) | Potential risk |
|---|---|---|---|
| **CR05** | **SBOMs or logs shared without review**<br>SBOMs or verbose logs are published or sent to third parties unreviewed. | **CU05**<br>Treat SBOMs and logs as confidential | Disclosure of internal paths, user names, host names and product composition to attackers. |
| **CR11** | **API key on the command line or in logs**<br>The key is passed as `--api-key` value or printed in CI logs. | **CU11**<br>Protect the API key | Key disclosure; unauthorised SBOM uploads to the user's platform account. |
| **CR12** | **Insecure or foreign upload endpoint**<br>`--url` / `KUNNUS_UPLOAD_URL` is set to an `http://` URL or a third-party host. | **CU12**<br>Use only the default HTTPS upload endpoint | API key and SBOM are sent in clear text or to a third party. |

### 3.4 Secure installation of security updates

#### 3.4.1 Function FC05 Install security updates

Function (FC)

|  |  |
|---|---|
| **ID** | FC05 |
| **Title** | Install security updates |
| **Description** | The user obtains a new release from the manufacturer's channels (CC09), verifies it and replaces the installed version: `brew upgrade --cask kunnus` (Homebrew), `scoop update kunnus` (Scoop), installing the new .deb/.rpm package, replacing the binary from the release archive, or switching to the digest of the new container image. kunnus has no state to migrate. |
| **Core / ancillary functionality** | ancillary functionality |

Secure use diagram

![Secure use diagram FC05](images/cra-user-manual/secure_use_FC05.svg)

Conditions of use (CU)

| ID | Affects | Title & Description |
|---|---|---|
| **CU14** | **CC09** Manufacturer distribution and advisory channels<br>**CP01** Operator<br>**CP02** CI/CD administrator | **Obtain and verify from official channels**<br>Install kunnus and its updates only from the channels in CC09 and verify checksums, provenance attestations and, for images, cosign signatures before use. |
| **CU15** | **CC09** Manufacturer distribution and advisory channels<br>**CP01** Operator<br>**CP02** CI/CD administrator | **Monitor and install security updates**<br>Subscribe to release and advisory notifications (GitHub releases, GitHub Security Advisories, CSAF feed) and install new releases without undue delay. Only the latest release receives security fixes. |
| **CU16** | **CC09** Manufacturer distribution and advisory channels<br>**CP02** CI/CD administrator | **Use supported release builds**<br>Use release versions pinned by tag and digest. Do not use `:latest` (also moves on release candidates) or `:nightly` (unsigned development build) in production. |

Circumstances potentially leading to significant cybersecurity risk (CR)

| ID | Title and Description | Violated Condition of Use (CU) | Potential risk |
|---|---|---|---|
| **CR14** | **Unverified or unofficial software**<br>kunnus is obtained from another source or installed without verification. | **CU14**<br>Obtain and verify from official channels | Manipulated software runs with the user's rights. |
| **CR15** | **Security updates not installed**<br>Updates are not installed, or a version is used after the end of the support period. | **CU15**<br>Monitor and install security updates | Known vulnerabilities remain exploitable, for example through crafted scan inputs. |
| **CR16** | **Unsupported builds in production**<br>`:latest`, `:nightly` or release candidates are used in production. | **CU16**<br>Use supported release builds | Untested, unsigned or unsupported builds are executed. |

#### 3.4.2 Disabling of automatic security updates

This product has no automatic update function. kunnus is an offline command-line tool: it never contacts the manufacturer and does not check for or install updates by itself, so there is no automatic update setting to disable. Security updates are installed manually or through the user's package manager or CI configuration (see FC05).

Users are informed about security updates through GitHub releases (watch the repository or subscribe to https://github.com/think-ahead-technologies/kunnus-scanner/releases.atom), GitHub Security Advisories and the CSAF feed (see chapter 4.2.3).

Please note that CRA conformity is only assured if the necessary security updates have been installed.

### 3.5 Secure decommissioning and data removal

Before the product is decommissioned:

- Uninstall the program: `brew uninstall --cask kunnus` (Homebrew), `scoop uninstall kunnus` (Scoop), `sudo apt remove kunnus` or `sudo dpkg -r kunnus` (.deb), `sudo rpm -e kunnus` (.rpm); for archives delete the `kunnus` binary; for the container image run `docker image rm` for the image and remove it from scripts and pipelines.
- Remove shell-completion entries you added to shell profiles and completion files you created (packages remove their own).
- Delete leftover temporary files in the temporary directory: `image-blob-*` (container scans), `kunnus-rpmdb-*`, exported Docker tarballs and `.<output>.*.tmp` files next to output paths (these can remain after an aborted run).
- Revoke the Kunnus API key in the Kunnus platform and remove `KUNNUS_API_KEY` and `KUNNUS_UPLOAD_URL` from secret stores, environment files and shell profiles.
- Delete or archive generated SBOMs and logs according to your retention rules; SBOMs uploaded to the Kunnus platform remain there until deleted on the platform.
- kunnus keeps no configuration, caches or credentials of its own; no further data needs to be removed.

### 3.6 Integration guidance for system integrators

Guide to relevant information for system integrators:

| Information | Link |
|---|---|
| **Product components and interfaces**<br>including used protocols and ports | Chapter 2.1 Product (P) |
| **Product security properties**<br>including references to CRA Annex I requirements | Chapter 2.2 Security Properties (SP) |
| **Typical product context**<br>including instructions on integration of the product into this context | Chapter 2.3 Context (C) |
| **Product functions**<br>including reasonably foreseeable use | Chapter 3.3 Secure use: Conditions of Use (CU) and Circumstances leading to Risk (CR) per product Function (FC) |
| **Intended purpose and reasonably foreseeable use** | Chapter 3.1 Intended Purpose and reasonably foreseeable use (IPRFU) |
| **Required security measures (conditions of use) to comply with Annex I requirements when using / integrating the product**<br>conditions of use for all product functions and lifecycle phases | Chapter 3 How to use the product securely<br>Chapter 5 CRA essential requirements reference |
| **Circumstances leading to risk**<br>Note: This is not a full cybersecurity risk assessment. It is recommended to include the full cybersecurity risk assessment for this product in the cybersecurity risk assessment for the integrated product. The cybersecurity risk assessment (threat model) is available to integrators and market surveillance authorities on request via security@think-ahead.tech (integrators under NDA). | Chapter 3.3 Secure use: Conditions of Use (CU) and Circumstances leading to Risk (CR) per product Function (FC) |
| **Applied harmonized standards**<br>as part of EU Declaration of Conformity | Chapter 4.3 EU Declaration of Conformity |
| **Software Bill of Materials (SBOM)** | Chapter 4.4 Software Bill of Materials (SBOM) |
| **Vulnerability handling and advisories** | Chapter 4.2.3 Access to security advisories<br>Chapter 5 CRA essential requirements reference (Annex I, Part 2) |
| **Reporting vulnerabilities** | Chapter 4.2.1 Reporting vulnerabilities to the manufacturer |
| **Detailed hardening, update and decommissioning instructions** | [security-guide.md](security-guide.md) |

## 4 Contact and links

### 4.1 Manufacturer information

|  |  |
|---|---|
| **Manufacturer** | Think Ahead Technologies GmbH<br>Commercial register: Amtsgericht Stuttgart, HRB 794174 |
| **Postal address** | Sophienstraße 32<br>70178 Stuttgart<br>Germany |
| **E-Mail address** | kunnus@think-ahead.tech |
| **Website** | https://think-ahead.tech<br>Product page: https://kunnus.tech/scanner |

### 4.2 Vulnerabilities and security updates

#### 4.2.1 Reporting vulnerabilities to the manufacturer

|  |  |
|---|---|
| **Point of contact** | Web form: https://app.kunnus.tech/disclose/think-ahead-tech<br>E-mail: security@think-ahead.tech<br>GitHub private vulnerability reporting: https://github.com/think-ahead-technologies/kunnus-scanner/security/advisories/new<br>security.txt: https://kunnus.tech/.well-known/security.txt |
| **Coordinated Vulnerability Disclosure Policy** | https://kunnus.tech/security and https://github.com/think-ahead-technologies/kunnus-scanner/blob/main/SECURITY.md<br>Reports are acknowledged within 3 working days; coordinated disclosure by default within 90 days of the report. |

#### 4.2.2 Access to security updates

|  |  |
|---|---|
| **Access to security updates** | Security updates are published as new releases at https://github.com/think-ahead-technologies/kunnus-scanner/releases and through the Homebrew tap, the Scoop bucket and ghcr.io/think-ahead-technologies/kunnus-scanner. Security fixes are shipped in the latest release of the supported line. See chapter 3.4.<br>Each release, including every security update, remains available for download from GitHub Releases and the container registry for at least 10 years after its publication or for the remainder of the support period, whichever is longer. |
| **End of support period** | 7 August 2031. Security updates are provided free of charge until this date (five years from first placing on the market with v1.1.0 on 7 August 2026). The end of support is announced at least 12 months in advance. |

#### 4.2.3 Access to security advisories

|  |  |
|---|---|
| **Access to security advisories** | Security advisories name the product "Kunnus Scanner" and the affected and fixed versions. They are published as GitHub Security Advisories at https://github.com/think-ahead-technologies/kunnus-scanner/security/advisories and in the CSAF 2.0 feed https://app.kunnus.tech/csaf/think-ahead-tech/white/feed.json, and listed on https://kunnus.tech/security.<br>CSAF advisories can be retrieved and evaluated automatically with CSAF-capable tools, for example to match them against your asset inventory. |

### 4.3 EU Declaration of Conformity

|  |  |
|---|---|
| **EU Declaration of Conformity** | The EU Declaration of Conformity is published at https://kunnus.tech/scanner/declaration-of-conformity (always the current version; the PDF is linked there). It is also available on request via kunnus@think-ahead.tech.<br>Conformity assessment procedure: internal control (module A); the product is not listed in Annex III or IV of Regulation (EU) 2024/2847.<br>CE marking: as a software product without physical label, Kunnus Scanner shows the CE marking on that page and in this user information. |

### 4.4 Software Bill of Materials (SBOM)

|  |  |
|---|---|
| **Access to SBOM** | Each release on https://github.com/think-ahead-technologies/kunnus-scanner/releases contains the SBOM `kunnus_sbom.cdx.json` with a cosign signature (`kunnus_sbom.cdx.json.sigstore.json`) and a GitHub artifact attestation; release container images carry an attested SBOM per platform image. Verification commands: SECURITY.md.<br>Known limitation of version 1.2.1: the release SBOM is generated from the source tree and also lists components of test fixtures (`testdata/`) that are not part of the distributed binary; the Go modules compiled into a binary can be listed with `go version -m kunnus`. From version 1.2.2 the release SBOM is generated from the shipped binaries without test fixtures. |
| **SBOM formats** | CycloneDX 1.6 (JSON) |

## 5 CRA essential requirements reference

### 5.1 CRA Annex I, Part I

Security Properties are security requirements implemented in the product under responsibility of the manufacturer. Conditions of Use are security requirements outside the product boundary under responsibility of the user.

| Requirement | CRA Annex I Part I reference | Security Properties (SPxx) and Conditions of Use (CUxx) |
|---|---|---|
| Secure by default configuration | (2b) | SP01: Offline by default<br>SP02: No listening services, no persistent state<br>SP05: API key protection<br>CU12: Use only the default HTTPS upload endpoint<br>CU06: Use online licence lookup consciously |
| Secure update mechanism | (2c) | See chapter 3.4 Secure installation of security updates.<br>SP10: Verifiable release artifacts<br>CU14: Obtain and verify from official channels<br>CU15: Monitor and install security updates<br>CU16: Use supported release builds |
| Protection from unauthorized access | (2d) | SP02: No listening services, no persistent state<br>SP03: Read-only processing with the user's rights<br>SP05: API key protection<br>CU01: Unprivileged operation<br>CU09: Avoid Docker daemon access<br>CU11: Protect the API key<br>CU13: Harden container execution |
| Confidentiality protection | (2e) | SP04: Protected, atomic SBOM output<br>SP05: API key protection<br>SP06: Encrypted transport by default<br>CU05: Treat SBOMs and logs as confidential<br>CU06: Use online licence lookup consciously<br>CU08: Remove temporary image copies<br>CU12: Use only the default HTTPS upload endpoint |
| Integrity protection | (2f) | SP03: Read-only processing with the user's rights<br>SP04: Protected, atomic SBOM output<br>SP07: Verified image content<br>SP09: Transparent scan status<br>CU03: Prepare the scan target<br>CU04: Verify completeness of the SBOM<br>CU10: Pull images by digest over HTTPS |
| Data minimisation | (2g) | The product only processes the following data: the content of the scan target (locally, read-only); the generated SBOM; the Kunnus API key and component identifier (upload only); name, version and ecosystem of components sent to deps.dev (only with `--online-licenses`); image references sent to registries (only for registry pulls). No telemetry.<br>SP01: Offline by default<br>CU06: Use online licence lookup consciously |
| Availability protection | (2h) | SP08: Memory-safe implementation and input limits<br>SP09: Transparent scan status<br>CU02: Isolate scans of untrusted inputs<br>CU07: Limit resources in automation |
| Minimisation of negative impact on other services | (2i) | SP01: Offline by default<br>SP02: No listening services, no persistent state<br>CU07: Limit resources in automation<br>CU08: Remove temporary image copies |
| Attack surface limitation | (2j) | SP01: Offline by default<br>SP02: No listening services, no persistent state<br>CU09: Avoid Docker daemon access<br>CU13: Harden container execution (the version 1.2.1 image also contains a Go toolchain and git that kunnus does not use; hardened non-root image from version 1.2.2) |
| Impact reduction | (2k) | SP03: Read-only processing with the user's rights<br>SP08: Memory-safe implementation and input limits<br>CU01: Unprivileged operation<br>CU02: Isolate scans of untrusted inputs<br>CU13: Harden container execution |
| Recording and monitoring | (2l) | SP09: Transparent scan status (exit codes, log output on stderr with selectable level)<br>kunnus keeps no log files of its own; logs are recorded by the calling terminal or CI system. |
| Secure data removal / transfer | (2m) | See chapter 3.5 Secure decommissioning and data removal.<br>SP02: No listening services, no persistent state<br>CU08: Remove temporary image copies |

### 5.2 CRA Annex I, Part II

| Requirement | CRA Annex I Part II reference | Information |
|---|---|---|
| Vulnerability identification | (1) | Components are monitored for known vulnerabilities (GitHub Dependabot); the code is analysed with CodeQL and parsers are fuzz-tested. |
| Vulnerability documentation / SBOM | (1) | See chapter 4.4 Software Bill of Materials (SBOM). |
| Vulnerability remediation | (2) | Security updates for this product are provided as described in chapter 3.4 Secure installation of security updates and chapter 4.2.2 Access to security updates. |
| Regular tests | (3) | Automated tests on Linux, macOS and Windows, static analysis (CodeQL, golangci-lint) and fuzz testing of parsers run for every change and regularly. |
| Public vulnerability disclosure | (4) | See chapter 4.2.3 Access to security advisories. |
| Coordinated vulnerability disclosure | (5) | See chapter 4.2.1 Reporting vulnerabilities to the manufacturer. |
| Vulnerability contact | (6) | See chapter 4.2.1 Reporting vulnerabilities to the manufacturer. |
| Secure update distribution | (7) | See chapter 3.4 Secure installation of security updates. Releases are provided with checksums, provenance attestations and signatures (SP10). |
| Security update dissemination | (8) | See chapter 3.4 Secure installation of security updates. Security updates are free of charge and announced with security advisories (chapter 4.2.3). |

## Document history

| Version | Date | Change |
|---|---|---|
| V1.00 | 2026-12-08 | First edition for Kunnus Scanner 1.2.x (platform document version 1.2.x-r2) |
