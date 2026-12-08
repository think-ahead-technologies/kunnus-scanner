# User information and instructions (CRA Annex II)

This document provides the information and instructions for the user that
Regulation (EU) 2024/2847 (Cyber Resilience Act, CRA), Art. 13(18) and
Annex II, require for **Kunnus Scanner**. Each section answers one point of
Annex II and links to the detailed documentation. The complete, authoritative
user information is published on kunnus.tech:

- [EU CRA user information](https://kunnus.tech/en/docs/scanner/user-information) (German: [EU-CRA-Nutzerinformation](https://kunnus.tech/docs/scanner/user-information))
  — product, security properties SP, context, functions FC, conditions of use
  CU and circumstances leading to risk CR.
- [Security Guide](https://kunnus.tech/en/docs/scanner/security-guide) (German: [Sicherheitsleitfaden](https://kunnus.tech/docs/scanner/security-guide))
  — installation, verification, operation, updates and decommissioning.

Where this checklist and the website pages differ, the website pages prevail.

- **Applies to:** Kunnus Scanner 1.2.x (checked against v1.2.1)
- **Document date:** 2026-12-08

## CRA conformity context

Kunnus Scanner is a product with digital elements within the meaning of the
CRA. It is not listed in Annex III or Annex IV of the CRA, so it falls into the
default category. The manufacturer assesses conformity by internal control
(module A, Annex VIII). As a software product without physical label,
Kunnus Scanner shows the CE marking on its EU declaration of conformity page
(see section 6). Most CRA obligations apply from
11 December 2027; the reporting obligations of Art. 14 have applied since
11 September 2026.

## 1. Manufacturer

| | |
|---|---|
| Name | Think Ahead Technologies GmbH |
| Postal address | Sophienstraße 32, 70178 Stuttgart, Germany |
| Commercial register | Amtsgericht Stuttgart, HRB 794174 |
| Managing director | Waldemar Kindler |
| E-mail | kunnus@think-ahead.tech |
| Website | <https://think-ahead.tech> |
| Product page | <https://kunnus.tech/scanner> |

## 2. Single point of contact for vulnerabilities and CVD policy

Report vulnerabilities through any of these channels:

- Web form: <https://app.kunnus.tech/disclose/think-ahead-tech>
- E-mail: security@think-ahead.tech
- GitHub private vulnerability reporting:
  <https://github.com/think-ahead-technologies/kunnus-scanner/security/advisories/new>

For this open-source repository, GitHub private vulnerability reporting is
available as an additional channel.

The coordinated vulnerability disclosure policy of Think Ahead Technologies
(version 1.0, effective 8 December 2026) is published at
<https://think-ahead.tech/security/disclosure-policy>; [SECURITY.md](../SECURITY.md)
summarises it for this product. Reports are acknowledged within 3 working
days, assessed with a severity rating within 10 working days, and reporters
receive status updates at least every 30 days. A fix or mitigation is targeted
within 90 days of acknowledgement; the default embargo is 90 calendar days
from acknowledgement. Machine-readable contact information:
<https://kunnus.tech/.well-known/security.txt>.

## 3. Product identification

| | |
|---|---|
| Product name | Kunnus Scanner |
| Product type | Software: command-line application for generating software bills of materials (SBOMs) |
| Program name | `kunnus` (`kunnus.exe` on Windows) |
| Package names | `kunnus` (Homebrew cask, Scoop, `.deb`, `.rpm`) |
| Container image | `ghcr.io/think-ahead-technologies/kunnus-scanner` |
| Source code | <https://github.com/think-ahead-technologies/kunnus-scanner> |
| Licence | Apache License 2.0 |

To identify the installed version, run:

```sh
kunnus --version
# kunnus 1.2.1 (commit 7883d17747bd446796849ac30ceaf10533480cea, built 2026-08-21T08:10:16Z)
```

The output names the version, the source commit and the build date. Container
images carry the version in the OCI label `org.opencontainers.image.version`.
Every SBOM that `kunnus` generates records the `kunnus` version in
`metadata.tools`.

## 4. Intended purpose, security environment, essential functions and security properties

**Intended purpose.** Kunnus Scanner generates SBOMs in CycloneDX 1.6 format,
aligned with BSI TR-03183-2. It inventories the software components of
source-code trees (`kunnus sbom repo`), operating-system and firmware file
systems (`kunnus sbom os`) and container images (`kunnus sbom container`). It
can upload SBOMs to the Kunnus platform (`kunnus upload`). It is intended for
professional users, such as manufacturers, integrators and their service
providers, who document the components of their products, for example for
Annex I Part II(1) of the CRA. Kunnus Scanner does not detect vulnerabilities
and does not assess whether the scanned product is secure.

**Intended security environment.** A trusted operator runs `kunnus` on a
workstation, build server, CI runner or the target system to be inventoried
(for example an industrial PC). The data being scanned is treated as
untrusted. Network access is not required. Linux, macOS and Windows on amd64
and arm64 are supported, as are container runtimes for linux/amd64 and
linux/arm64.

**Essential functions.**

1. Read the scan target and detect software components (package managers,
   lockfiles, manifests, package databases, binaries, image layers).
2. Write a CycloneDX 1.6 SBOM to stdout or to a file.
3. Optionally upload an SBOM to the Kunnus platform.

**Security properties** (details in [Security Guide](https://kunnus.tech/en/docs/scanner/security-guide#1-security-model-in-brief)):

- Offline by default. The network is used only on explicit request
  (`--online-licenses`, container registry pull, `kunnus upload`). No
  telemetry, no update check.
- No listening network services, no persistent state, no configuration files.
- Opens the scan target read-only. Runs with the rights of the invoking user.
- Writes output atomically. On Linux and macOS, output files are created with
  owner-only permissions (`0600`).
- Network connections use TLS and the operating system's trust store. The
  Kunnus API key is read from the environment, sent only in the HTTP
  `Authorization` header, and never stored or logged.
- Written in Go (memory-safe), statically linked without C code.
- Release artifacts come with SHA-256 checksums and SLSA Build Level 2
  provenance attestations. Container images and the release SBOM are signed
  with cosign (keyless).

## 5. Foreseeable circumstances that may lead to significant cybersecurity risks

- **Scanning untrusted input with elevated rights.** All parsers then run with
  root or administrator rights on attacker-controllable data. Run as an
  ordinary user wherever possible.
  ([Security Guide §3.1, §3.2](https://kunnus.tech/en/docs/scanner/security-guide#3-secure-configuration-and-operation))
- **Giving `kunnus` access to the Docker socket** (`--source docker`, mounting
  `/var/run/docker.sock` into the container). This access is root-equivalent.
  ([§3.1](https://kunnus.tech/en/docs/scanner/security-guide#3-1-least-privilege))
- **Passing the API key on the command line**, or sending it to a non-HTTPS or
  untrusted endpoint via `--url` / `KUNNUS_UPLOAD_URL`. The key can then be
  exposed. ([§3.5](https://kunnus.tech/en/docs/scanner/security-guide#3-5-secrets-pass-the-api-key-only-through-the-environment),
  [§4](https://kunnus.tech/en/docs/scanner/security-guide#4-how-options-affect-security-and-data))
- **Using `--online-licenses` for confidential inventories.** Component names
  and versions are sent to a third party (deps.dev).
  ([§4](https://kunnus.tech/en/docs/scanner/security-guide#4-how-options-affect-security-and-data), [§5](https://kunnus.tech/en/docs/scanner/security-guide#5-data-flows-and-privacy))
- **Sharing SBOMs or verbose logs without review.** They can contain file
  paths, user names, host and project names.
  ([§5](https://kunnus.tech/en/docs/scanner/security-guide#5-data-flows-and-privacy))
- **Treating an incomplete SBOM as complete.** A non-zero exit code, crafted
  or unsupported inputs, plugins disabled with `--disable`, or OS scans
  without the language extractors (`--enable go/binary` etc., see
  [Security Guide §3.3](https://kunnus.tech/en/docs/scanner/security-guide#3-3-complete-os-scans-cu04)) can
  lead to missing components. ([§3.2](https://kunnus.tech/en/docs/scanner/security-guide#3-2-treat-scan-inputs-as-untrusted), [§8](https://kunnus.tech/en/docs/scanner/security-guide#8-information-for-integrators))
- **Symbolic links leaving the scan root, or special files (FIFOs, devices)**
  in `repo` and `os` mode. Files of the scanning host can be read, or the scan
  can hang or exhaust memory.
  ([§3.2](https://kunnus.tech/en/docs/scanner/security-guide#3-2-treat-scan-inputs-as-untrusted))
- **Running unverified or outdated versions**, the `:latest` or `:nightly`
  image tags, or versions outside the support period.
  ([§2](https://kunnus.tech/en/docs/scanner/security-guide#2-secure-installation-and-verification), [§6](https://kunnus.tech/en/docs/scanner/security-guide#6-installing-security-updates))
- **Leaving temporary image copies** (`image-blob-*`) after container scans.
  ([§7.3](https://kunnus.tech/en/docs/scanner/security-guide#7-3-temporary-files))
- **Resource exhaustion** on production systems when scanning very large or
  crafted inputs. There is no built-in time or memory limit.
  ([§3.2](https://kunnus.tech/en/docs/scanner/security-guide#3-2-treat-scan-inputs-as-untrusted))

## 6. EU declaration of conformity

The EU declaration of conformity is published at
<https://kunnus.tech/scanner/declaration-of-conformity> (always the current
version; the PDF is linked there). It is also available on request via
kunnus@think-ahead.tech. Conformity assessment procedure: internal control
(module A). The CE marking is shown on that page and in this user
information.

## 7. Technical security support and end of the support period

- **Type of support:** security updates for vulnerabilities in Kunnus Scanner
  and its components, published as new releases with release notes, GitHub
  security advisories and CSAF advisories. Security fixes are shipped in the
  latest release of the supported line; older releases are not patched.
  Updating means replacing the binary or the container image; there is no
  state to migrate.
- **Availability of updates:** each release, including every security update,
  remains available for download from GitHub Releases and the container
  registry for at least 10 years after its publication or for the remainder of
  the support period, whichever is longer.
- **Support period:** security updates are provided free of charge until
  **7 August 2031**. This is five years from the first placing on the market
  with v1.1.0 on 7 August 2026. The end of support is announced at least
  12 months in advance.
- **Security advisories** name the product "Kunnus Scanner" and the affected
  and fixed versions. They are published on <https://think-ahead.tech/security>
  in human-readable and machine-readable form (CSAF 2.0 feed
  <https://app.kunnus.tech/csaf/think-ahead-tech/white/feed.json>) and as
  GitHub Security Advisories, with a CVE ID where applicable. Affected
  customers are informed directly.
- **No automatic updates.** Kunnus Scanner is an offline tool and does not
  update itself or check for updates. Users are informed through GitHub
  releases (watch the repository or subscribe to the releases feed), the
  security advisories on <https://think-ahead.tech/security>, GitHub security
  advisories and the CSAF feed
  <https://app.kunnus.tech/csaf/think-ahead-tech/white/feed.json>.

Details: [SECURITY.md](../SECURITY.md#supported-versions) and
[Security Guide §6](https://kunnus.tech/en/docs/scanner/security-guide#6-installing-security-updates).

## 8. Detailed instructions

| Annex II point 8 | Where |
|---|---|
| (a) Measures during initial commissioning and throughout the lifetime to ensure secure use | [Security Guide §2, §3](https://kunnus.tech/en/docs/scanner/security-guide#2-secure-installation-and-verification) |
| (b) How changes to the product can affect the security of data | [Security Guide §4, §5](https://kunnus.tech/en/docs/scanner/security-guide#4-how-options-affect-security-and-data) |
| (c) How security-relevant updates can be installed | [Security Guide §6](https://kunnus.tech/en/docs/scanner/security-guide#6-installing-security-updates) |
| (d) Secure decommissioning, including secure removal of user data | [Security Guide §7](https://kunnus.tech/en/docs/scanner/security-guide#7-secure-decommissioning-and-data-removal) |
| (e) How the default setting for automatic security updates can be turned off | Not applicable: there is no automatic update mechanism ([§6](https://kunnus.tech/en/docs/scanner/security-guide#6-installing-security-updates)) |
| (f) Information for integrators | [Security Guide §8](https://kunnus.tech/en/docs/scanner/security-guide#8-information-for-integrators), [EU CRA user information §3.6](https://kunnus.tech/en/docs/scanner/user-information#3-6-integration-guidance-for-system-integrators). The cybersecurity risk assessment (threat model) is available to integrators and market surveillance authorities on request via security@think-ahead.tech (integrators under NDA). |

General usage: [README](../README.md), [getting-started.md](getting-started.md),
[cli.md](cli.md), [kunnus-scanner documentation](https://kunnus.tech/en/docs/scanner).

## 9. SBOM

Each GitHub release contains an SBOM of the released source tree,
`kunnus_sbom.cdx.json` (CycloneDX), with a cosign signature
(`kunnus_sbom.cdx.json.sigstore.json`) and a GitHub artifact attestation:
<https://github.com/think-ahead-technologies/kunnus-scanner/releases>.
Release container images carry an attested SBOM for each platform image.
Verification commands are in [SECURITY.md](../SECURITY.md#sbom).

Known limitation of version 1.2.1: the release SBOM is generated from the
whole source tree. It therefore also lists components declared in test
fixtures under `testdata/`, which are not part of the distributed binary. To
list exactly the Go modules compiled into a binary, run `go version -m kunnus`
(requires a Go toolchain). From version 1.2.2 the release SBOM is generated
from the shipped binaries without test fixtures.

Third-party licence notices: [NOTICE](../NOTICE). From version 1.2.2, `NOTICE`
and `THIRD_PARTY_LICENSES` are shipped in the release archives, the Linux
packages (`/usr/share/doc/kunnus/`) and the container image.

## Document history

| Version | Date | Change |
|---|---|---|
| 1.2.x-r2 | 2026-12-08 | First edition (Annex II user information, security guide, support period) |
| 1.2.x-r3 | 2026-12-08 | Full user information and security guide moved to kunnus.tech; vulnerability handling aligned with the published CVD policy v1.0 |
