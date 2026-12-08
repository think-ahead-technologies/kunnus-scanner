# Security Policy

This policy covers **Kunnus Scanner** (`kunnus`), manufactured by
Think Ahead Technologies GmbH, Sophienstraße 32, 70178 Stuttgart, Germany
(Amtsgericht Stuttgart, HRB 794174). It summarises the
**[coordinated vulnerability disclosure policy](https://think-ahead.tech/security/disclosure-policy)**
of Think Ahead Technologies (version 1.0, effective 8 December 2026) for this
product; where this file and the published policy differ, the policy prevails.
Machine-readable contact details are in
<https://kunnus.tech/.well-known/security.txt>.

How to install, operate, update and remove `kunnus` securely is described in
the [security guide](https://kunnus.tech/en/docs/scanner/security-guide)
([German](https://kunnus.tech/docs/scanner/security-guide)). The user
information required by the EU Cyber Resilience Act (Annex II) is published at
<https://kunnus.tech/en/docs/scanner/user-information>
([German](https://kunnus.tech/docs/scanner/user-information)); the Annex II
checklist is [docs/user-information.md](docs/user-information.md).

## Reporting a vulnerability

Please report vulnerabilities **privately** through one of these channels:

- **Web form:** <https://app.kunnus.tech/disclose/think-ahead-tech>
- **E-mail:** security@think-ahead.tech
- **GitHub private vulnerability reporting** (additional channel for this
  open-source repository): open the
  [**Security** tab](https://github.com/think-ahead-technologies/kunnus-scanner/security)
  of this repository and click **Report a vulnerability**.

Do **not** open a public issue for anything you believe has security impact —
give us a chance to fix it first.

What to include:

- A description of the issue and its impact.
- Steps to reproduce (a minimal input file, image, or command line is ideal).
- The kunnus version (`kunnus --version`) and platform.

## How we handle reports

| Step | Target |
|---|---|
| Acknowledgement of your report | within **3 working days** |
| Initial assessment and severity rating | within **10 working days** |
| Status updates to the reporter | at least every **30 days** until the case is closed |
| Fix or mitigation | targeted within **90 days** of acknowledgement; critical and high-severity issues are handled with priority |
| Coordinated disclosure | default embargo of **90 calendar days** from acknowledgement, or earlier when the fix is released; a different date can be agreed with you |

If a fix needs more time, we tell you why and agree on a new disclosure date
with you. We ask you to keep the details confidential until the agreed
disclosure date. We credit reporters in the advisory and release notes unless
you prefer otherwise.

**Safe harbour:** security research carried out in good faith and within the
[disclosure policy](https://think-ahead.tech/security/disclosure-policy) is
covered by its safe harbour.

Vulnerabilities in third-party components (for example
[osv-scalibr](https://github.com/google/osv-scalibr)) are best reported
upstream; please tell us too, so we can ship the updated dependency.

## Security advisories

Fixed vulnerabilities are published in security advisories that name the
product "Kunnus Scanner" and the affected and fixed versions, with a CVE
identifier where applicable. They are published:

- on **<https://think-ahead.tech/security>** in human-readable and
  machine-readable form (CSAF 2.0 feed:
  <https://app.kunnus.tech/csaf/think-ahead-tech/white/feed.json>), and
- as **GitHub Security Advisories:**
  <https://github.com/think-ahead-technologies/kunnus-scanner/security/advisories>.

Affected customers are informed directly.

Release notes of security releases reference the advisories. To be notified,
watch this repository (**Watch → Custom → Releases**) or subscribe to the
releases feed
<https://github.com/think-ahead-technologies/kunnus-scanner/releases.atom>.

## Reporting to authorities (CRA Art. 14)

Think Ahead Technologies notifies actively exploited vulnerabilities and severe
incidents having an impact on the security of Kunnus Scanner through the
single reporting platform established by ENISA, within the deadlines set out in
Art. 14 of Regulation (EU) 2024/2847 (early warning within 24 hours,
notification within 72 hours, final report within the applicable period), and
informs affected users as required by Art. 14(8).

## Supported versions

| Version | Supported |
|---|---|
| Latest release (currently 1.2.1) | Yes — receives security fixes |
| Older releases | No — update to the latest release |
| `nightly` container images and release candidates | No — development builds |

**Support period:** security updates for Kunnus Scanner are provided free of
charge until **7 August 2031** (five years from first placing on the EU market
with v1.1.0 on 7 August 2026). The end of support is announced at least
12 months in advance.

**Availability of updates:** each release, including every security update,
remains available for download from GitHub Releases and the container registry
for at least 10 years after its publication or for the remainder of the
support period, whichever is longer.

Security fixes are shipped in the latest release of the supported line. We do not
backport patches to older versions: kunnus-scanner is a standalone binary with
no state to migrate, so upgrading is replacing the binary or the image. kunnus
has no automatic update mechanism; see the
[security guide](https://kunnus.tech/en/docs/scanner/security-guide#6-installing-security-updates) for the
update procedure per installation channel.

## Verifying release artifacts

Every release ships with [SLSA Build Level 2](https://slsa.dev/spec/v1.0/levels)
provenance as [GitHub artifact attestations][attestations]: Sigstore-signed
in-toto statements, stored in GitHub's attestations API and (for images) beside
the image in the registry. Provenance proves an artifact was built by this
repository's release workflow from a specific commit — not tampered with or
built elsewhere. Verify with the GitHub CLI.

[attestations]: https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations

### Release archives and packages

Provenance covers the `.tar.gz`/`.zip` archives, the `.deb`/`.rpm` packages,
the checksums file and the SBOM:

```sh
gh attestation verify kunnus_linux_amd64.tar.gz \
  -R think-ahead-technologies/kunnus-scanner
```

### SBOM

Each release carries a CycloneDX SBOM of the released source tree,
`kunnus_sbom.cdx.json`, generated by that release's own scanner image. It is
attested against the release artifacts it describes:

```sh
gh attestation verify kunnus_linux_amd64.tar.gz \
  -R think-ahead-technologies/kunnus-scanner \
  --predicate-type https://cyclonedx.org/bom
```

The SBOM file also ships with a detached keyless
[cosign](https://github.com/sigstore/cosign) signature,
`kunnus_sbom.cdx.json.sigstore.json`:

```sh
cosign verify-blob kunnus_sbom.cdx.json \
  --bundle kunnus_sbom.cdx.json.sigstore.json \
  --certificate-identity-regexp '^https://github.com/think-ahead-technologies/kunnus-scanner/.github/workflows/goreleaser.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

### Container images

Release images on `ghcr.io/think-ahead-technologies/kunnus-scanner` carry three
attestations — always verify by digest, not by tag:

- **Provenance** (release and `nightly` images):

  ```sh
  gh attestation verify \
    oci://ghcr.io/think-ahead-technologies/kunnus-scanner@sha256:<digest> \
    -R think-ahead-technologies/kunnus-scanner
  ```

- **An SBOM per platform image** (release images only), attested against the
  platform digest it describes — resolve it from the manifest list with
  `docker buildx imagetools inspect --raw`:

  ```sh
  gh attestation verify \
    oci://ghcr.io/think-ahead-technologies/kunnus-scanner@sha256:<platform-digest> \
    -R think-ahead-technologies/kunnus-scanner \
    --predicate-type https://cyclonedx.org/bom
  ```

- **A keyless cosign signature** (release images only; nightlies are unsigned):

  ```sh
  cosign verify \
    ghcr.io/think-ahead-technologies/kunnus-scanner@sha256:<digest> \
    --certificate-identity-regexp '^https://github.com/think-ahead-technologies/kunnus-scanner/.github/workflows/goreleaser.yml@refs/tags/v.*' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com
  ```

Resolve a tag to its digest with
`docker buildx imagetools inspect ghcr.io/think-ahead-technologies/kunnus-scanner:<tag>`
or `crane digest`.

## Scope notes

Context that helps judge impact:

- **The scanner is offline by design.** A scan makes no network requests
  unless you explicitly opt in: `--online-licenses` (deps.dev lookups),
  `kunnus sbom container` with a remote image reference (registry pull), and
  `kunnus upload`. Anything that makes the scanner phone home outside these
  paths is a vulnerability — please report it.
- **Scan inputs are untrusted.** The scanner parses attacker-controllable
  files (lockfiles, manifests, package databases, ELF binaries, container
  images). Crashes, hangs, path traversal, or memory exhaustion triggered by
  crafted inputs are in scope.
- **Dependencies** are monitored via Dependabot and the pinned
  [osv-scalibr](https://github.com/google/osv-scalibr) revision is updated
  regularly. Vulnerabilities in scalibr itself are best reported upstream,
  but feel free to tell us too so we can ship the bumped pin.
