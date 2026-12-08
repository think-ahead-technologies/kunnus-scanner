# Security Policy

## Security documentation

- [Security guide](https://kunnus.tech/en/docs/scanner/security-guide)
  ([German](https://kunnus.tech/docs/scanner/security-guide)): secure
  installation and verification, configuration and hardening, operation,
  updates, decommissioning and data flows.
- [EU CRA user information](https://kunnus.tech/en/docs/scanner/user-information)
  ([German](https://kunnus.tech/docs/scanner/user-information)): manufacturer,
  intended purpose, security properties, support period, declaration of
  conformity and SBOM.

## Reporting a vulnerability

Report vulnerabilities via the form
<https://app.kunnus.tech/disclose/think-ahead-tech> or
security@think-ahead.tech; our
[coordinated vulnerability disclosure policy](https://think-ahead.tech/security/disclosure-policy)
applies. For this open-source repository, GitHub private vulnerability
reporting is available as an additional channel: open the
[**Security** tab](https://github.com/think-ahead-technologies/kunnus-scanner/security)
and click **Report a vulnerability**.

Do not open a public issue for anything you believe has security impact.

## Supported versions

Security fixes are shipped in the latest release; older releases,
release candidates and `nightly` images do not receive them. The support
period and the availability of releases are stated in the
[EU CRA user information, section 4.2.2](https://kunnus.tech/en/docs/scanner/user-information#4-2-2-access-to-security-updates)
([German](https://kunnus.tech/docs/scanner/user-information#4-2-2-zugang-zu-sicherheitsupdates)).

## Verifying release artifacts

Release archives, packages, the release SBOM and container images carry SLSA
Build Level 2 provenance, cosign signatures and attested SBOMs. The
verification commands are in the
[security guide, section 2](https://kunnus.tech/en/docs/scanner/security-guide#2-secure-installation-and-verification)
([German](https://kunnus.tech/docs/scanner/security-guide#2-sichere-installation-und-pruefung)).
