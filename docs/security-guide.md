# Security guide

The security guide for Kunnus Scanner (`kunnus`) is published on kunnus.tech
as part of the user information under the EU Cyber Resilience Act
(Regulation (EU) 2024/2847, Art. 13(18) and Annex II, point 8):

- **English:** <https://kunnus.tech/en/docs/scanner/security-guide>
- **German:** <https://kunnus.tech/docs/scanner/security-guide>

It explains how to verify downloads (checksums, build provenance, cosign
signatures), run `kunnus` with least privilege and treat scan inputs as
untrusted, keep the API key out of command lines and logs, run the container
image hardened, which options send data off the machine, how to install
security updates per installation channel, how to decommission `kunnus` and
remove its data, what integrators need to know, and the known limitations of
version 1.2.1. It applies to Kunnus Scanner 1.2.x.

To report a vulnerability, see [SECURITY.md](../SECURITY.md).
