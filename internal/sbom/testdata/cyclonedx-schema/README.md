# CycloneDX 1.6 JSON schema (test fixture)

The official CycloneDX 1.6 JSON schema plus the two schemas it references, used
by `encode_schema_test.go` to validate `sbom.Encode` output the way strict
consumers (e.g. Dependency-Track) do.

Copied verbatim from `github.com/CycloneDX/cyclonedx-go@v0.12.0/schema/`
(Apache-2.0, upstream: https://github.com/CycloneDX/specification). cyclonedx-go
ships the JSF schema as `jsf-0.82.schemax.json`; it is stored here under the
name `bom-1.6.schema.json` references, `jsf-0.82.schema.json`.

Refresh all three together when the encoder's spec version changes.
