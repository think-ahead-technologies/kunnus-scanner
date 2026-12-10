# CycloneDX 1.6 JSON schema (test fixture)

The official CycloneDX 1.6 JSON schema and the JSF schema it references, used
by `encode_schema_test.go` to validate `sbom.Encode` output the way strict
consumers (e.g. Dependency-Track) do. The third referenced file,
`spdx.schema.json`, is not here: it lives in `internal/sbom/cdxschema/`,
embedded in the encoder (`cdxids.go` picks `license.id` vs expression from its
enum), and the test loads that same copy.

Copied verbatim from `github.com/CycloneDX/cyclonedx-go@v0.12.0/schema/`
(Apache-2.0, upstream: https://github.com/CycloneDX/specification). cyclonedx-go
ships the JSF schema as `jsf-0.82.schemax.json`; it is stored here under the
name `bom-1.6.schema.json` references, `jsf-0.82.schema.json`.

## Refreshing for a new spec version

When the encoder's spec version changes (`EncodeVersion` in `encode.go`), update
these together — the fixtures alone are not enough, since the test would keep
compiling whatever root schema it names:

1. Replace `bom-1.6.schema.json` here with the new `bom-<version>.schema.json`,
   and the JSF schema if its version changed.
2. Replace `internal/sbom/cdxschema/spdx.schema.json` with the new spec's copy.
3. In `encode_schema_test.go`, update the file list and root schema compiled in
   `cdx16Schema`, and the `specVersion` assertion in `assertSchemaValid`.
