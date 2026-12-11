# Licence coverage

kunnus attaches an SPDX licence to every component it can, from the package data
itself. This document records where each licence comes from and how complete the
coverage is per ecosystem.

## How it works

Every raw licence string — from any source below — is normalized in
`internal/license` to one of:

- a canonical **SPDX identifier** (`MIT`, `Apache-2.0`, `GPL-2.0-or-later`),
- an **SPDX expression** (`MIT OR Apache-2.0`) in SPDX-canonical spelling
  (`libpng OR BSD-3-clause` → `Libpng OR BSD-3-Clause`, `GPL-2.0+` →
  `GPL-2.0-or-later`), with its operators and precedence untouched, or
- a **`LicenseRef-kunnus-<slug>`** fallback when it matches no SPDX id.

Values that carry no assertion (`""`, `NONE`, `NOASSERTION`, deps.dev's
`UNKNOWN`) are dropped rather than emitted. Normalized licences are written to
`components[].licenses[]` with acknowledgement `concluded` (the BSI §5.2.2
distribution-licence field), deduplicated per component.

CycloneDX allows `licenses[]` to be either a list of licence objects or exactly
one expression, never a mix. When a component has an expression alongside any
other licence (common for Debian copyright files, which name a licence per file
set), all of them are joined into one expression with `AND`, compound parts
parenthesized: `MIT AND (Libpng OR Apache-2.0)`.

Formats whose licence list means a choice are joined with `OR` by their parser
before they reach this step, so a dual licence is never stated as two that both
apply:

- Maven POM `<licenses>` ("the user can select any of them"):
  `Apache-2.0 OR (GPL-2.0-only WITH Classpath-exception-2.0)`
- composer `license` arrays (composer defines them as dual licensing)
- npm's legacy `licenses` array (replaced by npm with an `OR` expression)
- gemspec `licenses` arrays and several Python `License ::` trove classifiers,
  whose formats leave the meaning open: read as alternatives, since that is what
  they mean in practice and `OR` never states more obligations than the author did

When both a lockfile (`composer.lock`) and the package inventory carry a licence
for one component, the lockfile's is used and the other ignored: each states the
package's whole licence, and joining them would claim something neither said.

`license.id` only takes the SPDX ids CycloneDX 1.6 lists (its bundled
`spdx.schema.json`). A valid SPDX value outside that list is written as an
expression instead: a `LicenseRef-`/`DocumentRef-` from the package metadata,
a `+` form such as `MIT+`, or an id newer than the spec's copy of the SPDX
list (`Unicode-3.0`). Licences kunnus mints itself (`LicenseRef-kunnus-…`) go
in `license.name`.

## Sources

Licences come from six sources. All are **offline** except deps.dev (source 5);
the scan stays fully offline unless `--online-licenses` is passed.

1. **OS package extractors** — apk and rpm carry the licence in their package
   database; scalibr surfaces it directly.
2. **Debian/Ubuntu copyright files** — dpkg's status DB has no licence, so an
   enricher reads each package's `usr/share/doc/<name>/copyright`, cheapest and
   most precise first: structured DEP-5 `License:` fields, then
   `/usr/share/common-licenses/<NAME>` path references (the licence is named by
   the path), and only if neither is present the full-text classifier (source 6).
   Each step is deterministic except the last; nothing overrides a structured
   result.
3. **Lockfiles** — formats that embed a per-package licence (today: `composer.lock`).
4. **Installed-package manifests** — each package's own manifest, re-read offline
   by an enricher: npm `package.json`, Python `METADATA`/`PKG-INFO`, Java JAR
   (`pom.xml` `<licenses>` / OSGi `Bundle-License`), Lua `.rockspec`, Ruby
   `.gemspec`.
5. **deps.dev (online, opt-in)** — `--online-licenses` looks up licences for the
   ecosystems deps.dev supports. Off by default; see the endpoint note in
   `internal/mode/license.go`. It only fills gaps: a licence an offline source
   found in the scanned tree is kept even when deps.dev reports a different one,
   since the package's own metadata is its statement and deps.dev a registry
   lookup.
6. **Full-text classifier (offline fallback)** — `license.Classify`
   (google/licensecheck) recognises a licence from its *text* rather than a
   declared identifier. It is probabilistic, so it is only ever a fallback when
   structured parsing yields nothing; deterministic results never change. Today
   it backs the Debian copyright enricher; it is reusable for any licence-bearing
   text file.

## Coverage by ecosystem

"Offline" is what a scan produces with no network; "deps.dev" is what
`--online-licenses` adds.

| Ecosystem | Offline source | deps.dev | Notes |
|---|---|---|---|
| Alpine (apk) | apk extractor | — | full |
| RHEL/SUSE/Fedora (rpm) | rpm extractor | — | full |
| Debian/Ubuntu (deb) | copyright: DEP-5 / common-licenses / classifier | — | ~99%; rare misses are pointer-less free-text with no inline licence |
| npm | installed `package.json` | ✓ | offline covers installed/container scans |
| Python (pypi) | wheel `METADATA` | ✓ | offline covers installed/container scans |
| Java (maven) | JAR `pom.xml` / `Bundle-License` | ✓ | offline = installed JARs; parent-pom-inherited licences not in the JAR |
| Ruby (gem) | `.gemspec` | ✓ | `Gemfile.lock` carries no licence |
| PHP (composer) | `composer.lock` | — | not on deps.dev — offline is the only path |
| Lua | `.rockspec` | — | not on deps.dev |
| Go | — | ✓ | no offline licence in go.mod/go.sum |
| Rust (cargo) | — | ✓ | `Cargo.lock` carries no per-dep licence |
| .NET (nuget) | — | ✓ | lockfiles/csproj carry no per-dep licence |
| Haskell | — | — | `cabal.project.freeze` carries no licence |
| R | — | — | only a lockfile extractor; no `DESCRIPTION` extractor |
| Swift | — | — | `Package.resolved` carries no licence; not on deps.dev |
| C/C++ (conan, vendored) | — | — | no licence in the scanned inputs |
| Embedded (vcpkg, CMake declares, git submodules, PlatformIO, ESP-IDF, Zephyr, Arduino, CMSIS, ModusToolbox) | — | — | manifests pin refs/versions only; none carries licence data |

## Real-world validation

Offline scans of public images (no `--online-licenses`):

| Image | Coverage |
|---|---|
| `node:20-alpine` | npm 193/193, apk 18/18 |
| `ruby:3.3` | gem 86/86, deb 451/455 |
| `python:3.12-alpine` | pip 1/1, apk 37/38 |
| `tomcat:10.1-jre21` | maven 26/29 (Apache-2.0) |

Benchmarked against syft/trivy (see `.github/workflows/sbom-compare.yml`),
offline coverage is at parity: language ecosystems and apk tie, and Debian is
within a handful of packages (ruby:3.3 overall 539/543 vs syft 540/542) now that
the copyright enricher falls back to the same kind of full-text classifier
syft/trivy use.

## Known limitations

- **Debian pointer-less free-text** — the few remaining misses are copyrights
  with no DEP-5 `License:`, no `/usr/share/common-licenses/` reference, and no
  inline licence text the classifier can match.
- **Java parent-pom inheritance** — a JAR whose licence is declared only in a
  parent pom not shipped inside the archive cannot be recovered offline. (The
  `license.Classify` fallback could be extended to a JAR's bundled LICENSE text.)
- **Dynamic manifests** — a `.gemspec`/`.rockspec` that computes its licence in
  code rather than declaring it literally yields nothing (best-effort regex).

For ecosystems with no offline source (Go, Rust, .NET, …), `--online-licenses`
fills the gap via deps.dev.

## Adding a source

Each source is one small, isolated addition — that is the point of the design:

- a **lockfile** licence: a `LicenseParser` entry on the `Ecosystem` (see
  `internal/ecosystem/composer.go`);
- an **installed-manifest** licence: a parser registered by extractor name in
  `internal/ecosystem/manifest.go`;
- an **OS copyright** scheme: an enricher like `internal/debiancopyright`.
