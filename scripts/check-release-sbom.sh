#!/usr/bin/env bash
# ABOUTME: Sanity-checks a release SBOM before it is signed and published: CycloneDX 1.6, no test fixtures,
# ABOUTME: and the Go standard library plus kunnus main module (binary SBOMs) or the root component (source SBOM).
set -euo pipefail

# usage: check-release-sbom.sh source <sbom.cdx.json>
#        check-release-sbom.sh binary <sbom.cdx.json> [<binary>]
#
# A release SBOM describes the shipped product. The checks catch the ways it
# has gone wrong before or could silently go wrong:
#   * test fixtures under testdata/ leaking in as components (A1-12: 301 of
#     448 components of the v1.2.1 SBOM were fixtures);
#   * the go/binary extractor not running, which leaves a near-empty SBOM,
#     or missing modules: given the binary, every module `go version -m`
#     reports as linked must be a component;
#   * the standard library missing from a binary SBOM — it is linked into
#     every binary and carries its own advisories. Only binary SBOMs are
#     checked: the go/binary extractor reads the toolchain from the build info
#     (pkg:golang/go), while a source tree's go/toolchain directive is only a
#     minimum version, so scalibr's go.mod extractor leaves the stdlib out.

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ] || { [ "$1" != source ] && [ "$1" != binary ]; } ||
	{ [ "$1" = source ] && [ "$#" -ne 2 ]; }; then
	echo "usage: $0 source <sbom.cdx.json>" >&2
	echo "       $0 binary <sbom.cdx.json> [<binary>]" >&2
	exit 2
fi
kind="$1"
sbom="$2"
binary="${3:-}"
main_module='github.com/think-ahead/kunnus-scanner'
fail=0

error() {
	echo "::error file=${sbom}::$*" >&2
	fail=1
}

if ! jq -e . "$sbom" >/dev/null 2>&1; then
	echo "::error file=${sbom}::not a JSON document" >&2
	exit 1
fi

spec=$(jq -r '.specVersion // empty' "$sbom")
[ "$spec" = "1.6" ] || error "specVersion is '${spec}', want 1.6"

# Every place a component records where it was found: the BSI filename
# property and CycloneDX evidence occurrences, for nested components too.
fixtures=$(jq -r '
	[.. | objects | select(has("bom-ref") and (has("purl") or has("name")))
	 | ((.properties // [])[] | select(.name == "bsi:component:filename") | .value),
	   ((.evidence.occurrences // [])[] | .location)]
	| map(select(test("(^|/)testdata/"))) | unique | .[]' "$sbom")
if [ -n "$fixtures" ]; then
	error "components found under testdata/: $(echo "$fixtures" | head -5 | tr '\n' ' ')"
fi

count=$(jq '[.components[]?] | length' "$sbom")
case "$kind" in
source)
	name=$(jq -r '.metadata.component.name // empty' "$sbom")
	[ "$name" = "kunnus-scanner" ] || error "root component is '${name}', want kunnus-scanner"
	;;
binary)
	jq -e '[.components[]? | select((.purl // "") | test("^pkg:golang/go@"))] | length > 0' "$sbom" >/dev/null ||
		error "no Go standard library component (pkg:golang/go from the binary's build info)"
	jq -e --arg m "pkg:golang/${main_module}@" \
		'[.components[]? | select((.purl // "") | startswith($m))] | length > 0' "$sbom" >/dev/null ||
		error "main module ${main_module} not found (did the go/binary extractor run?)"
	# The binaries link 140+ modules; a handful means the extractor failed.
	[ "$count" -ge 50 ] || error "only ${count} components; expected the linked module list"
	if [ -n "$binary" ]; then
		# Run go version -m into a variable first: inside <(...) set -e cannot
		# see it fail, and an empty list would pass the comparison silently.
		if ! build_info=$(go version -m "$binary"); then
			error "go version -m ${binary} failed; cannot compare the linked modules"
		elif [ -z "$build_info" ]; then
			error "go version -m ${binary} reported no build info; cannot compare the linked modules"
		else
			# A dep line followed by "=>" is a replaced module: the binary
			# links the replacement path, so only the "=>" path counts. A dep
			# is held until the next line shows whether it was replaced, so
			# consecutive dep lines and a dep on the last line are all printed.
			missing=$(comm -23 \
				<(printf '%s\n' "$build_info" | awk '
					$1 == "=>"  { print $2; pending = 0; next }
					pending     { print dep; pending = 0 }
					$1 == "dep" { dep = $2; pending = 1 }
					END         { if (pending) print dep }' | LC_ALL=C sort -u) \
				<(jq -r '.components[]? | .name' "$sbom" | LC_ALL=C sort -u))
			if [ -n "$missing" ]; then
				error "modules linked into ${binary} but missing from the SBOM: $(echo "$missing" | tr '\n' ' ')"
			fi
		fi
	fi
	;;
esac

if [ "$fail" -ne 0 ]; then
	exit 1
fi
echo "${sbom}: ${kind} SBOM ok (${count} components)"
