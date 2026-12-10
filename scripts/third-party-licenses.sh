#!/usr/bin/env bash
# ABOUTME: Collects the licence/notice files of every Go module linked into kunnus, for every release platform.
# ABOUTME: `--verify <dir> <binary>...` checks that each module a built binary records (go version -m) is covered.
set -euo pipefail

# The set of modules is taken from the build graph (`go list -deps`) of
# ./cmd/kunnus for each release GOOS/GOARCH with CGO disabled — exactly the
# packages the linker sees, so it matches `go version -m` of the binaries.
# The output is the union over all platforms: one THIRD_PARTY_LICENSES tree
# ships in every archive, package and image.
#
# Licence files are copied verbatim from each module's root in the module
# cache (the module zip carries the repository-root LICENSE for nested
# modules). No classifier is involved: what we ship is what upstream ships,
# including Apache-2.0 NOTICE files, which section 4(d) requires us to pass on.
# A module without any licence file fails the run instead of shipping an
# incomplete set.

platforms=(linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64)
license_names=(-iname 'LICEN[CS]E*' -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'PATENTS*' -o -iname 'COPYRIGHT*' -o -iname 'UNLICENSE*')

usage() {
	echo "usage: $0 <out-dir>" >&2
	echo "       $0 --verify <out-dir> <binary>..." >&2
	exit 2
}

verify() {
	local dir="$1"
	shift
	local missing=0 bin build_info
	for bin in "$@"; do
		# Capture the build info first: inside <(...) set -e cannot see a
		# failed `go version -m`, and an empty result would pass the coverage
		# check silently. Never report unchecked coverage as success.
		if ! build_info="$(go version -m "$bin")"; then
			echo "::error::${bin}: go version -m failed; licence coverage not checked" >&2
			missing=1
			continue
		fi
		if [ -z "$build_info" ]; then
			echo "::error::${bin}: go version -m reported no build info; licence coverage not checked" >&2
			missing=1
			continue
		fi
		# `dep` lines name the required module; a following `=>` line names
		# the replacement that was actually linked.
		while read -r mod ver; do
			if ! grep -qxF "${mod}@${ver}" "${dir}/MODULES.txt"; then
				echo "::error::${bin}: ${mod}@${ver} is linked but has no entry in ${dir}" >&2
				missing=1
			fi
		done < <(printf '%s\n' "$build_info" | awk '
			$1 == "=>" { print $2, $3; pending = 0; next }
			pending { print m, v; pending = 0 }
			$1 == "dep" { m = $2; v = $3; pending = 1 }
			END { if (pending) print m, v }
		')
	done
	if [ "$missing" -ne 0 ]; then
		exit 1
	fi
	if [ "$#" -eq 1 ]; then
		echo "every module linked into $1 is covered by ${dir}"
	else
		echo "every module linked into all $# binaries is covered by ${dir}"
	fi
}

collect() {
	local out="$1"
	rm -rf "$out"
	mkdir -p "$out"

	local list
	list="$(mktemp)"
	trap 'rm -f "$list"' RETURN
	local p
	for p in "${platforms[@]}"; do
		CGO_ENABLED=0 GOOS="${p%/*}" GOARCH="${p#*/}" go list -deps \
			-f '{{with .Module}}{{if not .Main}}{{with .Replace}}{{.Path}} {{.Version}} {{.Dir}}{{else}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}{{end}}' \
			./cmd/kunnus >>"$list"
	done
	sort -u -o "$list" "$list"

	local missing=0 mod ver dir dest files f
	: >"${out}/MODULES.txt"
	while read -r mod ver dir; do
		[ -n "$mod" ] || continue
		if [ -z "$dir" ] || [ ! -d "$dir" ]; then
			echo "::error::${mod}@${ver}: module source not in the module cache (run go mod download)" >&2
			missing=1
			continue
		fi
		files="$(find "$dir" -maxdepth 1 -type f \( "${license_names[@]}" \) | LC_ALL=C sort)"
		if [ -z "$files" ]; then
			echo "::error::${mod}@${ver}: no licence file at the module root" >&2
			missing=1
			continue
		fi
		dest="${out}/${mod}@${ver}"
		mkdir -p "$dest"
		while IFS= read -r f; do
			cp "$f" "$dest/"
			chmod 0644 "$dest/$(basename "$f")"
		done <<<"$files"
		echo "${mod}@${ver}" >>"${out}/MODULES.txt"
	done <"$list"

	# The Go standard library and runtime are linked into every binary too.
	local goroot gover
	goroot="$(go env GOROOT)"
	gover="$(go env GOVERSION)"
	mkdir -p "${out}/go@${gover}"
	for f in LICENSE PATENTS; do
		if [ -f "${goroot}/${f}" ]; then
			cp "${goroot}/${f}" "${out}/go@${gover}/"
			chmod 0644 "${out}/go@${gover}/${f}"
		fi
	done
	echo "go@${gover}" >>"${out}/MODULES.txt"

	if [ "$missing" -ne 0 ]; then
		exit 1
	fi

	cat >"${out}/README.txt" <<-EOF
		Third-party licences for kunnus

		kunnus is licensed under the Apache License 2.0 (see LICENSE). Its
		binaries statically link the Go modules listed in MODULES.txt; each
		module's licence and notice files are reproduced verbatim in the
		directory named <module>@<version>.

		The list is the union over all release platforms (${platforms[*]}).
		A single platform's binary links a subset; \`go version -m kunnus\`
		prints the exact list for a given binary.
	EOF
	echo "collected licences for $(wc -l <"${out}/MODULES.txt" | tr -d ' ') modules into ${out}"
}

case "${1:-}" in
--verify)
	[ "$#" -ge 3 ] || usage
	shift
	verify "$@"
	;;
"" | -*)
	usage
	;;
*)
	[ "$#" -eq 1 ] || usage
	collect "$1"
	;;
esac
