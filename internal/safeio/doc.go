// ABOUTME: Package documentation for safeio, including the one table of every read limit kunnus enforces.
// ABOUTME: Each limit is listed with its constant, value and the reason it is set where it is.

// Package safeio holds the readers kunnus uses on untrusted scan input:
// size-bounded reads that fail with a *TooLargeError instead of truncating,
// bounded zstd decoding, bounded line scanning, and the root-confined scan
// filesystem (RootFS).
//
// # Read limits
//
// Every limit below is a ceiling against crafted input, not a target: real
// files sit far below each one. Exceeding a limit is an explicit failure
// (an extractor returns the error, so scalibr records a plugin failure and the
// CLI exits 1 with the SBOM written), never a silently parsed prefix, unless
// the entry says otherwise. Only --max-file-size is user-tunable; the rest are
// constants. Keep this table in step when adding or changing a limit.
//
// Whole scan:
//
//	--max-file-size (command.defaultMaxFileSize)  512 MiB  per file any scalibr or kunnus extractor selects; above the
//	                                                       largest legitimate inputs (fat JARs, static binaries), below a
//	                                                       crafted multi-GiB file; KUNNUS_MAX_FILE_SIZE, 0 disables
//	container.maxFileBytes                        1 GiB    per file when scalibr unpacks an image layer; mirrors scalibr's
//	                                                       default
//
// Shared bounds (this package):
//
//	MaxManifestBytes                              64 MiB   one lockfile, manifest or small metadata file; the largest real
//	                                                       lockfiles (monorepo package-lock.json) are tens of MiB
//	MaxPackageDBBytes                             256 MiB  a whole package database or decompressed manifest held in memory
//	                                                       (apk installed, chisel manifest, git index); full distros are
//	                                                       tens of MiB at most
//	MaxLineBytes                                  1 MiB    one line through NewLineScanner, replacing bufio's silent 64 KiB
//	                                                       default
//
// Package databases (ownership):
//
//	ownership.maxRPMDBBytes                       1 GiB    the rpm database copied to a temp file for go-rpmdb, which opens
//	                                                       by path; a full Fedora workstation is under 200 MiB
//	ownership.maxRecordBytes                      1 MiB    one dpkg .list line or jsonwall record
//
// Language manifests (ecosystem):
//
//	ecosystem.maxJarBytes                         64 MiB   one JAR opened for its embedded manifests
//	ecosystem.maxJarEntryBytes                    1 MiB    one pom.xml / MANIFEST.MF inside a JAR, after decompression
//
// Embedded C/C++ manifests (one file each):
//
//	cmakedecl.maxSourceBytes                      4 MiB    a CMake source file; a statement format, so declares complete
//	                                                       before the cut are kept alongside the error
//	vcpkg / zephyr / espidf maxManifestBytes,     4 MiB    vcpkg.json, west.yml, dependencies.lock / idf_component.yml
//	  espidf.maxFileBytes
//	gitsubmodule.maxManifestBytes                 1 MiB    .gitmodules (the .git/index read uses MaxPackageDBBytes)
//	arduino / cmsis maxFileBytes,                 1 MiB    library.properties, sketch.yaml, *.csolution.yml, platformio.ini
//	  platformio.maxConfigBytes
//	platformio.maxLineBytes                       64 KiB   one line of platformio.ini
//	modustoolbox.maxLineBytes                     64 KiB   the whole read of a .mtb file while looking for its manifest line
//
// OS metadata:
//
//	osfamily.maxOSReleaseLineBytes                1 MiB    one line of etc/os-release (the file itself uses MaxManifestBytes)
//	debiancopyright.maxCopyrightBytes             1 MiB    one usr/share/doc/<pkg>/copyright; files inlining the GPL run tens
//	                                                       of KB; a larger file is skipped with a warning
//
// Deliberate prefix reads (the exceptions to "never truncate"):
//
//	binclass.maxScanBytes                         200 MiB  the prefix of a matched binary searched for a version string; a
//	                                                       file cut here gets no digest (a prefix hash would be wrong) and
//	                                                       keeps its unknown-hash marker
//	upload.MaxResponseBytes                       1 MiB    the platform's HTTP response body, read for an error message
//
// Upload (not scan input, but bounded the same way):
//
//	upload.MaxSBOMBytes                           50 MiB   an SBOM file read for upload; rejected by its stat size, and one
//	                                                       byte past the cap is read so a file that grew is rejected too
package safeio
