# CLI reference

```
kunnus [--verbosity <level>] <command> [flags] [args]
```

Operational output (logs, warnings) always goes to **stderr**; stdout carries
the SBOM payload (or the server response for `upload`), so every command is
pipe-safe. Shell completion is built in — see [Shell completion](#shell-completion).

## Global flags

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--verbosity` | `KUNNUS_VERBOSITY` | `warn` | Log level: `debug` \| `info` \| `warn` \| `error` |
| `--version` | | | Print version, commit, and build date |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Clean scan — every plugin ran without failure |
| 1 | Error, **or** a degraded scan: the SBOM was still written, but one or more plugins failed (the error message lists them; re-run with `--verbosity info` for per-plugin detail). A plugin that crashed on a crafted file, a file over `--max-file-size`, or a manifest an extractor could read only in part (a line or file past the parser's bound) is such a failure. A scan stopped by `--timeout` writes no SBOM. `upload` has its own exit-code table under [`kunnus upload`](#kunnus-upload-sbom-file) |

## Shared `sbom` flags

Accepted by all three `sbom` subcommands:

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--output`, `-o` | | stdout | Write the SBOM to a file |
| `--enable` | | | Add a scalibr plugin by name (repeatable) |
| `--disable` | | | Remove a scalibr plugin by name (repeatable) |
| `--online-licenses` | | off | Look up component licences via deps.dev — the only scan feature that uses the network |
| `--component-id` | `KUNNUS_COMPONENT_ID` | | Stable component identity; scans sharing an id + version reuse one `serialNumber` (a document series — see [serial-numbers.md](serial-numbers.md)) |
| `--component-version` | `KUNNUS_COMPONENT_VERSION` | | Component version, for the SBOM root component and the serial-number series |
| `--author` | `KUNNUS_AUTHOR` | Kunnus, with a warning | SBOM author — the entity running the scan, as `"Name"` or `"Name <email>"`; lands in `metadata.authors` and `metadata.manufacturer` |
| `--serial-number` | `KUNNUS_SERIAL_NUMBER` | derived | Explicit `serialNumber` (UUID, bare or `urn:uuid:` form); overrides derivation from `--component-id` |
| `--timeout` | `KUNNUS_TIMEOUT` | `30m` | Abort planning and scanning after this long (Go duration: `90s`, `45m`, `2h`), including a registry pull and `--online-licenses` lookups; exits 1 without writing an SBOM. `0` disables |
| `--max-file-size` | `KUNNUS_MAX_FILE_SIZE` | `512MiB` | Largest file an extractor may read (bytes, or with a `KiB`/`MiB`/`GiB` suffix). A larger file is not read; it is logged and counted as that plugin's failure (exit 1, SBOM still written). `0` disables |

Output format is always CycloneDX 1.6 (BSI TR-03183-2 conformant). Every SBOM
records its generation context in `metadata.lifecycles`: `pre-build` for
`repo` (source analysis), `post-build` for `os` and `container`
(built-artifact analysis). Pass `--author` to record your organization as the
SBOM author (CISA's SBOM Author element is the entity *operating* the tool);
unset, the document carries the Kunnus identity and the CLI warns that you are
shipping a placeholder author. Without
identity flags each run gets a fresh random `serialNumber`; supply
`--component-id` (or scan a container registry reference, which carries its
own identity) to make rescans form a stable document series —
[serial-numbers.md](serial-numbers.md) has the full story.

## Robustness against untrusted input

Everything kunnus scans — lockfiles, manifests, package databases, binaries,
container layers — is treated as attacker-controllable. The scanner is built so
that a crafted input costs at most the data in that input, never the scan:

- **Crashes are contained.** Every extractor and enricher (kunnus's own and
  scalibr's) runs behind a panic guard: a parser that crashes on one file is
  reported as a failed plugin — exit code 1, warning naming the plugin and the
  file path, SBOM still written with everything else. The planning-time
  lockfile, licence and package-database parsers are guarded the same way.
  Log lines and errors name the plugin and path, never the file's contents.
- **Only regular files inside the scan root are read.** Symlinks, FIFOs,
  sockets and devices found while walking a source tree are skipped (as
  scalibr's own walk does), so a committed `package-lock.json -> /dev/zero`
  or a FIFO in an unpacked firmware tree cannot exhaust memory or hang the
  scan. Every read of a scanned root, by kunnus and by the extractors alike,
  resolves symlinks *inside* that root: in a mounted firmware image an
  absolute link such as `etc/os-release -> /usr/lib/os-release` means the
  image's file, never the scanning host's, so packages are attributed to the
  image's own distribution.
- **Reads and decompression are bounded.** Lockfiles and manifests parsed by
  kunnus are capped at 64 MiB, package databases at 256 MiB, and compressed
  package metadata is decompressed under the same bound; going over is an
  explicit, logged error, not a silently truncated parse. Files that
  extractors read are capped by `--max-file-size`.
- **Truncation fails the plugin.** When an extractor cannot read a manifest
  in full — a line longer than the parser's line bound, or a file past its
  size bound — the extractor is reported as a failed plugin: exit code 1,
  warning naming the plugin and the file path, SBOM still written. Only line
  and statement formats keep entries that were complete before the cut.
  Whole-document formats (such as YAML, JSON, and `.gitmodules`) emit no
  entries from that file when the read fails. An attacker-padded manifest
  therefore cannot hide the entries below the padding behind a clean exit code.
- **Scans end.** `--timeout` (default 30 minutes) bounds the whole scan,
  including network steps. Raise it for very large images; `0` turns it off.

Known limits: a Go stack overflow (deeply nested input to a recursive decoder)
cannot be recovered in-process and is addressed by keeping the Go toolchain
current; a panic on a decompression library's internal goroutine is likewise
outside the guard. Crashes, hangs and memory exhaustion from crafted inputs
remain in scope for [security reports](../SECURITY.md).

## `kunnus sbom repo [path]`

Generate an SBOM for a source-code repository. `path` defaults to `.`.

| Flag | Default | Description |
|---|---|---|
| `--ecosystem` | auto-detect | Restrict to specific ecosystems (repeatable; e.g. `npm`, `dotnet`, `python`) |

```shell
kunnus sbom repo                                   # scan the current directory
kunnus sbom repo ~/src/firmware -o firmware.cdx.json
kunnus sbom repo --ecosystem npm --ecosystem python
```

## `kunnus sbom os [path]`

Generate an SBOM for an OS or firmware filesystem. `path` defaults to the
filesystem root (`/` on Unix, `%SystemDrive%\` on Windows — normally `C:\`,
falling back to `C:\` when the variable is unset).

| Flag | Default | Description |
|---|---|---|
| `--target-os` | host OS | Override host auto-detection: `linux` \| `windows` \| `mac` — needed when scanning a foreign rootfs (e.g. a Linux firmware image mounted on a Mac) |

```shell
kunnus sbom os -o machine.cdx.json
kunnus sbom os /mnt/firmware --target-os linux -o firmware.cdx.json
```

**What an OS scan covers.** Two extractor sets run together:

- the OS package databases for the target OS (dpkg, apk, rpm, … on Linux —
  narrowed to the distro detected at the root; chocolatey, winget and the
  registry/DISM packages on Windows; Homebrew, MacPorts and app bundles on
  macOS), plus the binary classifier for well-known non-packaged ELF binaries;
- the **installed-language extractors** — the same set `sbom container` runs:
  Go binaries (`go/binary`, from embedded build info), Rust binaries built with
  `cargo auditable` (`rust/cargoauditable`), Java archives (`java/archive`),
  Python dist-info/egg-info (`python/wheelegg`), installed npm packages
  (`javascript/packagejson`), Ruby gemspecs (`ruby/gemspec`) and, on Windows
  targets, .NET assemblies (`dotnet/pe`). Software installed outside the
  package manager (`/usr/local/bin`, `/opt`, vendor directories) therefore
  appears in the SBOM. Drop any of them with `--disable`, e.g.
  `--disable go/binary`. A component can then appear both as an OS package and
  as a language package (e.g. `python3-requests` as `pkg:deb/...` and as
  `pkg:pypi/requests` from `dist-packages`); both are listed — only
  `pkg:generic` twins of OS-managed binaries are suppressed.

When the scan root is the live filesystem root (`/`), the kernel
pseudo-filesystems `/proc`, `/sys` and `/dev` are not walked. An extracted
firmware or chroot root is walked in full. A host mounted into a container
(`docker run -v /:/host … sbom os /host`) is not the live root, so its
`/host/proc`, `/host/sys` and `/host/dev` are walked like any other
directory — scan `/` directly, or expect a slower walk over the host's live
pseudo-filesystems.

The root component of the SBOM is the operating system. On Linux it is named
and versioned from the root's `etc/os-release` (`ID` and `VERSION_ID`, e.g.
`debian` / `12.5`); a root without one (bare extracted firmware) falls back to
the directory's name — no distro version is detected, so the emitted root
version is backfilled with the kunnus build version and marked
`kunnus:version-backfilled=true` (an explicit `--component-version` is used
as-is, without the marker).

The Windows registry and DISM extractors (`windows/ospackages`,
`windows/regosversion`, `windows/regpatchlevel`, `windows/dismpatch`) query the
*running* system rather than files under the root. They run only when the scan
root is the live system drive of the Windows host kunnus runs on (`C:\`, or
`%SystemDrive%`); for any other root (a mounted disk, an offline image) they are
skipped with a warning, and the file-based extractors still run. This drop is
by name, so it also applies to `--target-os windows` scans from Linux or macOS
builds, where the non-Windows stand-ins of those extractors would otherwise
be kept and fail at scan time with "only supported on Windows".

On a live Windows host the running OS itself is a component, named after its
release (`windows_server_2022`, `windows_10:22H2`) and versioned with the full
build (`10.0.20348.2322`). Its CPE is NVD's form for that release —
`cpe:2.3:o:microsoft:windows_server_2022:10.0.20348.2322:*:*:*:*:*:*:*`, with
a feature release joined into the product (`windows_server_2022_23h2`,
`windows_10_22h2`) — so Windows advisories filed against a build range match
it. A build scalibr cannot name (`unknownWindows`) gets no CPE rather than a
guessed one.

Reading every executable needs read permission: a non-root scan of `/` can
report `go/binary` / `rust/cargoauditable` plugin failures (exit code 1, SBOM
still written) for unreadable files such as setuid helpers. Run as root for a
complete host SBOM, or accept the documented gap.

## `kunnus sbom container <image-ref | tarball-path>`

Generate an SBOM for a container image, with per-layer attribution. Alias:
`kunnus sbom image`.

| Flag | Default | Description |
|---|---|---|
| `--source` | `auto` | Where to get the image: `auto` \| `remote` (registry pull) \| `tarball` (docker-save/OCI archive) \| `docker` (local daemon) |
| `--insecure-registry` | off | Allow a registry pull over plaintext http. Without it every registry — including `localhost`, loopback and private-network (RFC 1918) hosts, which the underlying library would otherwise contact over http — is reached over **https only** |
| `--require-digest` | off | Refuse a registry reference that is not pinned by digest (`name@sha256:…`). A tag is mutable; a digest makes the pull verify that the manifest is exactly the one named. Tarball and docker sources are local and unaffected |

```shell
kunnus sbom container alpine:3.20 -o alpine.cdx.json
kunnus sbom container ./image.tar -o image.cdx.json
kunnus sbom container myapp:dev --source docker
kunnus sbom container ghcr.io/acme/app@sha256:<digest> --require-digest
kunnus sbom container 10.0.0.5:5000/app:dev --insecure-registry   # plaintext registry, explicit opt-in
```

For a tarball, the SBOM's root component is named after the file's base name
(`image.tar`), never the local path you typed. For registry and docker
references the reference itself is the name.

**Temporary files.** Each kunnus run creates a private directory `kunnus-*` in
the system temp directory (`$TMPDIR`, `%TMP%`/`%TEMP%` on Windows) and puts
every temporary file of the run inside it. Scanning an image unpacks its file
contents into one of them, named `image-blob-*`. With `--source docker`, the
image is first exported from the daemon as a full `docker save` tarball there
too, named after the image (e.g. `myapp_dev.tar…`), which is as large as the
whole image.

kunnus removes the directory, with everything in it, when the run ends: on
success, on error, on `--timeout`, and on Ctrl-C / SIGTERM, including while an
image is still being pulled or unpacked. Only a hard kill (`SIGKILL`,
out-of-memory kill, power loss) or a second Ctrl-C can leave it behind. It is
private to the user who ran the scan and safe to delete. On Windows, a file
that is still being written at the moment of a timeout or Ctrl-C cannot be
deleted and may remain.

## `kunnus upload <sbom-file>`

Upload a CycloneDX or SPDX JSON SBOM to the kunnus platform
(`POST /api/sboms/upload`). Prints the server response (JSON) to stdout.

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--api-key` (required) | `KUNNUS_API_KEY` | | API key for the kunnus platform. **Set it via the env var**: a key passed as a flag is visible in process listings and shell history |
| `--component-id` | `KUNNUS_COMPONENT_ID` | | Platform component UUID to file the SBOM under. Mutually exclusive with `--product-id` |
| `--product-id` | `KUNNUS_PRODUCT_ID` | | Platform product UUID to file the SBOM under. Mutually exclusive with `--component-id` |
| `--component-version` | `KUNNUS_COMPONENT_VERSION` | from the SBOM | Version the SBOM describes. Defaults to CycloneDX `metadata.component.version`, or the version of the package an SPDX document `DESCRIBES` |
| `--source` | `KUNNUS_UPLOAD_SOURCE` | detected | How the SBOM reached the platform: `manual_upload` \| `api` \| `github_action` \| `gitlab_ci` \| `jenkins` \| `other_ci`. When unset, it is detected from the CI system: `GITHUB_ACTIONS=true` → `github_action`, `GITLAB_CI=true` → `gitlab_ci`, `JENKINS_URL` set → `jenkins`, `CI` set to anything but `false`/`0` → `other_ci`, otherwise `api`. In a container, pass the variable through (`docker run -e GITHUB_ACTIONS …`) |
| `--timeout` | `KUNNUS_UPLOAD_TIMEOUT` | `5m` | Abort the upload after this long (Go duration, e.g. `90s`) |
| `--url` | `KUNNUS_UPLOAD_URL` | `https://app.kunnus.tech/api/sboms/upload` | Upload endpoint |
| `--insecure-http` | | off | Allow a plain-`http` `--url` to a non-loopback host. Sends the key unencrypted; kunnus warns on every use |

```shell
export KUNNUS_API_KEY=...   # never on the command line
kunnus upload sbom.cdx.json --component-id 3f2b8c1e-5d4a-4f6b-9c0e-1a2b3c4d5e6f
```

`KUNNUS_COMPONENT_ID` and `KUNNUS_COMPONENT_VERSION` are shared with the `sbom`
commands. For `upload` the id must be the **platform** component UUID; using
that UUID for `sbom --component-id` too keeps one variable for both.

**What is checked before anything is sent.** The file must be a regular file of
at most 50 MiB that parses as CycloneDX JSON (`bomFormat: "CycloneDX"`) or SPDX
2.x JSON (`spdxVersion: "SPDX-…"`); ids must be UUIDs, not both given; the
source must be one of the values above; and a version must be known. A
CycloneDX root version that merely repeats the version of the kunnus build that
generated the SBOM — what `kunnus sbom` fills in without `--component-version` —
does not count: pass `--component-version` in that case. Any failure exits 1
without contacting the platform.

**What is transmitted.** Exactly one `multipart/form-data` request with the
SBOM file (field `file`, original file name), `version`, `source`, and
`componentId` or `productId` if given — plus the `Authorization: Bearer` header.
Nothing about the host, user or environment is added: source detection reads
the CI variables above, but only the resulting label is sent.

**Transport.** HTTPS only: a plain-`http` URL is refused unless the host is
loopback (`localhost`, `127.0.0.0/8`, `::1` — for local testing) or
`--insecure-http` is set. Redirects are followed only within the same scheme,
host and port, so the key never follows a redirect elsewhere or onto plain
http. The response body read is capped at 1 MiB.

**Exit codes.**

| Code | Meaning |
|---|---|
| 0 | Uploaded. The platform answered `201` (new SBOM) or `200` (it already had this exact SBOM — `"isNew": false`) |
| 1 | Local validation failed (nothing sent), the request failed or timed out, or the platform answered with an error status |

On an error status, stderr carries the HTTP status and the platform's error
code when it sends one (e.g. `upload failed: 422 Unprocessable Entity
(sbom_parse_failed)`). The platform answers errors as RFC 9457 problem
details; the code is the last segment of the problem's `type`
(`https://kunnus.tech/problems/sbom_parse_failed`), and a problem of type
`about:blank` has none. The response body itself is logged at `info` level
rather than printed — re-run with `--verbosity info` to see it. kunnus never
logs the configured API key itself, but at `info`/`debug` verbosity the
diagnostic output includes server response bodies, which can contain
sensitive data if an upstream service echoes request values.

## Shell completion

**Homebrew, `.deb` and `.rpm` installs need no setup** — they drop bash, zsh and
fish completions into the standard directories, active in the next shell. The
rest of this section is for the tarball, `go install`, and powershell.

`kunnus completion <shell>` prints a completion script for `bash`, `zsh`,
`fish`, or `pwsh`. Install it once per shell:

```shell
# zsh — add to ~/.zshrc
source <(kunnus completion zsh)

# bash — add to ~/.bashrc
source <(kunnus completion bash)

# fish — one-off, picked up automatically from then on
kunnus completion fish > ~/.config/fish/completions/kunnus.fish

# powershell — add to $PROFILE
kunnus completion pwsh | Out-String | Invoke-Expression
```

Sourcing on every shell start costs a `kunnus` exec. To pay it once, write the
script to a file and source that instead, regenerating it when you upgrade:

```shell
kunnus completion zsh > ~/.kunnus-completion.zsh   # then: source ~/.kunnus-completion.zsh
```

The script holds no knowledge of kunnus itself — on TAB it re-runs the binary
with the words typed so far, so completion always matches the installed
version. Subcommands, their aliases (`sbom image` as well as `sbom container`),
and flags all complete, each shown with the description from `--help`. Where a
command takes a path rather than a subcommand — `sbom repo`, `sbom os`,
`sbom container` with a tarball, `upload` — kunnus offers nothing so the shell
falls back to its own file completion.

Two caveats. The powershell script takes its command name from the filename it
is saved under, so save it as `kunnus.ps1` if you write it to disk rather than
piping it to `Invoke-Expression`. And on macOS, bash completion needs the
`bash-completion` package (`brew install bash-completion`) — zsh, the default
shell, needs nothing extra.
