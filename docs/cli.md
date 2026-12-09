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
| 1 | Error, **or** a degraded scan: the SBOM was still written, but one or more plugins failed (the error message lists them; re-run with `--verbosity info` for per-plugin detail). A plugin that crashed on a crafted file, or a file over `--max-file-size`, is such a failure. A scan stopped by `--timeout` writes no SBOM |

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
  scan. When `sbom os` reads a mounted root's own metadata (`etc/os-release`,
  package databases, copyright files), symlinks are resolved *inside* that
  root: an absolute link such as `etc/os-release -> /usr/lib/os-release`
  means the image's file, never the scanning host's.
- **Reads and decompression are bounded.** Lockfiles and manifests parsed by
  kunnus are capped at 64 MiB, package databases at 256 MiB, and compressed
  package metadata is decompressed under the same bound; going over is an
  explicit, logged error, not a silently truncated parse. Files that
  extractors read are capped by `--max-file-size`.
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
filesystem root (`/` on Unix, `C:\` on Windows).

| Flag | Default | Description |
|---|---|---|
| `--target-os` | host OS | Override host auto-detection: `linux` \| `windows` \| `mac` — needed when scanning a foreign rootfs (e.g. a Linux firmware image mounted on a Mac) |

```shell
kunnus sbom os -o machine.cdx.json
kunnus sbom os /mnt/firmware --target-os linux -o firmware.cdx.json
```

## `kunnus sbom container <image-ref | tarball-path>`

Generate an SBOM for a container image, with per-layer attribution. Alias:
`kunnus sbom image`.

| Flag | Default | Description |
|---|---|---|
| `--source` | `auto` | Where to get the image: `auto` \| `remote` (registry pull) \| `tarball` (docker-save/OCI archive) \| `docker` (local daemon) |

```shell
kunnus sbom container alpine:3.20 -o alpine.cdx.json
kunnus sbom container ./image.tar -o image.cdx.json
kunnus sbom container myapp:dev --source docker
```

**Temporary files.** Scanning an image unpacks its file contents into a single
temporary file in the system temp directory (`$TMPDIR`, `%TEMP%` on Windows),
named `image-blob-*`. kunnus removes it when the scan ends — on success, on
error, and on Ctrl-C / SIGTERM. Only a hard kill (`SIGKILL`, out-of-memory
kill, power loss) or a second Ctrl-C can leave it behind; it is private to
the user who ran the scan (mode 0600) and safe to delete.

With `--source docker`, the image is first exported from the daemon as a
full `docker save` tarball in the same temp directory, named after the
image (e.g. `myapp_dev.tar…`), and deleted once it is unpacked. Pulling and
unpacking the image is not interruptible: Ctrl-C during that step takes
effect once it finishes. A hard kill during it leaves that tarball, which is
as large as the whole image, behind as well.

## `kunnus upload <sbom-file>`

Upload an SBOM file to the kunnus platform. Prints the server response to
stdout.

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--api-key` (required) | `KUNNUS_API_KEY` | | API key for the kunnus platform |
| `--sbom-version` (required) | `KUNNUS_SBOM_VERSION` | | Version the SBOM describes, e.g. the release tag |
| `--component-id` | `KUNNUS_COMPONENT_ID` | | Associate the SBOM with this platform component |
| `--product-id` | `KUNNUS_PRODUCT_ID` | | Associate the SBOM with this platform product |
| `--source` | `KUNNUS_UPLOAD_SOURCE` | detected | Where the upload comes from: `api`, `github_action`, `gitlab_ci`, `jenkins`, `other_ci`. Detected from `GITHUB_ACTIONS`, `GITLAB_CI`, `JENKINS_URL` or `CI`; `api` outside CI |
| `--url` | `KUNNUS_UPLOAD_URL` | `https://app.kunnus.tech/api/sboms/upload` | Upload endpoint |

With neither `--component-id` nor `--product-id` the SBOM is stored on its own.
Uploading the same SBOM again is not an error: the platform recognises it and
returns the existing record.

```shell
kunnus upload sbom.cdx.json --api-key "$KUNNUS_API_KEY" \
  --sbom-version v1.4.0 --component-id "$KUNNUS_COMPONENT_ID"
```

On upload errors the response body is logged at `info` level rather than
printed — re-run with `--verbosity info` to see it.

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
