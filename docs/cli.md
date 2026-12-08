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
| 1 | Error, **or** a degraded scan: the SBOM was still written, but one or more plugins failed (the error message lists them; re-run with `--verbosity info` for per-plugin detail). `upload` has its own table under [`kunnus upload`](#kunnus-upload-sbom-file) |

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

## `kunnus upload <sbom-file>`

Upload a CycloneDX or SPDX JSON SBOM to the kunnus platform
(`POST /api/sboms/upload`). Prints the server response (JSON) to stdout.

| Flag | Env var | Default | Description |
|---|---|---|---|
| `--api-key` (required) | `KUNNUS_API_KEY` | | API key for the kunnus platform. **Set it via the env var**: a key passed as a flag is visible in process listings and shell history |
| `--component-id` | `KUNNUS_COMPONENT_ID` | | Platform component UUID to file the SBOM under. Mutually exclusive with `--product-id` |
| `--product-id` | `KUNNUS_PRODUCT_ID` | | Platform product UUID to file the SBOM under. Mutually exclusive with `--component-id` |
| `--component-version` | `KUNNUS_COMPONENT_VERSION` | from the SBOM | Version the SBOM describes. Defaults to CycloneDX `metadata.component.version`, or the version of the package an SPDX document `DESCRIBES` |
| `--source` | `KUNNUS_UPLOAD_SOURCE` | `api` | How the SBOM reached the platform: `manual_upload` \| `api` \| `github_action` \| `gitlab_ci` \| `jenkins` \| `other_ci` |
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
Nothing about the host, user or environment is added.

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
(sbom_parse_failed)`). The response body itself is logged at `info` level
rather than printed — re-run with `--verbosity info` to see it. The API key is
never logged.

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
