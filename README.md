# DecryptHub CLI (`dh`)

[![CI](https://github.com/decrypthub/dh/actions/workflows/ci.yml/badge.svg)](https://github.com/decrypthub/dh/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/decrypthub/dh)](https://github.com/decrypthub/dh/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

[English](./README.md) · [简体中文](./README.zh.md)

Official open-source CLI for [DecryptHub](https://decrypthub.cn) — cross-agent authentication, article/moment/resource search, publishing, image upload, and AI Skill installation with static security auditing.

## Why You Can Audit & Trust `dh`

- **Minimal attack surface**: Go standard library + **1 direct dependency** (`golang.org/x/sys`, used only for raw TTY control in the interactive Harness picker).
- **Zero telemetry**: Connects exclusively to the configured DecryptHub host (`https://decrypthub.cn` by default) and `127.0.0.1` during local PKCE OAuth callbacks.
- **Reproducible, attested releases**: Tagged releases are compiled by GitHub Actions (pinned to commit SHAs) with `CGO_ENABLED=0 -trimpath`, accompanied by `checksums.txt`, `latest.json`, and GitHub build provenance attestations.
- **Read-only moments**: `dh post` only exposes read-only endpoints (`list`, `get`, `comments`). No hidden subcommands.

## Installation

### 1. From Source (`go install`)

```sh
go install github.com/decrypthub/dh/cmd/dh@latest
```

Or clone and build locally:

```sh
git clone https://github.com/decrypthub/dh.git
cd dh
go build -trimpath -o dh ./cmd/dh
```

### 2. GitHub Releases (Verified Binary)

Download the archive for your OS/arch and `checksums.txt` from [Releases](https://github.com/decrypthub/dh/releases), then verify:

```sh
# SHA-256 checksum
sha256sum -c --ignore-missing checksums.txt

# Optional: verify GitHub build provenance attestation
gh attestation verify dh_<version>_<os>_<arch>.tar.gz --repo decrypthub/dh
```

### 3. One-line Installer

Inspect the scripts first in [`install/`](./install/) if you prefer:

- **macOS / Linux**:
  ```sh
  curl -fsSL https://decrypthub.cn/install.sh | bash
  ```
- **Windows (PowerShell)**:
  ```powershell
  irm https://decrypthub.cn/install.ps1 | iex
  ```

Both installers verify SHA-256 checksums and fail closed if the checksum tool or valid 64-hex digest is missing.

### Installer Environment Variables

| Variable | Description |
| --- | --- |
| `DECRYPTHUB_HOST` | Override server origin (default `https://decrypthub.cn`; HTTPS required except loopback) |
| `DECRYPTHUB_INSTALL_DIR` | Override binary install directory (default `~/.decrypthub/bin`) |
| `DH_NO_SKILL=1` | Install only the `dh` binary without installing the official `decrypthub-research` AI Skill |

## Quick Start

```sh
# Sign in once via browser PKCE (credentials shared across local AI agents)
dh auth login

# Headless / SSH / container sign-in with device code
dh auth login --device

# Or use an existing API key via stdin / environment variable
echo "$DECRYPTHUB_API_KEY" | dh auth login --with-token

# Multi-account management
dh auth status
dh auth list
dh auth switch <handle>
dh auth logout [handle|--all]

# Search and read
dh search "frida" --limit 5
dh article get <slug-or-id>
dh post list --q "CVE" --limit 10          # read-only
dh post get <postID>
dh post comments <postID>

# AI Skills (14 mainstream agent directories supported)
dh skill agents --all
dh skill inspect <slug>[@version]          # inspect files & security audit before installing
dh skill install <slug>[@version]
dh skill install --official
dh skill audit                             # audit all locally installed Skills
dh skill sync --frozen                     # strict SHA-256 lockfile verification
dh skill check
dh skill update --all
dh skill doctor

# Publish and manage your own content (defaults to DRAFT + PRIVATE)
dh article create --title "Title" --file ./article.md --status DRAFT --visibility PRIVATE
dh article update <articleID> --file ./article.md --summary "Update notes"
dh article publish <articleID> --visibility PUBLIC
dh upload ./fig1.png ./fig2.jpg
dh resource publish ./my-skill --title "My Skill" --version 1.0.0 --kind SKILL
dh collection list
```

Every command supports `--json` for scripting and AI agent integration. Use `--account <handle>` (or `DECRYPTHUB_ACCOUNT`) to run a single command as another logged-in account.

## Environment Variables

| Variable | Description |
| --- | --- |
| `DECRYPTHUB_HOST` | Default DecryptHub host URL (`https://decrypthub.cn`) |
| `DECRYPTHUB_CONFIG_DIR` | Override config/credentials directory (`~/.decrypthub`) |
| `DECRYPTHUB_API_KEY` | Pass an API key directly without storing it on disk |
| `DECRYPTHUB_ACCOUNT` | Temporarily select a logged-in account handle |
| `NO_COLOR` | Disable ANSI colors in interactive prompts |

## Security & Behavior Notes

- **HTTPS enforcement**: Remote endpoints require `https://` (`http://` is allowed only for loopback `127.0.0.1` / `localhost` / `::1`). HTTPS → HTTP downgrade redirects are blocked, and `Authorization` / `X-API-Key` headers are stripped on cross-origin redirects.
- **Host isolation for lockfiles/manifests**: `dh skill sync` and `dh skill check` refuse to silently contact an untrusted `host` declared in `decrypthub-skills.json` or `.decrypthub-skill.json` unless you explicitly pass `--host`.
- **Local credential storage**: Tokens (`dhk_*`) are written atomically via temp file to `~/.decrypthub/credentials.json` with `0700` dir / `0600` file permissions on Unix-like systems. On Windows, access is protected by the user profile directory ACL.
- **Local image auto-upload**: `dh article create/update` automatically uploads local images referenced in Markdown/HTML (magic-byte validated: JPEG/PNG/WebP/GIF, ≤ 5 MB) and replaces paths with CDN URLs. Pass `--no-upload-images` to disable this behavior when handling sensitive drafts.
- **Resource packing**: `dh resource publish` skips symlinks and excludes `.git`, `node_modules`, `.env*`, `credentials.json`, `.npmrc`, `.netrc`, `.git-credentials`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*.p12`, and `*.pfx`.
- **Note on auditing the official Skill**: `skills/decrypthub-research/SKILL.md` documents the `curl | bash` installer command and `~/.decrypthub/credentials.json` path; running `dh skill audit` manually will flag those reference strings under its static rules. This is expected behavior of the heuristic scanner.

See [SECURITY.md](./SECURITY.md) for vulnerability reporting and full transparency details, and [CHANGELOG.md](./CHANGELOG.md) for release history.

## License

[MIT](./LICENSE)
