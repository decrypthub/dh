# Security Policy

## Reporting a Vulnerability

If you discover a security issue in `dh`, please report it privately via the security contact listed on https://decrypthub.cn or GitHub Security Advisories instead of opening a public issue.

## Transparency Notes

- **Network destinations**: `dh` connects exclusively to the host configured via `--host` / `DECRYPTHUB_HOST` (default `https://decrypthub.cn`). During browser login (`dh auth login`), it temporarily binds a local listener on `127.0.0.1:<random-port>` solely to receive the OAuth PKCE callback.
- **Transport & redirects**: Remote requests require HTTPS (`http://` is permitted only for loopback `127.0.0.1` / `localhost` / `::1`). HTTPS → HTTP downgrade redirects are rejected, and `Authorization` / `X-API-Key` headers are stripped on cross-origin redirects.
- **Credentials & host isolation**: Issued tokens (`dhk_*`) are stored in `~/.decrypthub/credentials.json` via atomic temp files with directory mode `0700` and file mode `0600` on Unix-like systems (on Windows, access is governed by the user profile directory ACL). `DECRYPTHUB_API_KEY` is only sent to the configured default host (or explicit `--host`), never to untrusted hosts declared in project lockfiles (`decrypthub-skills.json`) or local skill manifests.
- **Browser launch safety**: `openBrowser()` strictly validates URLs and refuses non-HTTPS schemes (except loopback HTTP) and whitespace/control characters before invoking OS URL handlers.
- **Resource packing**: `dh resource publish` skips symlinks and filters out `.git`, `.env*`, `node_modules`, `credentials.json`, `.npmrc`, `.netrc`, `.git-credentials`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, and common build/cache noise before uploading.
- **Skill installation safety**: Paths with traversal, backslashes, NTFS alternate data streams (`:`), or Windows reserved device names are rejected; pre-existing symlinks inside target skill directories are never written through; static audits scan for Unicode bidi/Tag spoofing, zero-width obfuscation, credential paths, pipe-to-shell, and encoded execution.
- **Self-update**: `dh update` fetches `/cli/releases/latest.json` from the configured host, requires a valid 64-hex SHA-256 checksum (fails closed if absent), caps extracted binary size (128 MB), ignores symlink/non-regular archive entries, and writes updates via `os.CreateTemp`.
- **Checksums & provenance**: Tagged GitHub releases are built via `.github/workflows/release.yml` with `-trimpath` and `CGO_ENABLED=0`, accompanied by `checksums.txt` and GitHub build provenance attestations.
