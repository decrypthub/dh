# Changelog

## v0.3.5 (2026-12-28) — Initial Public Open-Source Release

### Security Audit & Hardening
- Removed all non-public subcommands; `dh post` is strictly read-only (`list`, `get`, `comments`).
- Prevented `DECRYPTHUB_API_KEY` and implicit requests from being sent to untrusted `host` values declared in `decrypthub-skills.json` or `.decrypthub-skill.json`.
- Enforced HTTPS for remote endpoints (allowing plaintext HTTP only for loopback `127.0.0.1` / `localhost` / `::1`) and blocked `HTTPS → HTTP` downgrade redirects.
- Validated URL schemes (`https://` or loopback `http://`) and rejected whitespace/control characters before invoking OS browser handlers in `openBrowser()`.
- Hardened `dh update`: mandatory 64-hex SHA-256 verification (fail closed), 128 MB extracted binary size cap, symlink/non-regular tar & zip entry rejection, and atomic `os.CreateTemp` replacement.
- Hardened `PackResourceDir()` to skip symlinks and exclude `credentials.json`, `.npmrc`, `.netrc`, `.git-credentials`, `id_rsa`, `id_ed25519`, `*.pem`, `*.key`, `*.p12`, and `*.pfx`.
- Hardened `ValidateSkillFilePath()` against NTFS alternate data streams (`:`) and Windows reserved device names (`CON`, `NUL`, `PRN`, `AUX`, `COM1-9`, `LPT1-9`).
- Hardened `writeSkillToTargets()` to use `filepath.Rel` and refuse writing through pre-existing symlinks inside skill directories.
- Hardened `SaveCredentials()` to write via `os.CreateTemp` and verify `0600` chmod errors on Unix-like systems.
- Added security response headers (`nosniff`, `no-store`, `no-referrer`, `CSP`) and header size limits to the localhost PKCE callback server.
- Added `sanitizeTerminalText()` to strip CSI/OSC/ESC ANSI sequences and control characters from untrusted remote strings printed to the terminal.
- Expanded static Skill security auditing (`skill_audit.go`) to catch Unicode Tags (`U+E0000`–`U+E007F`), additional credential paths, and shell command substitution downloads, plus symlink skip and 8 MB file size limit.
- Hardened `install/install.sh` and `install/install.ps1` with strict SHA-256 format checks, asset filename validation, HTTPS enforcement, and fail-closed verification.
- Pinned all GitHub Actions in `.github/workflows/` to full commit SHAs and enabled `actions/attest-build-provenance` on tagged releases.

### Features
- Cross-agent browser PKCE & headless device-code authentication with multi-account support (`dh auth`).
- Article, moment (read-only), resource, tag, and category search/reading (`dh search`, `dh article`, `dh post`, `dh resource`, `dh categories`, `dh tags`).
- Content publishing with `DRAFT`/`PRIVATE` defaults, pending revision diff workflow (`--summary` / `--direct`), local image auto-upload (`dh upload`), and collection management (`dh collection`).
- AI Skill installer supporting 14 agent directories with interactive Harness picker, static security audit, lockfile sync (`--frozen`), doctor, and self-update (`dh skill`, `dh update`).
