#!/usr/bin/env bash
set -euo pipefail

ORIGIN="${DECRYPTHUB_HOST:-https://decrypthub.cn}"
ORIGIN="${ORIGIN%/}"
INSTALL_DIR="${DECRYPTHUB_INSTALL_DIR:-$HOME/.decrypthub/bin}"

info() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m!\033[0m %s\n' "$*" >&2; }
fail() { printf '\033[1;31m✗\033[0m %s\n' "$*" >&2; exit 1; }

detect_os() {
  case "$(uname -s)" in
    Linux*)  echo "linux" ;;
    Darwin*) echo "darwin" ;;
    *)       fail "Unsupported OS: $(uname -s). On Windows, run: irm ${ORIGIN}/install.ps1 | iex" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)   echo "amd64" ;;
    arm64|aarch64)  echo "arm64" ;;
    *)              fail "Unsupported architecture: $(uname -m)" ;;
  esac
}

fetch() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO- "$1"
  else
    fail "curl or wget is required."
  fi
}

download() {
  if command -v curl >/dev/null 2>&1; then
    curl -fSL "$1" -o "$2"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$2" "$1"
  else
    fail "curl or wget is required."
  fi
}

verify_sha256() {
  local file="$1" expected="$2" actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  elif [ "${DH_SKIP_CHECKSUM:-0}" = "1" ]; then
    warn "sha256sum/shasum not found; skipping checksum verification because DH_SKIP_CHECKSUM=1."
    return 0
  else
    fail "sha256sum or shasum is required to verify the download (set DH_SKIP_CHECKSUM=1 to bypass)."
  fi
  if [ "$actual" != "$expected" ]; then
    fail "Checksum mismatch for ${file}: expected ${expected}, got ${actual}"
  fi
}

OS="$(detect_os)"
ARCH="$(detect_arch)"
SUFFIX="_${OS}_${ARCH}.tar.gz"

info "Installing DecryptHub CLI (dh) for ${OS}/${ARCH} from ${ORIGIN}..."
CHECKSUMS="$(fetch "${ORIGIN}/cli/releases/checksums.txt")" || fail "Failed to fetch release checksums from ${ORIGIN}/cli/releases/checksums.txt"

MATCH="$(printf '%s\n' "$CHECKSUMS" | awk -v suf="$SUFFIX" 'substr($2, length($2)-length(suf)+1)==suf {print $1 " " $2; exit}')"
[ -n "$MATCH" ] || fail "No release asset found matching *${SUFFIX}"

EXPECTED_SHA="${MATCH%% *}"
ASSET_NAME="${MATCH#* }"

if ! printf '%s' "$EXPECTED_SHA" | grep -Eq '^[0-9a-fA-F]{64}$'; then
  fail "Invalid SHA-256 digest in checksums.txt: ${EXPECTED_SHA}"
fi
if ! printf '%s' "$ASSET_NAME" | grep -Eq '^[A-Za-z0-9._-]+$' || printf '%s' "$ASSET_NAME" | grep -Fq '..'; then
  fail "Invalid release asset filename in checksums.txt: ${ASSET_NAME}"
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

ARCHIVE="${TMP_DIR}/${ASSET_NAME}"
download "${ORIGIN}/cli/releases/${ASSET_NAME}" "$ARCHIVE"
verify_sha256 "$ARCHIVE" "$EXPECTED_SHA"

tar -xzf "$ARCHIVE" -C "$TMP_DIR"
[ -f "${TMP_DIR}/dh" ] || fail "Archive did not contain dh binary"

mkdir -p "$INSTALL_DIR"
mv "${TMP_DIR}/dh" "${INSTALL_DIR}/dh"
chmod 0755 "${INSTALL_DIR}/dh"
ln -sf "${INSTALL_DIR}/dh" "${INSTALL_DIR}/decrypthub"

add_path_line() {
  local rc="$1"
  local line='export PATH="$HOME/.decrypthub/bin:$PATH"'
  [ -f "$rc" ] || return 0
  if ! grep -Fq '.decrypthub/bin' "$rc" 2>/dev/null; then
    printf '\n# DecryptHub CLI\n%s\n' "$line" >> "$rc"
  fi
}

if [ "$INSTALL_DIR" = "$HOME/.decrypthub/bin" ]; then
  add_path_line "$HOME/.zshrc"
  add_path_line "$HOME/.bashrc"
  add_path_line "$HOME/.profile"
fi

VERSION="$("${INSTALL_DIR}/dh" version 2>/dev/null || true)"
ok "Installed ${VERSION:-dh} to ${INSTALL_DIR}/dh"

if [ "${DH_NO_SKILL:-0}" != "1" ]; then
  if "${INSTALL_DIR}/dh" skill install --official --host "$ORIGIN" --quiet; then
    ok "Installed official DecryptHub AI skill into detected local agent directories"
  else
    warn "Skipped official skill installation (you can run 'dh skill install --official' later)"
  fi
fi

echo ""
echo "Next steps:"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "  1. Restart your shell or run: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac
echo "  - Sign in to your DecryptHub account: dh auth login"
echo "  - Install community skills to your agents: dh skill install <slug-or-id>"
echo "  - Headless / SSH login: dh auth login --device"
