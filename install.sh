#!/bin/sh
set -eu

REPO="a209m/Tovmek"
VERSION="${TOVMEK_VERSION:-latest}"
INSTALL_DIR="${TOVMEK_INSTALL_DIR:-$HOME/.local/bin}"

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "error: required command '$1' not found" >&2
    exit 1
  fi
}

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd mktemp

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Linux:x86_64 | Linux:amd64)
    TARGET="x86_64-unknown-linux-musl"
    ;;
  Linux:aarch64 | Linux:arm64)
    TARGET="aarch64-unknown-linux-gnu"
    ;;
  Darwin:arm64 | Darwin:aarch64)
    TARGET="aarch64-apple-darwin"
    ;;
  Darwin:x86_64)
    TARGET="x86_64-apple-darwin"
    ;;
  *)
    echo "error: unsupported platform ${OS}/${ARCH}" >&2
    echo "Pre-built binaries exist for Linux (x86_64, arm64) and macOS (x86_64, arm64)." >&2
    exit 1
    ;;
esac

TAG="$VERSION"
if [ "$TAG" = "latest" ]; then
  EFFECTIVE_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
  TAG="${EFFECTIVE_URL##*/tag/}"
  if [ "$TAG" = "$EFFECTIVE_URL" ]; then
    echo "error: could not resolve latest release tag from GitHub Releases" >&2
    exit 1
  fi
fi

case "$TAG" in
  v*[!0-9A-Za-z._-]* | v | [!v]* | "")
    echo "error: invalid release tag '$TAG' (expected 'latest' or a v* tag)" >&2
    exit 1
    ;;
esac

ARCHIVE="tovmek-${TAG}-${TARGET}.tar.gz"
BASE_URL="https://github.com/${REPO}/releases/download/${TAG}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM

echo "Downloading ${ARCHIVE}..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${TMP_DIR}/SHA256SUMS.txt"

EXPECTED_SHA="$(awk -v file="$ARCHIVE" '{ f = $2; sub(/^\*/, "", f); if (f == file) print $1 }' "${TMP_DIR}/SHA256SUMS.txt")"
if [ -z "$EXPECTED_SHA" ]; then
  echo "error: checksum entry for ${ARCHIVE} not found in SHA256SUMS.txt" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL_SHA="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL_SHA="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{ print $1 }')"
else
  echo "error: need 'sha256sum' or 'shasum' to verify download integrity" >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "error: SHA-256 mismatch for ${ARCHIVE}" >&2
  echo "  expected: ${EXPECTED_SHA}" >&2
  echo "  actual:   ${ACTUAL_SHA}" >&2
  exit 1
fi

tar -C "$TMP_DIR" -xzf "${TMP_DIR}/${ARCHIVE}" tovmek
mkdir -p "$INSTALL_DIR"
install_path="${INSTALL_DIR}/tovmek"
cp "${TMP_DIR}/tovmek" "$install_path"
chmod 755 "$install_path"

echo "Installed to ${install_path}"
"$install_path" --version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    echo ""
    echo "Add ${INSTALL_DIR} to your PATH:"
    echo "  export PATH=\"${INSTALL_DIR}:\$PATH\""
    ;;
esac
