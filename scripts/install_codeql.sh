#!/usr/bin/env bash
# Tải CodeQL bundle ĐÃ GHIM PHIÊN BẢN và kiểm tra SHA-256 trước khi giải nén.
# Cách dùng: bash scripts/install_codeql.sh [thư_mục_đích]   (mặc định ./.tools)
# Đổi phiên bản: sửa CODEQL_VERSION + 3 checksum ở đây và trong configs/scanner_config.yaml.
# Checksum lấy từ file <asset>.checksum.txt trên trang release github/codeql-action.
set -euo pipefail

CODEQL_VERSION="2.27.6"
BUNDLE_TAG="codeql-bundle-v${CODEQL_VERSION}"
SHA256_LINUX64="89824352b54c92eaff54dfcd27cfada6cb579a4c09d6668eba01a32d5a63745d"
SHA256_OSX64="991a83be952f0276c1901bc27b40f4898a2d44a91ab752607aa0ce7c5c17e27a"

DEST="${1:-./.tools}"

case "$(uname -s)" in
    Linux)  PLATFORM="linux64"; EXPECTED="$SHA256_LINUX64" ;;
    Darwin) PLATFORM="osx64";   EXPECTED="$SHA256_OSX64" ;;
    *) echo "[ERROR] Hệ điều hành chưa hỗ trợ: $(uname -s) (Windows: dùng WSL2)"; exit 1 ;;
esac

ASSET="codeql-bundle-${PLATFORM}.tar.gz"
URL="https://github.com/github/codeql-action/releases/download/${BUNDLE_TAG}/${ASSET}"

if [ -x "${DEST}/codeql/codeql" ] && "${DEST}/codeql/codeql" version 2>/dev/null | grep -q "release ${CODEQL_VERSION}\."; then
    echo "CodeQL ${CODEQL_VERSION} đã có tại ${DEST}/codeql"
    exit 0
fi

mkdir -p "$DEST"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Đang tải ${URL} ..."
curl -fL --retry 3 "$URL" -o "${TMP}/${ASSET}"

echo "Kiểm tra SHA-256 ..."
if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMP}/${ASSET}" | awk '{print $1}')"
else
    ACTUAL="$(shasum -a 256 "${TMP}/${ASSET}" | awk '{print $1}')"
fi
if [ "$ACTUAL" != "$EXPECTED" ]; then
    echo "[ERROR] Sai checksum! mong đợi=${EXPECTED} thực tế=${ACTUAL}"
    exit 1
fi
echo "Checksum OK."

rm -rf "${DEST}/codeql"
tar -xzf "${TMP}/${ASSET}" -C "$DEST"
"${DEST}/codeql/codeql" version | head -n 1
echo "Đã cài CodeQL ${CODEQL_VERSION} tại: ${DEST}/codeql/codeql"
