#!/usr/bin/env bash
# Download a Firecracker-compatible uncompressed vmlinux from the upstream quickstart bucket.
# Does not use Docker.
set -euo pipefail

ARCH="${ARCH:-}"
if [[ -z "$ARCH" ]]; then
  case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    aarch64|arm64) ARCH=aarch64 ;;
    *) echo "unsupported host arch $(uname -m); set ARCH=x86_64 or ARCH=aarch64" >&2; exit 1 ;;
  esac
fi
case "$ARCH" in
  x86_64|aarch64) ;;
  *) echo "ARCH must be x86_64 or aarch64" >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${OUT:-$ROOT/out/vmlinux-${ARCH}}"
URL="${KERNEL_URL:-https://s3.amazonaws.com/spec.ccfc.min/img/quickstart_guide/${ARCH}/kernels/vmlinux.bin}"
mkdir -p "$(dirname "$OUT")"
if command -v curl >/dev/null 2>&1; then
  curl -fsSL -o "$OUT" "$URL"
elif command -v wget >/dev/null 2>&1; then
  wget -O "$OUT" "$URL"
else
  echo "curl or wget is required" >&2
  exit 1
fi
chmod 0644 "$OUT"
echo "wrote $OUT"
