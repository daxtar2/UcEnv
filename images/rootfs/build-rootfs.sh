#!/usr/bin/env bash
# Build a minimal ext4 rootfs that contains pce-agentd plus curl, python3, and nmap.
# This script does not use Docker. It needs root, debootstrap, and mkfs.ext4.
set -euo pipefail

ARCH="${ARCH:-}"
if [[ -z "$ARCH" ]]; then
  case "$(uname -m)" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    *) echo "unsupported host arch $(uname -m); set ARCH=amd64 or ARCH=arm64" >&2; exit 1 ;;
  esac
fi
case "$ARCH" in
  amd64|arm64) ;;
  *) echo "ARCH must be amd64 or arm64" >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${OUT:-$ROOT/out/rootfs-${ARCH}.ext4}"
AGENT="${AGENT:-$ROOT/bin/pce-agentd}"
SIZE="${SIZE:-2048M}"
SUITE="${SUITE:-noble}"
MIRROR="${MIRROR:-http://archive.ubuntu.com/ubuntu}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "build-rootfs.sh must run as root" >&2
  exit 1
fi
if [[ ! -x "$AGENT" ]]; then
  echo "missing static pce-agentd at $AGENT (build with CGO_ENABLED=0 GOOS=linux GOARCH=$ARCH)" >&2
  exit 1
fi
for tool in debootstrap mkfs.ext4 mount; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "required tool not found: $tool" >&2
    exit 1
  fi
done

WORKDIR="$(mktemp -d)"
trap 'umount "$WORKDIR/mnt" 2>/dev/null || true; rm -rf "$WORKDIR"' EXIT
mkdir -p "$WORKDIR/mnt" "$(dirname "$OUT")"
truncate -s "$SIZE" "$OUT"
mkfs.ext4 -F -L pce-rootfs "$OUT"
mount -o loop "$OUT" "$WORKDIR/mnt"

debootstrap --variant=minbase --arch="$ARCH" "$SUITE" "$WORKDIR/mnt" "$MIRROR"
chroot "$WORKDIR/mnt" apt-get update
chroot "$WORKDIR/mnt" apt-get install -y --no-install-recommends curl python3 nmap ca-certificates
install -m 0755 "$AGENT" "$WORKDIR/mnt/usr/local/bin/pce-agentd"
install -m 0755 "$AGENT" "$WORKDIR/mnt/sbin/pce-agentd"
mkdir -p "$WORKDIR/mnt/sbin" "$WORKDIR/mnt/workspace" "$WORKDIR/mnt/etc/pce"
cat > "$WORKDIR/mnt/sbin/pce-init" <<'EOF'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
ip link set eth0 up || true
exec /sbin/pce-agentd --listen vsock://:5000
EOF
chmod 0755 "$WORKDIR/mnt/sbin/pce-init"
umount "$WORKDIR/mnt"
echo "wrote $OUT"
