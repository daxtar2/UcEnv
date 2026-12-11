#!/usr/bin/env bash
# Convert an OCI image reference or an OCI layout directory into an ext4 rootfs.
# Uses skopeo to copy a registry image into an OCI layout, then unpacks layers.
# Does not start a container and does not depend on the Docker daemon or the Docker Go SDK.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 IMAGE_OR_OCI_DIR OUT.ext4" >&2
  exit 1
fi
SRC="$1"
OUT="$2"
SIZE="${SIZE:-4096M}"

for tool in mkfs.ext4 tar python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "required tool not found: $tool" >&2
    exit 1
  fi
done
if [[ "$(id -u)" -ne 0 ]]; then
  echo "oci-to-ext4.sh must run as root to mount the ext4 image" >&2
  exit 1
fi

WORKDIR="$(mktemp -d)"
trap 'umount "$WORKDIR/mnt" 2>/dev/null || true; rm -rf "$WORKDIR"' EXIT
mkdir -p "$WORKDIR/oci" "$WORKDIR/root" "$WORKDIR/mnt"

if [[ -f "$SRC/index.json" || -f "$SRC/oci-layout" ]]; then
  cp -a "$SRC"/. "$WORKDIR/oci/"
else
  if ! command -v skopeo >/dev/null 2>&1; then
    echo "skopeo is required to copy $SRC into an OCI layout" >&2
    exit 1
  fi
  skopeo copy "docker://$SRC" "oci:$WORKDIR/oci:latest"
fi

python3 - "$WORKDIR/oci" "$WORKDIR/root" <<'PY'
import json, os, sys, tarfile
oci, dest = sys.argv[1], sys.argv[2]
index = json.load(open(os.path.join(oci, "index.json")))
digest = index["manifests"][0]["digest"]
blob = os.path.join(oci, "blobs", digest.split(":", 1)[0], digest.split(":", 1)[1])
manifest = json.load(open(blob))
for layer in manifest.get("layers", []):
    d = layer["digest"]
    path = os.path.join(oci, "blobs", d.split(":", 1)[0], d.split(":", 1)[1])
    with tarfile.open(path, "r:*") as tar:
        tar.extractall(dest)
PY

mkdir -p "$(dirname "$OUT")"
truncate -s "$SIZE" "$OUT"
mkfs.ext4 -F -L pce-oci "$OUT"
mount -o loop "$OUT" "$WORKDIR/mnt"
cp -a "$WORKDIR/root"/. "$WORKDIR/mnt/"
umount "$WORKDIR/mnt"
echo "wrote $OUT"
