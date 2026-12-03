#!/bin/bash
# Builds the enclave image twice without cache and fails if the images differ, as PCR0 would.
# The config digest covers the config and the digest of every layer, which is what nitro-cli reads.
# Usage: docker/test-enclave-reproducible.sh [extra docker buildx build args, e.g. --platform linux/arm64]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mktemp -d)"
trap 'rm -r "$OUT"' EXIT

for n in 1 2; do
  docker buildx build --no-cache --provenance=false --sbom=false --target enclave "$@" \
    -f "$ROOT/docker/Dockerfile.enclave" --output "type=oci,dest=$OUT/$n.tar" \
    --metadata-file "$OUT/$n.json" "$ROOT"
done

digest() { sed -n 's/.*"containerimage.config.digest": *"\([^"]*\)".*/\1/p' "$1"; }
first="$(digest "$OUT/1.json")"
second="$(digest "$OUT/2.json")"
if [ -z "$first" ] || [ "$first" != "$second" ]; then
  echo "The enclave image is not reproducible: config digests '$first' and '$second'." >&2
  exit 1
fi
echo "The enclave image is reproducible: config digest $first"
