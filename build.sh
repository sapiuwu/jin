#!/bin/bash
# build.sh — build & push the Docker base-image matrix.
#
# The release version comes from .env (JIN_VERSION / JIN_IMAGE) and is injected
# into the binary via -ldflags, so it stays in sync with the banner.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Load .env (version + image repository). Fall back to the file in the repo
# root regardless of the current working directory.
if [ -f "${SCRIPT_DIR}/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "${SCRIPT_DIR}/.env"
  set +a
fi

JIN_VERSION="${JIN_VERSION:?JIN_VERSION is not set (add it to .env)}"
JIN_IMAGE="${JIN_IMAGE:-wahyouka/jin}"

IMAGES=(
  "debian:bullseye"
  "debian:bookworm"
  "ubuntu:22.04"
  "ubuntu:24.04"
  "alpine:latest"
  "alpine:3.20"
)

echo "Building ${JIN_IMAGE}:v${JIN_VERSION}"
for img in "${IMAGES[@]}"; do
  tag=$(echo "$img" | tr ':' '-')
  ref="${JIN_IMAGE}:v${JIN_VERSION}-${tag}"
  echo "Building ${ref} from ${img}..."
  docker build \
    --build-arg BASE_IMAGE="$img" \
    --build-arg VERSION="${JIN_VERSION}" \
    -t "${ref}" .
  docker push "${ref}"
done

echo "✅ All images built (v${JIN_VERSION})."
