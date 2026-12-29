#!/bin/sh
# Build one docker-load archive per CPU without pushing an image or changing local tags.
set -eu
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
test -n "$version"
mkdir -p dist
stage=$(mktemp -d dist/.images.XXXXXXXX)
trap 'rm -rf "$stage"' EXIT
source_stage=${REIGN_SOURCE:-builder}
case "$source_stage" in
  builder|prebuilt) ;;
  *) echo 'REIGN_SOURCE 须为 builder 或 prebuilt' >&2; exit 1 ;;
esac
for arch in amd64 arm64; do
  file="reign-$version-linux-$arch.tar"
  if [ "$source_stage" = builder ]; then
    set -- --build-context "route-sdk=${ROUTE_SOURCE:-../Route}"
  else
    set --
  fi
  docker buildx build "$@" --platform "linux/$arch" \
    --build-arg "SOURCE=$source_stage" \
    --build-arg "RUST_IMAGE=${REIGN_RUST_IMAGE:-rust:1.100.1-alpine3.25}" \
    --tag "reign:$version" --provenance=false \
    --output "type=docker,dest=$stage/$file" .
  if [ "$source_stage" = prebuilt ]; then
    python3 -B scripts/verify-image.py "$stage/$file" "$arch" "$version" --binary "dist/linux-$arch/reign"
  else
    python3 -B scripts/verify-image.py "$stage/$file" "$arch" "$version"
  fi
done
mv "$stage"/*.tar dist/
